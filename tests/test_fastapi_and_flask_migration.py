"""End-to-End Integration Tests for FastAPI Gateway, Legacy Flask Service, and Phased Migration."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from aegis_zt import MigrationMode, SigningKeyPair, TokenType
from services.legacy_ledger_flask import create_legacy_billing_flask_app
from services.platform_gateway import create_gateway_app


def test_end_to_end_fastapi_gateway_token_exchange_device_pop_and_revocation() -> None:
    app, ctx = create_gateway_app(migration_mode=MigrationMode.STRICT_ZERO_TRUST)
    client = TestClient(app)

    auth0 = ctx["auth0_idp"]
    device_registry = ctx["device_registry"]

    # Unauthenticated request blocked in STRICT_ZERO_TRUST
    assert client.get("/v1/datasets/ds-100").status_code == 401

    # 1. User submits a 20-hour job grant
    user_token = auth0.issue_token(
        subject="auth0|lead-scientist",
        ttl_seconds=600,
        scopes=["jobs:submit", "datasets:read", "warehouse:write"],
        permissions=["datasets:export"],
    )
    grant_resp = client.post(
        "/v1/jobs/grants",
        headers={"Authorization": f"Bearer {user_token}"},
        json={
            "job_id": "job-genomics-20h",
            "authorized_worker_sub": "worker-analytics@clients",
            "requested_scopes": ["datasets:read", "warehouse:write"],
            "requested_permissions": ["datasets:export"],
            "resource_arn": "arn:aws:s3:::genomics/run-1/*",
            "expected_duration_seconds": 72000,
        },
    )
    assert grant_resp.status_code == 200
    assert "X-Auth-Latency-Ms" in grant_resp.headers
    grant_id = grant_resp.json()["grant_id"]

    # 2. Worker exchanges M2M token + grant_id for a 5-min delegated Stage JWT
    worker_m2m = auth0.issue_token(
        subject="worker-analytics@clients",
        ttl_seconds=300,
        scopes=["sts:token-exchange"],
        token_type=TokenType.M2M_CLIENT.value,
        client_id="worker-analytics",
    )
    exch_resp = client.post(
        "/v1/sts/token-exchange",
        headers={"Authorization": f"Bearer {worker_m2m}"},
        json={"grant_id": grant_id, "stage_name": "stage-fetch", "stage_scopes": ["datasets:read"]},
    )
    assert exch_resp.status_code == 200
    stage_jwt = exch_resp.json()["access_token"]

    # 3. Worker calls downstream dataset endpoint with Stage JWT -> attributed to BOTH user & worker!
    ds_resp = client.get("/v1/datasets/genomics-v4", headers={"Authorization": f"Bearer {stage_jwt}"})
    assert ds_resp.status_code == 200
    assert ds_resp.json()["accessed_by_subject"] == "auth0|lead-scientist"
    assert ds_resp.json()["delegated_actor"] == "worker-analytics@clients"

    # 4. Unattended device ingests telemetry with Proof-of-Possession JWK header
    dev_key = SigningKeyPair.generate_ec()
    device_registry.register_device(
        device_id="edge-gateway-07",
        tenant_id="org-1",
        public_jwk=dev_key.public_jwk(),
        allowed_scopes=["telemetry:write"],
    )
    dev_jwt = device_registry.issue_device_token(
        device_id="edge-gateway-07",
        presented_public_jwk=dev_key.public_jwk(),
    )
    tel_ok = client.post(
        "/v1/telemetry/ingest",
        headers={
            "Authorization": f"Bearer {dev_jwt}",
            "X-Device-Public-JWK": json.dumps(dev_key.public_jwk()),
        },
        json={"temp_c": 21.4, "voltage": 3.31},
    )
    assert tel_ok.status_code == 200
    assert tel_ok.json()["device_id"] == "edge-gateway-07"

    # 5. Security admin revokes user -> active Stage JWT is IMMEDIATELY rejected!
    admin_jwt = auth0.issue_token(
        subject="auth0|secops-admin",
        ttl_seconds=300,
        permissions=["security:revoke", "security:audit"],
    )
    rev_resp = client.post(
        "/v1/security/revoke-subject",
        headers={"Authorization": f"Bearer {admin_jwt}"},
        json={"subject": "auth0|lead-scientist", "reason": "credential_revocation_drill"},
    )
    assert rev_resp.status_code == 200

    blocked_ds = client.get("/v1/datasets/genomics-v4", headers={"Authorization": f"Bearer {stage_jwt}"})
    assert blocked_ds.status_code == 401
    assert blocked_ds.json()["detail"]["error"] == "token_revoked"

    audit_resp = client.get("/v1/security/audit-projection", headers={"Authorization": f"Bearer {admin_jwt}"})
    assert audit_resp.status_code == 200
    assert audit_resp.json()["hash_chain_valid"] is True


def test_flask_legacy_microservice_phased_migration_modes() -> None:
    _, ctx = create_gateway_app()
    verifier = ctx["verifier"]
    auth0 = ctx["auth0_idp"]

    # Phase A: SHADOW_AUDIT allows legacy unauthenticated calls while tagging shadow warning headers
    shadow_flask = create_legacy_billing_flask_app(verifier, migration_mode=MigrationMode.SHADOW_AUDIT)
    with shadow_flask.test_client() as fc:
        r = fc.get("/legacy/invoices")
        assert r.status_code == 200
        assert r.headers["X-ZeroTrust-Shadow-Warning"] == "missing_bearer_token"

    # Phase B: DUAL_ACCEPT accepts either legacy gateway bridge headers OR Zero Trust JWTs
    dual_flask = create_legacy_billing_flask_app(
        verifier,
        migration_mode=MigrationMode.DUAL_ACCEPT,
        legacy_gateway_secret="bridge-secret-2026",
    )
    with dual_flask.test_client() as fc:
        assert fc.get("/legacy/invoices").status_code == 401
        r_legacy = fc.get(
            "/legacy/invoices",
            headers={"X-Legacy-Gateway-Token": "bridge-secret-2026", "X-Legacy-User-Id": "u-900"},
        )
        assert r_legacy.status_code == 200
        assert r_legacy.get_json()["principal"] == "legacy:u-900"

        zt_jwt = auth0.issue_token(subject="auth0|u-900", scopes=["invoices:read"])
        r_zt = fc.get("/legacy/invoices", headers={"Authorization": f"Bearer {zt_jwt}"})
        assert r_zt.status_code == 200
        assert r_zt.get_json()["principal"] == "auth0|u-900"
        assert "X-Auth-Latency-Ms" in r_zt.headers

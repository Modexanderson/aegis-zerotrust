"""Reference FastAPI Microservice: Zero Trust Gateway, Job Delegation STS, & CQRS Audit API."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from aegis_zt.cqrs import SecurityAuditProjection, SecurityEventStore
from aegis_zt.crypto import LocalSecurityTokenService
from aegis_zt.delegation import DelegatedJobCoordinator
from aegis_zt.fastapi_ext import FastAPIZeroTrust
from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.m2m import UnattendedDeviceRegistry
from aegis_zt.models import IssuerConfig, MigrationMode, PrincipalClaims, ZeroTrustError
from aegis_zt.revocation import InMemoryRevocationBus, InMemoryRevocationStore


class JobSubmissionRequest(BaseModel):
    job_id: str
    authorized_worker_sub: str = "worker-analytics@clients"
    requested_scopes: list[str] = Field(default_factory=lambda: ["datasets:read"])
    requested_permissions: list[str] = Field(default_factory=list)
    resource_arn: str
    expected_duration_seconds: int = 72_000


class StageTokenExchangeRequest(BaseModel):
    grant_id: str
    stage_name: str
    stage_scopes: list[str] | None = None
    stage_permissions: list[str] | None = None


class RevokePrincipalRequest(BaseModel):
    subject: str
    reason: str = "security_policy_revocation"


def create_gateway_app(
    *,
    migration_mode: MigrationMode = MigrationMode.STRICT_ZERO_TRUST,
    legacy_gateway_secret: str | None = None,
) -> tuple[FastAPI, dict[str, Any]]:
    """Construct the reference FastAPI Zero Trust Gateway & Internal Token Exchange Service."""
    auth0_idp = LocalSecurityTokenService(
        issuer="https://tenant.auth0.com/",
        default_audience="https://api.platform.internal",
    )
    entra_idp = LocalSecurityTokenService(
        issuer="https://login.microsoftonline.com/enterprise-tid/v2.0",
        default_audience="api://platform-internal",
    )
    internal_sts = LocalSecurityTokenService(
        issuer="https://sts.zerotrust.internal/",
        default_audience="https://api.platform.internal",
    )

    revocation_store = InMemoryRevocationStore()
    revocation_bus = InMemoryRevocationBus()
    event_store = SecurityEventStore()
    projection = SecurityAuditProjection(event_store)

    verifier = ZeroTrustVerifier(
        issuers=[
            IssuerConfig(issuer=auth0_idp.issuer, allowed_audiences=(auth0_idp.default_audience,)),
            IssuerConfig(issuer=entra_idp.issuer, allowed_audiences=(entra_idp.default_audience,)),
            IssuerConfig(issuer=internal_sts.issuer, allowed_audiences=(internal_sts.default_audience,)),
        ],
        revocation_store=revocation_store,
    )
    verifier.bind_local_jwks_provider(auth0_idp.issuer, auth0_idp.jwks)
    verifier.bind_local_jwks_provider(entra_idp.issuer, entra_idp.jwks)
    verifier.bind_local_jwks_provider(internal_sts.issuer, internal_sts.jwks)

    coordinator = DelegatedJobCoordinator(
        verifier=verifier,
        internal_sts=internal_sts,
        revocation_store=revocation_store,
        event_store=event_store,
        revocation_bus=revocation_bus,
    )
    device_registry = UnattendedDeviceRegistry(sts=internal_sts, event_store=event_store)

    zt = FastAPIZeroTrust(
        verifier,
        migration_mode=migration_mode,
        legacy_gateway_secret=legacy_gateway_secret,
        event_store=event_store,
    )

    app = FastAPI(title="Aegis Zero Trust Gateway & Token Exchange API", version="1.0.0")

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "migration_mode": migration_mode.value,
            "ledger_integrity": event_store.verify_integrity(),
        }

    @app.post("/v1/jobs/grants")
    async def create_job_grant(
        body: JobSubmissionRequest,
        principal: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(scopes=["jobs:submit"], allow_delegated=False)
        ),
    ) -> dict[str, Any]:
        # Re-issue a short validation or pass verified context via coordinator
        raw_token = auth0_idp.issue_token(
            subject=principal.sub,
            ttl_seconds=60,
            scopes=principal.scopes,
            permissions=principal.permissions,
            tenant_id=principal.tenant_id or "tenant-default",
        )
        try:
            grant = coordinator.submit_job_grant(
                user_access_token=raw_token,
                job_id=body.job_id,
                authorized_worker_sub=body.authorized_worker_sub,
                requested_scopes=body.requested_scopes,
                requested_permissions=body.requested_permissions,
                resource_arn=body.resource_arn,
                expected_duration_seconds=body.expected_duration_seconds,
            )
        except ZeroTrustError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"error": exc.error_code, "message": exc.message},
            ) from exc

        return {
            "grant_id": grant.grant_id,
            "job_id": grant.job_id,
            "subject": grant.subject,
            "attenuated_scopes": sorted(grant.attenuated_scopes),
            "expires_at": grant.expires_at,
        }

    @app.post("/v1/sts/token-exchange")
    async def token_exchange(
        body: StageTokenExchangeRequest,
        worker: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(scopes=["sts:token-exchange"], allow_delegated=False)
        ),
    ) -> dict[str, Any]:
        worker_m2m = auth0_idp.issue_token(
            subject=worker.sub,
            ttl_seconds=60,
            scopes=worker.scopes,
            token_type=worker.token_type.value,
            client_id=worker.client_id,
        )
        try:
            stage_jwt = coordinator.exchange_stage_token(
                worker_m2m_token=worker_m2m,
                grant_id=body.grant_id,
                stage_name=body.stage_name,
                stage_scopes=body.stage_scopes,
                stage_permissions=body.stage_permissions,
            )
        except ZeroTrustError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"error": exc.error_code, "message": exc.message},
            ) from exc

        return {
            "access_token": stage_jwt,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 300,
        }

    @app.get("/v1/datasets/{dataset_id}")
    async def read_dataset(
        dataset_id: str,
        principal: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(scopes=["datasets:read"], allow_delegated=True)
        ),
    ) -> dict[str, Any]:
        return {
            "dataset_id": dataset_id,
            "accessed_by_subject": principal.sub,
            "delegated_actor": principal.act.sub if principal.act else None,
            "token_type": principal.token_type.value,
            "grant_id": principal.grant_id,
        }

    @app.post("/v1/telemetry/ingest")
    async def ingest_device_telemetry(
        payload: dict[str, Any],
        principal: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(scopes=["telemetry:write"], allow_delegated=False)
        ),
    ) -> dict[str, Any]:
        return {
            "accepted": True,
            "device_id": principal.device_id,
            "cnf_jkt": principal.cnf.jkt if principal.cnf else None,
            "metrics_count": len(payload),
        }

    @app.post("/v1/security/revoke-subject")
    async def revoke_subject(
        body: RevokePrincipalRequest,
        admin: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(permissions=["security:revoke"], allow_delegated=False)
        ),
    ) -> dict[str, Any]:
        coordinator.revoke_user_permissions(body.subject, actor=admin.sub, reason=body.reason)
        return {"revoked_subject": body.subject, "revoked_by": admin.sub}

    @app.get("/v1/security/audit-projection")
    async def inspect_audit_projection(
        _admin: PrincipalClaims = Depends(  # noqa: B008
            zt.require_principal(permissions=["security:audit"], allow_delegated=False)
        ),
    ) -> dict[str, Any]:
        return {
            "event_count": len(event_store.all_events()),
            "hash_chain_valid": event_store.verify_integrity(),
            "auth_decisions": projection.auth_decisions,
            "active_or_historical_grants": len(projection.grants),
            "revoked_subjects": projection.revoked_subjects,
        }

    ctx = {
        "auth0_idp": auth0_idp,
        "entra_idp": entra_idp,
        "internal_sts": internal_sts,
        "verifier": verifier,
        "coordinator": coordinator,
        "device_registry": device_registry,
        "revocation_store": revocation_store,
        "revocation_bus": revocation_bus,
        "event_store": event_store,
        "projection": projection,
    }
    return app, ctx

"""Tests for the 20-Hour Background Job vs. 10-Minute JWT RFC 8693 Delegation Architecture."""

from __future__ import annotations

import pytest

from aegis_zt import (
    AuthenticationError,
    AuthorizationError,
    DelegatedJobCoordinator,
    InMemoryRevocationBus,
    InMemoryRevocationStore,
    IssuerConfig,
    LocalSecurityTokenService,
    RevocationSignal,
    ScopeAttenuationError,
    SecurityAuditProjection,
    SecurityEventStore,
    TokenRevokedError,
    TokenType,
    ZeroTrustVerifier,
)


def _setup_delegation_env(live_perms: dict[str, set[str]] | None = None):
    auth0 = LocalSecurityTokenService("https://tenant.auth0.com/", "https://api.platform.internal")
    sts = LocalSecurityTokenService("https://sts.zerotrust.internal/", "https://api.platform.internal")
    rev_store = InMemoryRevocationStore()
    rev_bus = InMemoryRevocationBus()
    events = SecurityEventStore()
    projection = SecurityAuditProjection(events)

    verifier = ZeroTrustVerifier(
        issuers=[
            IssuerConfig(issuer=auth0.issuer, allowed_audiences=(auth0.default_audience,)),
            IssuerConfig(issuer=sts.issuer, allowed_audiences=(sts.default_audience,)),
        ],
        revocation_store=rev_store,
    )
    verifier.bind_local_jwks_provider(auth0.issuer, auth0.jwks)
    verifier.bind_local_jwks_provider(sts.issuer, sts.jwks)

    checker = (lambda sub: frozenset(live_perms.get(sub, set()))) if live_perms is not None else None

    coord = DelegatedJobCoordinator(
        verifier=verifier,
        internal_sts=sts,
        revocation_store=rev_store,
        event_store=events,
        revocation_bus=rev_bus,
        live_permission_checker=checker,
    )
    return auth0, sts, verifier, coord, rev_store, rev_bus, events, projection


def test_20_hour_job_continues_securely_after_10_min_user_jwt_expires_until_revoked() -> None:
    live_perms = {"auth0|analyst-1": {"datasets:export", "warehouse:commit"}}
    auth0, _, verifier, coord, _, rev_bus, events, projection = _setup_delegation_env(live_perms)
    signals: list[RevocationSignal] = []
    rev_bus.subscribe(signals.append)

    t0 = 1_760_000_000
    # 10-minute user JWT with extra `admin:delete` privilege that MUST NOT leak to the background job
    user_jwt = auth0.issue_token(
        subject="auth0|analyst-1",
        ttl_seconds=600,
        scopes=["jobs:submit", "datasets:read", "warehouse:write", "admin:delete"],
        permissions=["datasets:export", "warehouse:commit", "admin:nuke"],
        now_ts=t0,
    )

    grant = coord.submit_job_grant(
        user_access_token=user_jwt,
        job_id="job-20h-ml-pipeline",
        authorized_worker_sub="worker-ml@clients",
        requested_scopes=["datasets:read", "warehouse:write"],
        requested_permissions=["datasets:export", "warehouse:commit"],
        resource_arn="arn:aws:s3:::corp-ml/run-99/*",
        expected_duration_seconds=20 * 3600,
        now_ts=t0 + 30,
    )

    # Confirm original user JWT is definitively expired 2 hours later
    t_hour_2 = t0 + 2 * 3600
    with pytest.raises(AuthenticationError, match="expired"):
        verifier.verify_token(user_jwt, now_ts=t_hour_2)

    # Worker exchanges M2M identity + ExecutionGrant at Hour 2 and Hour 15
    for hr in (2, 8, 15):
        ts = t0 + hr * 3600
        worker_m2m = auth0.issue_token(
            subject="worker-ml@clients",
            ttl_seconds=300,
            scopes=["sts:token-exchange"],
            token_type=TokenType.M2M_CLIENT.value,
            client_id="worker-ml",
            now_ts=ts,
        )
        stage_jwt = coord.exchange_stage_token(
            worker_m2m_token=worker_m2m,
            grant_id=grant.grant_id,
            stage_name=f"hour-{hr}",
            stage_scopes=["datasets:read"],
            stage_permissions=["datasets:export"],
            now_ts=ts,
        )
        claims = verifier.verify_token(stage_jwt, required_scopes=["datasets:read"], now_ts=ts + 60)
        assert claims.sub == "auth0|analyst-1"
        assert claims.act is not None and claims.act.sub == "worker-ml@clients"
        assert "admin:delete" not in claims.scopes
        assert "warehouse:write" not in claims.scopes  # further attenuated for this stage!

        # Stage JWT itself expires after 5 minutes
        with pytest.raises(AuthenticationError, match="expired"):
            verifier.verify_token(stage_jwt, now_ts=ts + 400)

    # At Hour 17, user loses `warehouse:commit` permission in IdP — next checkpoint immediately revokes grant!
    live_perms["auth0|analyst-1"].remove("warehouse:commit")
    ts_17 = t0 + 17 * 3600
    worker_m2m_17 = auth0.issue_token(
        subject="worker-ml@clients",
        ttl_seconds=300,
        scopes=["sts:token-exchange"],
        token_type=TokenType.M2M_CLIENT.value,
        client_id="worker-ml",
        now_ts=ts_17,
    )
    with pytest.raises(TokenRevokedError, match="no longer holds required permissions"):
        coord.exchange_stage_token(
            worker_m2m_token=worker_m2m_17,
            grant_id=grant.grant_id,
            stage_name="hour-17-commit",
            stage_scopes=["warehouse:write"],
            stage_permissions=["warehouse:commit"],
            now_ts=ts_17,
        )

    assert len(signals) == 1
    assert signals[0].target_id == grant.grant_id
    assert projection.grants[grant.grant_id].revoked is True
    assert events.verify_integrity() is True


def test_blocks_scope_escalation_and_unauthorized_worker_impersonation() -> None:
    auth0, _, _, coord, _, _, _, _ = _setup_delegation_env()
    t0 = 1_760_000_000
    user_jwt = auth0.issue_token(
        subject="auth0|limited-user",
        ttl_seconds=600,
        scopes=["jobs:submit", "datasets:read"],
        permissions=["datasets:export"],
        now_ts=t0,
    )

    # 1. User cannot create a grant with scopes they do not hold
    with pytest.raises(ScopeAttenuationError, match="Cannot delegate scopes"):
        coord.submit_job_grant(
            user_access_token=user_jwt,
            job_id="job-escalate",
            authorized_worker_sub="worker-a@clients",
            requested_scopes=["datasets:read", "billing:admin"],
            requested_permissions=[],
            resource_arn="arn:aws:s3:::x/*",
            now_ts=t0,
        )

    grant = coord.submit_job_grant(
        user_access_token=user_jwt,
        job_id="job-legit",
        authorized_worker_sub="worker-a@clients",
        requested_scopes=["datasets:read"],
        requested_permissions=["datasets:export"],
        resource_arn="arn:aws:s3:::x/*",
        now_ts=t0,
    )

    # 2. A different M2M worker (`worker-rogue@clients`) cannot exchange tokens against `grant`
    rogue_m2m = auth0.issue_token(
        subject="worker-rogue@clients",
        ttl_seconds=300,
        scopes=["sts:token-exchange"],
        token_type=TokenType.M2M_CLIENT.value,
        now_ts=t0 + 60,
    )
    with pytest.raises(AuthorizationError, match="not bound to execution grant"):
        coord.exchange_stage_token(
            worker_m2m_token=rogue_m2m,
            grant_id=grant.grant_id,
            stage_name="hijack",
            now_ts=t0 + 60,
        )

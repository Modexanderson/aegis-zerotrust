"""Tests for Unattended Device Proof-of-Possession, Key Rotation, Redis Revocation, & CQRS Tamper Check."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from aegis_zt import (
    AuthorizationError,
    DeviceAttestationError,
    IssuerConfig,
    LocalSecurityTokenService,
    M2MServiceAuthorizer,
    RedisRevocationStore,
    SecurityAuditProjection,
    SecurityEventStore,
    SecurityEventType,
    SigningKeyPair,
    UnattendedDeviceRegistry,
    ZeroTrustVerifier,
)


class _FakeRedisPipeline:
    def __init__(self, store: dict[str, str]) -> None:
        self._store = store
        self._ops: list[str] = []

    def get(self, key: str) -> _FakeRedisPipeline:
        self._ops.append(key)
        return self

    def execute(self) -> list[bytes | None]:
        return [self._store[k].encode("utf-8") if k in self._store else None for k in self._ops]


class _FakeRedisClient:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def setex(self, key: str, _ttl: int, value: str) -> None:
        self.data[key] = value

    def pipeline(self, transaction: bool = False) -> _FakeRedisPipeline:  # noqa: ARG002
        return _FakeRedisPipeline(self.data)


def test_unattended_device_jwk_pop_binding_and_grace_window_key_rotation() -> None:
    sts = LocalSecurityTokenService("https://sts.zerotrust.internal/", "https://api.platform.internal")
    events = SecurityEventStore()
    projection = SecurityAuditProjection(events)
    verifier = ZeroTrustVerifier(issuers=[IssuerConfig(issuer=sts.issuer, allowed_audiences=(sts.default_audience,))])
    verifier.bind_local_jwks_provider(sts.issuer, sts.jwks)

    registry = UnattendedDeviceRegistry(sts=sts, event_store=events)
    key_v1 = SigningKeyPair.generate_ec(kid="dev-key-1")
    key_v2 = SigningKeyPair.generate_ec(kid="dev-key-2")
    attacker_key = SigningKeyPair.generate_ec(kid="attacker")

    t0 = 1_760_000_000
    registry.register_device(
        device_id="sensor-north-01",
        tenant_id="tenant-iot",
        public_jwk=key_v1.public_jwk(),
        allowed_scopes=["telemetry:write"],
        now_ts=t0,
    )

    dev_jwt = registry.issue_device_token(
        device_id="sensor-north-01",
        presented_public_jwk=key_v1.public_jwk(),
        now_ts=t0 + 5,
    )

    # Stolen bearer token WITHOUT matching device JWK proof fails verification
    with pytest.raises(DeviceAttestationError, match="missing presented device JWK"):
        verifier.verify_token(dev_jwt, now_ts=t0 + 10)

    with pytest.raises(DeviceAttestationError, match="does not match token cnf.jkt"):
        verifier.verify_token(dev_jwt, expected_jwk_for_pop=attacker_key.public_jwk(), now_ts=t0 + 10)

    claims = verifier.verify_token(dev_jwt, expected_jwk_for_pop=key_v1.public_jwk(), now_ts=t0 + 10)
    assert claims.device_id == "sensor-north-01"

    # Rotate device key with 120s grace window
    registry.rotate_device_key(
        device_id="sensor-north-01",
        current_key_proof_jwk=key_v1.public_jwk(),
        new_public_jwk=key_v2.public_jwk(),
        grace_window_seconds=120,
        now_ts=t0 + 100,
    )
    assert projection.device_rotations["sensor-north-01"] == 1

    # Old key works inside 120s grace window, fails once grace window expires
    assert registry.issue_device_token(
        device_id="sensor-north-01",
        presented_public_jwk=key_v1.public_jwk(),
        now_ts=t0 + 150,
    )
    with pytest.raises(DeviceAttestationError):
        registry.issue_device_token(
            device_id="sensor-north-01",
            presented_public_jwk=key_v1.public_jwk(),
            now_ts=t0 + 250,
        )
    # New key succeeds after grace window
    assert registry.issue_device_token(
        device_id="sensor-north-01",
        presented_public_jwk=key_v2.public_jwk(),
        now_ts=t0 + 250,
    )


def test_m2m_service_authorizer_and_redis_pipelined_revocation_and_cqrs_tamper_detection() -> None:
    graph = M2MServiceAuthorizer()
    graph.allow("orders-service", "payments-service", ["payments:charge"])
    graph.enforce("orders-service", "payments-service", "payments:charge")
    with pytest.raises(AuthorizationError, match="denied M2M call"):
        graph.enforce("orders-service", "payments-service", "payments:refund")

    fake_redis: Any = _FakeRedisClient()
    redis_rev = RedisRevocationStore(fake_redis)
    assert redis_rev.check_revoked(jti="j1", subject="u1", issued_at=100, grant_id="g1") is None

    redis_rev.revoke_grant("g1", reason="job_cancelled")
    assert redis_rev.check_revoked(jti="j1", subject="u1", issued_at=100, grant_id="g1") == "grant:job_cancelled"

    redis_rev.revoke_subject("u2", revoked_before_ts=500, reason="offboarded")
    assert redis_rev.check_revoked(jti="j2", subject="u2", issued_at=450) == "subject:offboarded"
    assert redis_rev.check_revoked(jti="j3", subject="u2", issued_at=600) is None

    # Verify CQRS Event Store SHA-256 tamper detection + DynamoDB serialization
    store = SecurityEventStore()
    e1 = store.append(
        event_type=SecurityEventType.GRANT_CREATED,
        aggregate_id="grant-1",
        actor="user-1",
        payload={"job_id": "j1", "subject": "user-1", "worker_sub": "w1", "scopes": ["r"], "expires_at": 999},
    )
    store.append(
        event_type=SecurityEventType.GRANT_REVOKED,
        aggregate_id="grant-1",
        actor="admin-1",
        payload={"reason": "audit"},
    )
    assert store.verify_integrity() is True
    ddb_item = e1.to_dynamodb_item()
    assert ddb_item["PK"] == "AGG#grant-1"

    # Simulate database tampering on event #1 payload -> hash chain immediately detects corruption
    store._events[0] = replace(store._events[0], actor="tampered-attacker")
    assert store.verify_integrity() is False

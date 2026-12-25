"""Machine-to-Machine (M2M) Service Matrix & Unattended Edge/IoT Device Attestation."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from aegis_zt.cqrs import SecurityEventStore, SecurityEventType
from aegis_zt.crypto import LocalSecurityTokenService, SigningKeyPair, compute_jwk_thumbprint
from aegis_zt.models import AuthorizationError, DeviceAttestationError, TokenType


@dataclass
class DeviceRecord:
    device_id: str
    tenant_id: str
    allowed_scopes: frozenset[str]
    active_thumbprint: str
    active_jwk: dict[str, Any]
    previous_thumbprint: str | None = None
    previous_valid_until: int = 0
    revoked: bool = False
    rotation_count: int = 0
    registered_at: int = field(default_factory=lambda: int(time.time()))


class UnattendedDeviceRegistry:
    """Manages cryptographic identities and zero-downtime key rotation for unattended devices.

    Devices bind short-lived access tokens to hardware/TPM ECDSA keys via RFC 7800 `cnf.jkt`
    (JWK SHA-256 thumbprint). Even if a bearer token is intercepted on the wire, an attacker
    cannot replay it without possessing the device's private key.
    """

    def __init__(
        self,
        *,
        sts: LocalSecurityTokenService,
        event_store: SecurityEventStore,
        default_token_ttl_seconds: int = 600,
    ) -> None:
        self._sts = sts
        self._events = event_store
        self._default_ttl = default_token_ttl_seconds
        self._lock = threading.RLock()
        self._devices: dict[str, DeviceRecord] = {}

    def register_device(
        self,
        *,
        device_id: str,
        tenant_id: str,
        public_jwk: dict[str, Any],
        allowed_scopes: set[str] | list[str],
        actor: str = "system:provisioning",
        now_ts: int | None = None,
    ) -> DeviceRecord:
        now = now_ts if now_ts is not None else int(time.time())
        jkt = compute_jwk_thumbprint(public_jwk)
        rec = DeviceRecord(
            device_id=device_id,
            tenant_id=tenant_id,
            allowed_scopes=frozenset(allowed_scopes),
            active_thumbprint=jkt,
            active_jwk=public_jwk,
            registered_at=now,
        )
        with self._lock:
            self._devices[device_id] = rec

        self._events.append(
            event_type=SecurityEventType.DEVICE_REGISTERED,
            aggregate_id=device_id,
            actor=actor,
            timestamp=now,
            payload={"tenant_id": tenant_id, "jkt": jkt, "scopes": sorted(allowed_scopes)},
        )
        return rec

    def rotate_device_key(
        self,
        *,
        device_id: str,
        current_key_proof_jwk: dict[str, Any],
        new_public_jwk: dict[str, Any],
        grace_window_seconds: int = 120,
        now_ts: int | None = None,
    ) -> DeviceRecord:
        """Rotate an unattended device's keypair with a controlled overlap grace window."""
        now = now_ts if now_ts is not None else int(time.time())
        presented_jkt = compute_jwk_thumbprint(current_key_proof_jwk)
        new_jkt = compute_jwk_thumbprint(new_public_jwk)

        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None or rec.revoked:
                raise DeviceAttestationError(f"Device {device_id!r} is unregistered or decommissioned")
            if presented_jkt != rec.active_thumbprint:
                raise DeviceAttestationError("Key rotation rejected: proof key does not match active device JWK")
            if new_jkt == rec.active_thumbprint:
                raise DeviceAttestationError("Key rotation requires a fresh asymmetric keypair")

            rec.previous_thumbprint = rec.active_thumbprint
            rec.previous_valid_until = now + grace_window_seconds
            rec.active_thumbprint = new_jkt
            rec.active_jwk = new_public_jwk
            rec.rotation_count += 1

        self._events.append(
            event_type=SecurityEventType.DEVICE_KEY_ROTATED,
            aggregate_id=device_id,
            actor=f"device:{device_id}",
            timestamp=now,
            payload={
                "new_jkt": new_jkt,
                "previous_jkt": rec.previous_thumbprint,
                "grace_until": rec.previous_valid_until,
                "rotation_count": rec.rotation_count,
            },
        )
        return rec

    def issue_device_token(
        self,
        *,
        device_id: str,
        presented_public_jwk: dict[str, Any],
        requested_scopes: set[str] | list[str] | None = None,
        audience: str | None = None,
        now_ts: int | None = None,
    ) -> str:
        """Issue a `cnf.jkt`-bound short-lived JWT to an attested unattended device."""
        now = now_ts if now_ts is not None else int(time.time())
        presented_jkt = compute_jwk_thumbprint(presented_public_jwk)

        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None or rec.revoked:
                raise DeviceAttestationError(f"Device {device_id!r} is unregistered or revoked")

            matches_active = presented_jkt == rec.active_thumbprint
            matches_grace = (
                rec.previous_thumbprint is not None
                and presented_jkt == rec.previous_thumbprint
                and now <= rec.previous_valid_until
            )
            if not (matches_active or matches_grace):
                raise DeviceAttestationError(f"Device {device_id!r} failed JWK thumbprint attestation")

            scopes = frozenset(requested_scopes) if requested_scopes is not None else rec.allowed_scopes
            if not scopes.issubset(rec.allowed_scopes):
                diff = sorted(scopes - rec.allowed_scopes)
                raise AuthorizationError(f"Device {device_id!r} requested unauthorized scopes: {diff}")

        return self._sts.issue_token(
            subject=f"device:{device_id}",
            ttl_seconds=self._default_ttl,
            audience=audience,
            scopes=scopes,
            tenant_id=rec.tenant_id,
            token_type=TokenType.DEVICE_ATTESTED.value,
            device_id=device_id,
            cnf={"jkt": presented_jkt},
            now_ts=now,
        )


class M2MServiceAuthorizer:
    """Explicit Zero Trust Service-to-Service Communication Matrix (deny-by-default)."""

    def __init__(self) -> None:
        self._allowed_edges: dict[tuple[str, str], frozenset[str]] = {}

    def allow(self, caller_client_id: str, target_service: str, allowed_scopes: set[str] | list[str]) -> None:
        self._allowed_edges[(caller_client_id, target_service)] = frozenset(allowed_scopes)

    def enforce(self, caller_client_id: str, target_service: str, required_scope: str) -> None:
        permitted = self._allowed_edges.get((caller_client_id, target_service))
        if permitted is None or required_scope not in permitted:
            raise AuthorizationError(
                f"Zero Trust service graph denied M2M call {caller_client_id!r} -> "
                f"{target_service!r} for scope {required_scope!r}"
            )


__all__ = ["DeviceRecord", "M2MServiceAuthorizer", "SigningKeyPair", "UnattendedDeviceRegistry"]

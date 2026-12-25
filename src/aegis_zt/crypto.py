"""Cryptographic primitives: RSA/ECDSA key management, RFC 7638 JWK thumbprints, and local STS signing."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm


def _b64url_uint(val: int) -> str:
    byte_length = max(1, (val.bit_length() + 7) // 8)
    raw = val.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_bytes(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def compute_jwk_thumbprint(jwk_dict: dict[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK thumbprint (`jkt`) for DPoP / proof-of-possession binding."""
    kty = jwk_dict.get("kty")
    if kty == "RSA":
        canonical = {"e": jwk_dict["e"], "kty": "RSA", "n": jwk_dict["n"]}
    elif kty == "EC":
        canonical = {
            "crv": jwk_dict["crv"],
            "kty": "EC",
            "x": jwk_dict["x"],
            "y": jwk_dict["y"],
        }
    else:
        raise ValueError(f"Unsupported JWK kty for RFC 7638 thumbprint: {kty!r}")

    serialized = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(serialized).digest()
    return _b64url_bytes(digest)


@dataclass
class SigningKeyPair:
    """Asymmetric signing keypair with automatic JWK export and RFC 7638 thumbprint."""

    kid: str
    algorithm: str
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
    created_at: int = field(default_factory=lambda: int(time.time()))

    @classmethod
    def generate_rsa(cls, kid: str | None = None, key_size: int = 2048) -> SigningKeyPair:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        return cls(kid=kid or f"rsa-{uuid.uuid4().hex[:10]}", algorithm="RS256", private_key=priv)

    @classmethod
    def generate_ec(cls, kid: str | None = None) -> SigningKeyPair:
        priv = ec.generate_private_key(ec.SECP256R1())
        return cls(kid=kid or f"ec-{uuid.uuid4().hex[:10]}", algorithm="ES256", private_key=priv)

    def public_jwk(self) -> dict[str, Any]:
        pub = self.private_key.public_key()
        if isinstance(self.private_key, rsa.RSAPrivateKey):
            jwk_str = RSAAlgorithm.to_jwk(pub)
        else:
            jwk_str = ECAlgorithm.to_jwk(pub)
        data = json.loads(jwk_str)
        data["kid"] = self.kid
        data["use"] = "sig"
        data["alg"] = self.algorithm
        return data

    @property
    def thumbprint(self) -> str:
        return compute_jwk_thumbprint(self.public_jwk())

    def private_pem(self) -> bytes:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )


class LocalSecurityTokenService:
    """Cryptographic OIDC / Internal STS Token Issuer supporting key rotation and JWKS publication.

    Used as the internal Zero Trust Security Token Service (STS) for RFC 8693 short-lived stage
    tokens, and as a high-fidelity multi-IdP authority (Auth0 / Entra ID) in integration tests.
    """

    def __init__(self, issuer: str, default_audience: str, initial_key: SigningKeyPair | None = None) -> None:
        self.issuer = issuer
        self.default_audience = default_audience
        active = initial_key or SigningKeyPair.generate_rsa()
        self._active_kid = active.kid
        self._keys: dict[str, SigningKeyPair] = {active.kid: active}

    @property
    def active_key(self) -> SigningKeyPair:
        return self._keys[self._active_kid]

    def rotate_signing_key(self, new_key: SigningKeyPair | None = None, retain_previous: bool = True) -> SigningKeyPair:
        """Rotate signing key while keeping previous public key in JWKS during overlap grace period."""
        nxt = new_key or SigningKeyPair.generate_rsa()
        if not retain_previous:
            self._keys.clear()
        self._keys[nxt.kid] = nxt
        self._active_kid = nxt.kid
        return nxt

    def retire_key(self, kid: str) -> None:
        if kid == self._active_kid:
            raise ValueError("Cannot retire currently active signing key; rotate first.")
        self._keys.pop(kid, None)

    def jwks(self) -> dict[str, list[dict[str, Any]]]:
        return {"keys": [kp.public_jwk() for kp in self._keys.values()]}

    def issue_token(
        self,
        *,
        subject: str,
        ttl_seconds: int = 600,
        audience: str | list[str] | None = None,
        scopes: list[str] | set[str] | frozenset[str] = (),
        permissions: list[str] | set[str] | frozenset[str] = (),
        roles: list[str] | set[str] | frozenset[str] = (),
        tenant_id: str = "tenant-default",
        token_type: str = "user_access",
        client_id: str | None = None,
        act: dict[str, Any] | None = None,
        cnf: dict[str, Any] | None = None,
        grant_id: str | None = None,
        device_id: str | None = None,
        extra_claims: dict[str, Any] | None = None,
        now_ts: int | None = None,
    ) -> str:
        now = now_ts if now_ts is not None else int(time.time())
        key = self.active_key
        payload: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject,
            "aud": audience or self.default_audience,
            "iat": now,
            "nbf": now,
            "exp": now + ttl_seconds,
            "jti": str(uuid.uuid4()),
            "scope": " ".join(sorted(scopes)),
            "permissions": sorted(permissions),
            "https://aegis.zt/roles": sorted(roles),
            "https://aegis.zt/tenant_id": tenant_id,
            "https://aegis.zt/token_type": token_type,
        }
        if client_id:
            payload["azp"] = client_id
            payload["client_id"] = client_id
        if act:
            payload["act"] = act
        if cnf:
            payload["cnf"] = cnf
        if grant_id:
            payload["grant_id"] = grant_id
        if device_id:
            payload["device_id"] = device_id
        if extra_claims:
            payload.update(extra_claims)

        return jwt.encode(
            payload,
            key.private_key,
            algorithm=key.algorithm,
            headers={"kid": key.kid, "typ": "at+jwt"},
        )

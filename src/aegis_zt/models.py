"""Core domain models, JWT claims contracts, and security exceptions."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ZeroTrustError(Exception):
    """Base exception for all Zero Trust authentication/authorization errors."""

    status_code: int = 401
    error_code: str = "unauthorized"

    def __init__(self, message: str, *, error_code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code


class AuthenticationError(ZeroTrustError):
    status_code = 401
    error_code = "invalid_token"


class TokenRevokedError(ZeroTrustError):
    status_code = 401
    error_code = "token_revoked"


class AuthorizationError(ZeroTrustError):
    status_code = 403
    error_code = "insufficient_privileges"


class ScopeAttenuationError(AuthorizationError):
    status_code = 403
    error_code = "scope_escalation_denied"


class DeviceAttestationError(AuthenticationError):
    status_code = 401
    error_code = "device_attestation_failed"


class TokenType(str, Enum):
    """Standardized Zero Trust token classifications."""

    USER_ACCESS = "user_access"
    M2M_CLIENT = "m2m_client"
    DELEGATED_JOB = "delegated_job"
    DEVICE_ATTESTED = "device_attested"


class MigrationMode(str, Enum):
    """Phased strangler-fig rollout modes for legacy microservice compatibility."""

    SHADOW_AUDIT = "shadow_audit"
    DUAL_ACCEPT = "dual_accept"
    STRICT_ZERO_TRUST = "strict_zero_trust"


class ActorClaim(BaseModel):
    """RFC 8693 Section 4.1 `act` (Actor) claim representing delegation chain."""

    model_config = ConfigDict(extra="allow", frozen=True)

    sub: str
    client_id: str | None = None
    act: ActorClaim | None = None

    def chain_depth(self) -> int:
        return 1 + (self.act.chain_depth() if self.act else 0)

    def actors(self) -> list[str]:
        result = [self.sub]
        if self.act:
            result.extend(self.act.actors())
        return result


class ConfirmationClaim(BaseModel):
    """RFC 7800 / RFC 9449 `cnf` proof-of-possession key confirmation claim."""

    model_config = ConfigDict(extra="allow", frozen=True)

    jkt: str | None = Field(default=None, description="SHA-256 JWK Thumbprint (RFC 7638)")
    x5t_s256: str | None = Field(default=None, alias="x5t#S256", description="mTLS cert SHA-256 thumbprint")


class PrincipalClaims(BaseModel):
    """Normalized Zero Trust principal contract across Auth0, Entra ID, and Internal STS."""

    model_config = ConfigDict(extra="allow", frozen=True)

    iss: str
    sub: str
    aud: list[str]
    exp: int
    iat: int
    nbf: int | None = None
    jti: str
    azp: str | None = None
    client_id: str | None = None
    tenant_id: str | None = None
    token_type: TokenType = TokenType.USER_ACCESS
    scopes: frozenset[str] = Field(default_factory=frozenset)
    permissions: frozenset[str] = Field(default_factory=frozenset)
    roles: frozenset[str] = Field(default_factory=frozenset)
    act: ActorClaim | None = None
    cnf: ConfirmationClaim | None = None
    grant_id: str | None = None
    device_id: str | None = None
    raw_claims: dict[str, Any] = Field(default_factory=dict)

    def has_scopes(self, required: set[str] | list[str] | tuple[str, ...]) -> bool:
        return set(required).issubset(self.scopes)

    def has_permissions(self, required: set[str] | list[str] | tuple[str, ...]) -> bool:
        return set(required).issubset(self.permissions)

    @property
    def is_delegated(self) -> bool:
        return self.act is not None or self.token_type == TokenType.DELEGATED_JOB


class ExecutionGrant(BaseModel):
    """Immutable authorization grant decoupling long-running (e.g. 20h) jobs from 10m user JWTs."""

    model_config = ConfigDict(frozen=True)

    grant_id: str
    job_id: str
    subject: str
    tenant_id: str
    authorized_worker_sub: str
    attenuated_scopes: frozenset[str]
    attenuated_permissions: frozenset[str]
    resource_arn: str
    created_at: int
    expires_at: int
    stage_token_ttl_seconds: int = 300
    original_token_jti: str

    def is_expired(self, now_ts: int | None = None) -> bool:
        now = now_ts if now_ts is not None else int(datetime.now(timezone.utc).timestamp())
        return now >= self.expires_at


class IssuerConfig(BaseModel):
    """Configuration for a trusted OIDC / OAuth 2.0 Identity Provider (Auth0, Entra ID, Internal STS)."""

    model_config = ConfigDict(frozen=True)

    issuer: str
    jwks_uri: str | None = None
    allowed_audiences: tuple[str, ...]
    allowed_algorithms: tuple[str, ...] = ("RS256", "ES256")
    permissions_claim: str = "permissions"
    roles_claim: str = "https://aegis.zt/roles"
    tenant_claim: str = "https://aegis.zt/tenant_id"
    clock_skew_seconds: int = 15

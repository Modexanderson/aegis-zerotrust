"""Aegis Zero Trust Security SDK — Auth0/Entra OIDC, RFC 8693 Token Exchange, M2M & CQRS."""

from aegis_zt.cqrs import (
    SecurityAuditProjection,
    SecurityEvent,
    SecurityEventStore,
    SecurityEventType,
)
from aegis_zt.crypto import LocalSecurityTokenService, SigningKeyPair, compute_jwk_thumbprint
from aegis_zt.delegation import DelegatedJobCoordinator
from aegis_zt.jwks import JWKSCache, ZeroTrustVerifier
from aegis_zt.m2m import DeviceRecord, M2MServiceAuthorizer, UnattendedDeviceRegistry
from aegis_zt.models import (
    ActorClaim,
    AuthenticationError,
    AuthorizationError,
    ConfirmationClaim,
    DeviceAttestationError,
    ExecutionGrant,
    IssuerConfig,
    MigrationMode,
    PrincipalClaims,
    ScopeAttenuationError,
    TokenRevokedError,
    TokenType,
    ZeroTrustError,
)
from aegis_zt.revocation import (
    InMemoryRevocationBus,
    InMemoryRevocationStore,
    RabbitMQRevocationBus,
    RedisRevocationStore,
    RevocationEventBus,
    RevocationSignal,
    RevocationStore,
)

__version__ = "1.0.0"

__all__ = [
    "ActorClaim",
    "AuthenticationError",
    "AuthorizationError",
    "ConfirmationClaim",
    "DelegatedJobCoordinator",
    "DeviceAttestationError",
    "DeviceRecord",
    "ExecutionGrant",
    "InMemoryRevocationBus",
    "InMemoryRevocationStore",
    "IssuerConfig",
    "JWKSCache",
    "LocalSecurityTokenService",
    "M2MServiceAuthorizer",
    "MigrationMode",
    "PrincipalClaims",
    "RabbitMQRevocationBus",
    "RedisRevocationStore",
    "RevocationEventBus",
    "RevocationSignal",
    "RevocationStore",
    "ScopeAttenuationError",
    "SecurityAuditProjection",
    "SecurityEvent",
    "SecurityEventStore",
    "SecurityEventType",
    "SigningKeyPair",
    "TokenRevokedError",
    "TokenType",
    "UnattendedDeviceRegistry",
    "ZeroTrustError",
    "ZeroTrustVerifier",
    "compute_jwk_thumbprint",
]

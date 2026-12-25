"""Reusable FastAPI Zero Trust Dependency Injection, Telemetry, and Phased Migration Support."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from aegis_zt.cqrs import SecurityEventStore, SecurityEventType
from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.models import (
    MigrationMode,
    PrincipalClaims,
    TokenType,
    ZeroTrustError,
)

_bearer_scheme = HTTPBearer(auto_error=False)


class FastAPIZeroTrust:
    """Drop-in Zero Trust guard for FastAPI microservices supporting Strangler-Fig migration."""

    def __init__(
        self,
        verifier: ZeroTrustVerifier,
        *,
        migration_mode: MigrationMode = MigrationMode.STRICT_ZERO_TRUST,
        legacy_gateway_secret: str | None = None,
        event_store: SecurityEventStore | None = None,
    ) -> None:
        self.verifier = verifier
        self.migration_mode = migration_mode
        self.legacy_gateway_secret = legacy_gateway_secret
        self.event_store = event_store

    def require_principal(
        self,
        *,
        scopes: list[str] | None = None,
        permissions: list[str] | None = None,
        allow_delegated: bool = True,
    ) -> Callable[..., PrincipalClaims]:
        async def _dependency(
            request: Request,
            response: Response,
            credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),  # noqa: B008
        ) -> PrincipalClaims:
            started = time.perf_counter()
            raw_pop_jwk = request.headers.get("X-Device-Public-JWK")
            pop_jwk: dict[str, Any] | None = json.loads(raw_pop_jwk) if raw_pop_jwk else None

            if credentials and credentials.scheme.lower() == "bearer":
                try:
                    principal = self.verifier.verify_token(
                        credentials.credentials,
                        required_scopes=scopes,
                        required_permissions=permissions,
                        expected_jwk_for_pop=pop_jwk,
                        allow_delegated=allow_delegated,
                    )
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    response.headers["X-Auth-Latency-Ms"] = f"{elapsed_ms:.3f}"
                    response.headers["X-ZeroTrust-Mode"] = self.migration_mode.value
                    self._audit("allow", principal.sub, request.url.path)
                    return principal
                except ZeroTrustError as exc:
                    if self.migration_mode == MigrationMode.SHADOW_AUDIT:
                        self._audit("shadow_warn", "shadow-unverified", request.url.path, reason=exc.message)
                        response.headers["X-ZeroTrust-Shadow-Warning"] = exc.error_code
                        return self._synthetic_legacy_principal(sub="shadow:anonymous")
                    self._audit("deny", "unauthenticated", request.url.path, reason=exc.message)
                    raise HTTPException(
                        status_code=exc.status_code,
                        detail={"error": exc.error_code, "message": exc.message},
                    ) from exc

            # Fallback evaluation during phased migration (DUAL_ACCEPT or SHADOW_AUDIT)
            if self.migration_mode == MigrationMode.DUAL_ACCEPT and self.legacy_gateway_secret:
                presented_secret = request.headers.get("X-Legacy-Gateway-Token")
                legacy_sub = request.headers.get("X-Legacy-User-Id")
                if presented_secret == self.legacy_gateway_secret and legacy_sub:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    response.headers["X-Auth-Latency-Ms"] = f"{elapsed_ms:.3f}"
                    response.headers["X-ZeroTrust-Mode"] = "dual_accept_legacy"
                    self._audit("allow", f"legacy:{legacy_sub}", request.url.path)
                    return self._synthetic_legacy_principal(sub=f"legacy:{legacy_sub}")

            if self.migration_mode == MigrationMode.SHADOW_AUDIT:
                self._audit("shadow_warn", "shadow:missing_token", request.url.path, reason="missing_bearer")
                response.headers["X-ZeroTrust-Shadow-Warning"] = "missing_bearer_token"
                return self._synthetic_legacy_principal(sub="shadow:anonymous")

            self._audit("deny", "missing_bearer", request.url.path, reason="missing_bearer_token")
            raise HTTPException(
                status_code=401,
                detail={"error": "missing_token", "message": "Authorization: Bearer <jwt> header required"},
            )

        return _dependency

    def _audit(self, outcome: str, actor: str, path: str, reason: str | None = None) -> None:
        if self.event_store is not None:
            self.event_store.append(
                event_type=SecurityEventType.AUTH_DECISION_AUDITED,
                aggregate_id=f"http:{path}",
                actor=actor,
                payload={"outcome": outcome, "path": path, "reason": reason},
            )

    @staticmethod
    def _synthetic_legacy_principal(sub: str) -> PrincipalClaims:
        now = int(time.time())
        return PrincipalClaims(
            iss="internal:legacy-migration-shim",
            sub=sub,
            aud=["internal"],
            exp=now + 60,
            iat=now,
            jti=f"legacy-{now}",
            token_type=TokenType.USER_ACCESS,
        )

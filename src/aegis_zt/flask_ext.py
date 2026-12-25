"""Reusable Flask Zero Trust Extension & Route Decorator for Legacy/Hybrid Microservices."""

from __future__ import annotations

import functools
import json
import time
from collections.abc import Callable
from typing import Any

from flask import Flask, Response, g, jsonify, make_response, request

from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.models import MigrationMode, PrincipalClaims, TokenType, ZeroTrustError


class FlaskZeroTrust:
    """Zero Trust authentication & authorization decorator for Flask microservices."""

    def __init__(
        self,
        verifier: ZeroTrustVerifier,
        *,
        app: Flask | None = None,
        migration_mode: MigrationMode = MigrationMode.STRICT_ZERO_TRUST,
        legacy_gateway_secret: str | None = None,
    ) -> None:
        self.verifier = verifier
        self.migration_mode = migration_mode
        self.legacy_gateway_secret = legacy_gateway_secret
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        app.extensions["aegis_zerotrust"] = self

    def require_auth(
        self,
        *,
        scopes: list[str] | None = None,
        permissions: list[str] | None = None,
        allow_delegated: bool = True,
    ) -> Callable[..., Any]:
        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(fn)
            def _wrapped(*args: Any, **kwargs: Any) -> Response:
                started = time.perf_counter()
                auth_header = request.headers.get("Authorization", "")
                raw_pop = request.headers.get("X-Device-Public-JWK")
                pop_jwk = json.loads(raw_pop) if raw_pop else None

                if auth_header.lower().startswith("bearer "):
                    raw_token = auth_header.split(" ", 1)[1].strip()
                    try:
                        principal = self.verifier.verify_token(
                            raw_token,
                            required_scopes=scopes,
                            required_permissions=permissions,
                            expected_jwk_for_pop=pop_jwk,
                            allow_delegated=allow_delegated,
                        )
                        g.principal = principal
                        resp = make_response(fn(*args, **kwargs))
                        resp.headers["X-Auth-Latency-Ms"] = f"{(time.perf_counter() - started) * 1000.0:.3f}"
                        return resp
                    except ZeroTrustError as exc:
                        if self.migration_mode == MigrationMode.SHADOW_AUDIT:
                            g.principal = self._legacy_principal("shadow:anonymous")
                            resp = make_response(fn(*args, **kwargs))
                            resp.headers["X-ZeroTrust-Shadow-Warning"] = exc.error_code
                            return resp
                        return make_response(
                            jsonify({"error": exc.error_code, "message": exc.message}),
                            exc.status_code,
                        )

                if self.migration_mode == MigrationMode.DUAL_ACCEPT and self.legacy_gateway_secret:
                    if request.headers.get(
                        "X-Legacy-Gateway-Token"
                    ) == self.legacy_gateway_secret and request.headers.get("X-Legacy-User-Id"):
                        g.principal = self._legacy_principal(f"legacy:{request.headers['X-Legacy-User-Id']}")
                        return make_response(fn(*args, **kwargs))

                if self.migration_mode == MigrationMode.SHADOW_AUDIT:
                    g.principal = self._legacy_principal("shadow:anonymous")
                    resp = make_response(fn(*args, **kwargs))
                    resp.headers["X-ZeroTrust-Shadow-Warning"] = "missing_bearer_token"
                    return resp

                return make_response(
                    jsonify({"error": "missing_token", "message": "Authorization: Bearer <jwt> required"}),
                    401,
                )

            return _wrapped

        return _decorator

    @staticmethod
    def _legacy_principal(sub: str) -> PrincipalClaims:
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

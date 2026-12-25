"""Reference Legacy Flask Microservice Migrated via `FlaskZeroTrust` Strangler-Fig Guard."""

from __future__ import annotations

from flask import Flask, g, jsonify

from aegis_zt.flask_ext import FlaskZeroTrust
from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.models import MigrationMode, PrincipalClaims


def create_legacy_billing_flask_app(
    verifier: ZeroTrustVerifier,
    *,
    migration_mode: MigrationMode = MigrationMode.DUAL_ACCEPT,
    legacy_gateway_secret: str | None = None,
) -> Flask:
    app = Flask(__name__)
    zt = FlaskZeroTrust(
        verifier,
        app=app,
        migration_mode=migration_mode,
        legacy_gateway_secret=legacy_gateway_secret,
    )

    @app.get("/legacy/invoices")
    @zt.require_auth(scopes=["invoices:read"], allow_delegated=False)
    def list_invoices():
        principal: PrincipalClaims = g.principal
        return jsonify(
            {
                "service": "legacy-billing-flask",
                "principal": principal.sub,
                "tenant_id": principal.tenant_id,
                "invoices": [{"id": "inv-2026-001", "status": "paid"}],
            }
        )

    @app.post("/legacy/warehouse/commit")
    @zt.require_auth(scopes=["warehouse:write"], allow_delegated=True)
    def commit_warehouse_batch():
        principal: PrincipalClaims = g.principal
        return jsonify(
            {
                "committed": True,
                "subject": principal.sub,
                "actor": principal.act.sub if principal.act else None,
                "grant_id": principal.grant_id,
            }
        )

    return app

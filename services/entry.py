"""ASGI entrypoint for container deployments (`uvicorn services.entry:app`)."""

from __future__ import annotations

import os

from aegis_zt.models import MigrationMode
from services.platform_gateway import create_gateway_app

_mode = MigrationMode(os.getenv("AEGIS_MIGRATION_MODE", MigrationMode.STRICT_ZERO_TRUST.value))
app, _context = create_gateway_app(
    migration_mode=_mode,
    legacy_gateway_secret=os.getenv("AEGIS_LEGACY_GATEWAY_SECRET"),
)

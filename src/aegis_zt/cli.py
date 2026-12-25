"""CLI entrypoint (`aegis-zt`) for 20-hour job delegation simulation and latency benchmarking."""

from __future__ import annotations

import statistics
import time

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis_zt.cqrs import SecurityAuditProjection, SecurityEventStore
from aegis_zt.crypto import LocalSecurityTokenService
from aegis_zt.delegation import DelegatedJobCoordinator
from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.models import IssuerConfig, TokenRevokedError, TokenType
from aegis_zt.revocation import InMemoryRevocationBus, InMemoryRevocationStore, RevocationSignal

console = Console()


@click.group()
def main() -> None:
    """Aegis Zero Trust Security Architecture CLI — Simulation & Latency Benchmarks."""


@main.command("simulate-20h-job")
def simulate_20h_job() -> None:
    """Simulate a 20-hour background job initiated by a 10-minute user JWT with mid-flight revocation."""
    auth0_idp = LocalSecurityTokenService(
        issuer="https://tenant.auth0.com/",
        default_audience="https://api.platform.internal",
    )
    internal_sts = LocalSecurityTokenService(
        issuer="https://sts.zerotrust.internal/",
        default_audience="https://api.platform.internal",
    )

    rev_store = InMemoryRevocationStore()
    rev_bus = InMemoryRevocationBus()
    event_store = SecurityEventStore()
    projection = SecurityAuditProjection(event_store)

    received_signals: list[RevocationSignal] = []
    rev_bus.subscribe(received_signals.append)

    verifier = ZeroTrustVerifier(
        issuers=[
            IssuerConfig(issuer=auth0_idp.issuer, allowed_audiences=(auth0_idp.default_audience,)),
            IssuerConfig(issuer=internal_sts.issuer, allowed_audiences=(internal_sts.default_audience,)),
        ],
        revocation_store=rev_store,
    )
    verifier.bind_local_jwks_provider(auth0_idp.issuer, auth0_idp.jwks)
    verifier.bind_local_jwks_provider(internal_sts.issuer, internal_sts.jwks)

    coordinator = DelegatedJobCoordinator(
        verifier=verifier,
        internal_sts=internal_sts,
        revocation_store=rev_store,
        event_store=event_store,
        revocation_bus=rev_bus,
    )

    t0 = 1_760_000_000
    # 1. User logs in via Auth0 -> receives 10-minute (600s) access token with broad permissions
    user_jwt = auth0_idp.issue_token(
        subject="auth0|user-elena-772",
        ttl_seconds=600,
        scopes=["jobs:submit", "datasets:read", "warehouse:write", "billing:admin"],
        permissions=["jobs:create", "datasets:export", "billing:delete"],
        tenant_id="org-enterprise-ca",
        now_ts=t0,
    )

    # 2. User submits a 20-hour (72,000s) ETL pipeline; grant attenuates out `billing:admin`!
    grant = coordinator.submit_job_grant(
        user_access_token=user_jwt,
        job_id="job-etl-20h-9901",
        authorized_worker_sub="client-eks-worker-pool@clients",
        requested_scopes=["datasets:read", "warehouse:write"],
        requested_permissions=["datasets:export"],
        resource_arn="arn:aws:s3:::enterprise-ca-lake/2026/*",
        expected_duration_seconds=20 * 3600,
        stage_token_ttl_seconds=300,
        now_ts=t0 + 15,
    )

    table = Table(title="Zero Trust 20-Hour Background Job Lifecycle (10-Min User JWT)")
    table.add_column("Elapsed", style="cyan", justify="right")
    table.add_column("User 10m JWT", style="magenta")
    table.add_column("Worker Checkpoint Action", style="white")
    table.add_column("Effective Scopes", style="green")
    table.add_column("Decision", style="bold")

    table.add_row(
        "t + 00h 00m",
        "VALID (TTL 585s)",
        f"Submit Job -> Grant {grant.grant_id}",
        "datasets:read, warehouse:write",
        "[green]GRANT ISSUED (billing:admin stripped)[/green]",
    )

    checkpoints = [
        (1, "stage-1-ingest", ["datasets:read"]),
        (4, "stage-2-transform", ["datasets:read"]),
        (7, "stage-3-aggregate", ["datasets:read", "warehouse:write"]),
        (12, "stage-4-publish", ["warehouse:write"]),
    ]

    for hour, stage_name, stage_scopes in checkpoints:
        ts = t0 + hour * 3600

        # At hour 10 (before the hour-12 checkpoint), Security Admin revokes user's permissions!
        if hour == 12:
            coordinator.revoke_user_permissions(
                "auth0|user-elena-772",
                actor="secops|admin-marcus",
                reason="enterprise_offboarding_immediate",
                now_ts=t0 + 10 * 3600,
            )

        worker_m2m = auth0_idp.issue_token(
            subject="client-eks-worker-pool@clients",
            ttl_seconds=300,
            scopes=["sts:token-exchange"],
            token_type=TokenType.M2M_CLIENT.value,
            client_id="client-eks-worker-pool",
            now_ts=ts,
        )

        try:
            stage_jwt = coordinator.exchange_stage_token(
                worker_m2m_token=worker_m2m,
                grant_id=grant.grant_id,
                stage_name=stage_name,
                stage_scopes=stage_scopes,
                now_ts=ts,
            )
            verified = verifier.verify_token(stage_jwt, required_scopes=stage_scopes, now_ts=ts + 30)
            actor_sub = verified.act.sub if verified.act else "none"
            table.add_row(
                f"t + {hour:02d}h 00m",
                "EXPIRED",
                f"RFC 8693 Exchange ({stage_name}, act={actor_sub})",
                ", ".join(sorted(verified.scopes)),
                "[green]ALLOW (5m Stage JWT)[/green]",
            )
        except TokenRevokedError as exc:
            table.add_row(
                f"t + {hour:02d}h 00m",
                "EXPIRED",
                f"RFC 8693 Exchange ({stage_name})",
                "-",
                f"[red]BLOCKED & ABORTED ({exc.error_code})[/red]",
            )

    console.print(table)
    chain_ok = event_store.verify_integrity()
    chain_badge = "[green]VERIFIED[/green]" if chain_ok else "[red]BROKEN[/red]"
    grant_view = projection.grants[grant.grant_id]
    console.print(
        Panel(
            f"[bold]CQRS Event Ledger Events:[/bold] {len(event_store.all_events())}  |  "
            f"[bold]SHA-256 Hash-Chain Integrity:[/bold] {chain_badge}\n"
            f"[bold]Stage Exchanges Completed:[/bold] {grant_view.exchange_count}  |  "
            f"[bold]Revocation Bus Fan-Out Signals:[/bold] {len(received_signals)}  |  "
            f"[bold]Final Grant State:[/bold] revoked={grant_view.revoked} ({grant_view.revoked_reason})",
            title="Zero Trust Audit & Revocation Summary",
            border_style="cyan",
        )
    )


@main.command("benchmark")
@click.option("--iterations", default=1000, show_default=True, help="Number of benchmark iterations.")
def benchmark(iterations: int) -> None:
    """Measure p50, p95, and p99 latency for JWT verification and RFC 8693 token exchange."""
    idp = LocalSecurityTokenService(
        issuer="https://tenant.auth0.com/",
        default_audience="https://api.platform.internal",
    )
    sts = LocalSecurityTokenService(
        issuer="https://sts.zerotrust.internal/",
        default_audience="https://api.platform.internal",
    )
    rev_store = InMemoryRevocationStore()
    event_store = SecurityEventStore()
    verifier = ZeroTrustVerifier(
        issuers=[
            IssuerConfig(issuer=idp.issuer, allowed_audiences=(idp.default_audience,)),
            IssuerConfig(issuer=sts.issuer, allowed_audiences=(sts.default_audience,)),
        ],
        revocation_store=rev_store,
    )
    verifier.bind_local_jwks_provider(idp.issuer, idp.jwks)
    verifier.bind_local_jwks_provider(sts.issuer, sts.jwks)

    coordinator = DelegatedJobCoordinator(
        verifier=verifier,
        internal_sts=sts,
        revocation_store=rev_store,
        event_store=event_store,
    )

    sample_jwt = idp.issue_token(
        subject="auth0|bench-user",
        ttl_seconds=600,
        scopes=["jobs:submit", "datasets:read"],
        permissions=["datasets:export"],
    )
    worker_jwt = idp.issue_token(
        subject="worker-pool@clients",
        ttl_seconds=600,
        scopes=["sts:token-exchange"],
        token_type=TokenType.M2M_CLIENT.value,
        client_id="worker-pool",
    )
    grant = coordinator.submit_job_grant(
        user_access_token=sample_jwt,
        job_id="bench-job",
        authorized_worker_sub="worker-pool@clients",
        requested_scopes=["datasets:read"],
        requested_permissions=["datasets:export"],
        resource_arn="arn:aws:s3:::bench/*",
    )

    # Warm JWKS cache
    verifier.verify_token(sample_jwt, required_scopes=["datasets:read"])

    verify_samples_ms: list[float] = []
    for _ in range(iterations):
        t_start = time.perf_counter()
        verifier.verify_token(sample_jwt, required_scopes=["datasets:read"])
        verify_samples_ms.append((time.perf_counter() - t_start) * 1000.0)

    exchange_samples_ms: list[float] = []
    exchange_iters = max(100, iterations // 4)
    for idx in range(exchange_iters):
        t_start = time.perf_counter()
        coordinator.exchange_stage_token(
            worker_m2m_token=worker_jwt,
            grant_id=grant.grant_id,
            stage_name=f"bench-{idx}",
        )
        exchange_samples_ms.append((time.perf_counter() - t_start) * 1000.0)

    def _pct(data: list[float], p: float) -> float:
        ordered = sorted(data)
        k = min(len(ordered) - 1, int(round((p / 100.0) * (len(ordered) - 1))))
        return ordered[k]

    tbl = Table(title=f"Zero Trust Auth Latency Benchmark ({iterations} verifications)")
    tbl.add_column("Operation", style="cyan")
    tbl.add_column("p50 (ms)", justify="right", style="green")
    tbl.add_column("p95 (ms)", justify="right", style="yellow")
    tbl.add_column("p99 (ms)", justify="right", style="magenta")
    tbl.add_column("Mean (ms)", justify="right")

    for label, samples in [
        ("RS256 JWT Verify + Cached JWKS + Revocation + RBAC", verify_samples_ms),
        ("RFC 8693 Stage Token Exchange + RS256 Sign + CQRS Hash", exchange_samples_ms),
    ]:
        tbl.add_row(
            label,
            f"{_pct(samples, 50):.3f}",
            f"{_pct(samples, 95):.3f}",
            f"{_pct(samples, 99):.3f}",
            f"{statistics.mean(samples):.3f}",
        )

    console.print(tbl)


if __name__ == "__main__":
    main()

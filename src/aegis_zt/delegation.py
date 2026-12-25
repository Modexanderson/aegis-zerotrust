"""RFC 8693 OAuth 2.0 Token Exchange & Execution Grant Engine for Long-Running (20h+) Jobs."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable

from aegis_zt.cqrs import SecurityEventStore, SecurityEventType
from aegis_zt.crypto import LocalSecurityTokenService
from aegis_zt.jwks import ZeroTrustVerifier
from aegis_zt.models import (
    AuthenticationError,
    AuthorizationError,
    ExecutionGrant,
    PrincipalClaims,
    ScopeAttenuationError,
    TokenRevokedError,
    TokenType,
)
from aegis_zt.revocation import RevocationEventBus, RevocationSignal, RevocationStore

LivePermissionChecker = Callable[[str], frozenset[str]]


class DelegatedJobCoordinator:
    """Decouples 20-hour background jobs from 10-minute user JWTs under Zero Trust invariants.

    Architecture invariants:
      1. User tokens remain short-lived (10 minutes) and are NEVER stored or replayed by workers.
      2. At job submission, the verified user token authorizes an immutable, strictly scope-attenuated
         `ExecutionGrant` bound to a specific `job_id`, `resource_arn`, and `authorized_worker_sub`.
      3. At each execution checkpoint, the worker authenticates with its M2M workload identity and
         exchanges `(worker_m2m_token, grant_id, stage_scopes)` via RFC 8693 Token Exchange for a
         short-lived (5-minute) Stage JWT carrying `sub = user` and `act = {"sub": worker}`.
      4. Every stage exchange re-checks both the real-time Revocation Plane AND optional live IdP
         permissions so revoking a user permission at hour 7 halts the job at the next checkpoint
         (and pushes an immediate RabbitMQ/bus abort signal to active workers).
    """

    def __init__(
        self,
        *,
        verifier: ZeroTrustVerifier,
        internal_sts: LocalSecurityTokenService,
        revocation_store: RevocationStore,
        event_store: SecurityEventStore,
        revocation_bus: RevocationEventBus | None = None,
        live_permission_checker: LivePermissionChecker | None = None,
        max_grant_ttl_seconds: int = 86_400,  # 24h ceiling (covers 20h batch jobs)
    ) -> None:
        self._verifier = verifier
        self._sts = internal_sts
        self._revocation = revocation_store
        self._events = event_store
        self._bus = revocation_bus
        self._live_perm_checker = live_permission_checker
        self._max_grant_ttl = max_grant_ttl_seconds
        self._lock = threading.RLock()
        self._grants: dict[str, ExecutionGrant] = {}

    def submit_job_grant(
        self,
        *,
        user_access_token: str,
        job_id: str,
        authorized_worker_sub: str,
        requested_scopes: set[str] | list[str],
        requested_permissions: set[str] | list[str],
        resource_arn: str,
        expected_duration_seconds: int = 72_000,  # 20 hours
        stage_token_ttl_seconds: int = 300,  # 5 minutes per stage token
        now_ts: int | None = None,
    ) -> ExecutionGrant:
        """Validate the user's live 10-minute JWT and mint a least-privilege ExecutionGrant."""
        now = now_ts if now_ts is not None else int(time.time())
        if expected_duration_seconds <= 0 or expected_duration_seconds > self._max_grant_ttl:
            raise AuthorizationError(
                f"Requested job duration {expected_duration_seconds}s exceeds policy max {self._max_grant_ttl}s"
            )

        user_principal = self._verifier.verify_token(
            user_access_token,
            required_scopes=["jobs:submit"],
            allow_delegated=False,
            now_ts=now,
        )

        req_scopes = frozenset(requested_scopes)
        req_perms = frozenset(requested_permissions)

        if not req_scopes:
            raise ScopeAttenuationError("ExecutionGrant must specify at least one explicit scope")

        # Strict Scope & Permission Attenuation: grant MUST be a subset of the submitting user's privileges
        escalated_scopes = req_scopes - user_principal.scopes
        if escalated_scopes:
            raise ScopeAttenuationError(
                f"Cannot delegate scopes not held by submitting principal: {sorted(escalated_scopes)}"
            )

        escalated_perms = req_perms - user_principal.permissions
        if escalated_perms:
            raise ScopeAttenuationError(
                f"Cannot delegate permissions not held by submitting principal: {sorted(escalated_perms)}"
            )

        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        grant = ExecutionGrant(
            grant_id=grant_id,
            job_id=job_id,
            subject=user_principal.sub,
            tenant_id=user_principal.tenant_id or "tenant-default",
            authorized_worker_sub=authorized_worker_sub,
            attenuated_scopes=req_scopes,
            attenuated_permissions=req_perms,
            resource_arn=resource_arn,
            created_at=now,
            expires_at=now + expected_duration_seconds,
            stage_token_ttl_seconds=stage_token_ttl_seconds,
            original_token_jti=user_principal.jti,
        )

        with self._lock:
            self._grants[grant_id] = grant

        self._events.append(
            event_type=SecurityEventType.GRANT_CREATED,
            aggregate_id=grant_id,
            actor=user_principal.sub,
            timestamp=now,
            payload={
                "job_id": job_id,
                "subject": user_principal.sub,
                "tenant_id": grant.tenant_id,
                "worker_sub": authorized_worker_sub,
                "scopes": sorted(req_scopes),
                "permissions": sorted(req_perms),
                "resource_arn": resource_arn,
                "expires_at": grant.expires_at,
                "source_jti": user_principal.jti,
            },
        )
        return grant

    def exchange_stage_token(
        self,
        *,
        worker_m2m_token: str,
        grant_id: str,
        stage_name: str,
        stage_scopes: set[str] | list[str] | None = None,
        stage_permissions: set[str] | list[str] | None = None,
        target_audience: str | None = None,
        now_ts: int | None = None,
    ) -> str:
        """RFC 8693 Token Exchange: issue a 5-min stage JWT to an authorized M2M worker."""
        now = now_ts if now_ts is not None else int(time.time())

        worker_principal = self._verifier.verify_token(
            worker_m2m_token,
            required_scopes=["sts:token-exchange"],
            allow_delegated=False,
            now_ts=now,
        )
        if worker_principal.token_type != TokenType.M2M_CLIENT:
            raise AuthorizationError("Only M2M workload identities may perform RFC 8693 stage token exchange")

        with self._lock:
            grant = self._grants.get(grant_id)
        if grant is None:
            raise AuthenticationError(f"Unknown execution grant: {grant_id!r}")

        if grant.is_expired(now):
            raise AuthenticationError(f"Execution grant {grant_id} expired at {grant.expires_at}")

        if worker_principal.sub != grant.authorized_worker_sub:
            raise AuthorizationError(f"Worker {worker_principal.sub!r} is not bound to execution grant {grant_id}")

        # Check revocation state of grant AND user subject (even hours after original 10-min JWT expired)
        revocation_reason = self._revocation.check_revoked(
            jti=f"exchange-check-{grant_id}",
            subject=grant.subject,
            issued_at=grant.created_at,
            grant_id=grant.grant_id,
        )
        if revocation_reason is not None:
            raise TokenRevokedError(f"Cannot mint stage token; grant or principal revoked ({revocation_reason})")

        # Optional live IdP permission check (e.g. user lost permission in Auth0/Entra mid-job)
        effective_req_scopes = frozenset(stage_scopes) if stage_scopes is not None else grant.attenuated_scopes
        effective_req_perms = (
            frozenset(stage_permissions) if stage_permissions is not None else grant.attenuated_permissions
        )

        if not effective_req_scopes.issubset(grant.attenuated_scopes):
            diff = sorted(effective_req_scopes - grant.attenuated_scopes)
            raise ScopeAttenuationError(f"Stage requested scopes outside ExecutionGrant envelope: {diff}")

        if not effective_req_perms.issubset(grant.attenuated_permissions):
            diff = sorted(effective_req_perms - grant.attenuated_permissions)
            raise ScopeAttenuationError(f"Stage requested permissions outside ExecutionGrant envelope: {diff}")

        if self._live_perm_checker is not None:
            live_perms = self._live_perm_checker(grant.subject)
            missing_live = effective_req_perms - live_perms
            if missing_live:
                self.revoke_grant(
                    grant_id,
                    actor="system:live-policy-evaluator",
                    reason=f"principal_lost_permissions:{sorted(missing_live)}",
                    now_ts=now,
                )
                raise TokenRevokedError(
                    f"User {grant.subject} no longer holds required permissions {sorted(missing_live)}"
                )

        # Cap stage token lifetime so it can never outlive the ExecutionGrant window
        ttl = min(grant.stage_token_ttl_seconds, max(1, grant.expires_at - now))

        stage_jwt = self._sts.issue_token(
            subject=grant.subject,
            ttl_seconds=ttl,
            audience=target_audience,
            scopes=effective_req_scopes,
            permissions=effective_req_perms,
            tenant_id=grant.tenant_id,
            token_type=TokenType.DELEGATED_JOB.value,
            client_id=worker_principal.client_id or worker_principal.sub,
            act={"sub": worker_principal.sub, "client_id": worker_principal.client_id or worker_principal.sub},
            grant_id=grant.grant_id,
            extra_claims={
                "job_id": grant.job_id,
                "job_stage": stage_name,
                "resource_arn": grant.resource_arn,
            },
            now_ts=now,
        )

        verified_stage: PrincipalClaims = self._verifier.verify_token(stage_jwt, now_ts=now)

        self._events.append(
            event_type=SecurityEventType.STAGE_TOKEN_EXCHANGED,
            aggregate_id=grant.grant_id,
            actor=worker_principal.sub,
            timestamp=now,
            payload={
                "job_id": grant.job_id,
                "stage_name": stage_name,
                "subject": grant.subject,
                "stage_jti": verified_stage.jti,
                "scopes": sorted(effective_req_scopes),
                "ttl_seconds": ttl,
            },
        )
        return stage_jwt

    def revoke_grant(
        self,
        grant_id: str,
        *,
        actor: str,
        reason: str = "manual_grant_revocation",
        now_ts: int | None = None,
    ) -> None:
        now = now_ts if now_ts is not None else int(time.time())
        self._revocation.revoke_grant(grant_id, reason=reason)
        self._events.append(
            event_type=SecurityEventType.GRANT_REVOKED,
            aggregate_id=grant_id,
            actor=actor,
            timestamp=now,
            payload={"reason": reason},
        )
        if self._bus is not None:
            self._bus.publish(RevocationSignal(kind="grant", target_id=grant_id, reason=reason, revoked_at=now))

    def revoke_user_permissions(
        self,
        subject: str,
        *,
        actor: str,
        reason: str = "user_role_or_permission_revoked",
        now_ts: int | None = None,
    ) -> None:
        """Immediately invalidate all in-flight stage tokens and future checkpoints for `subject`."""
        now = now_ts if now_ts is not None else int(time.time())
        self._revocation.revoke_subject(subject, revoked_before_ts=now + 1, reason=reason)
        self._events.append(
            event_type=SecurityEventType.SUBJECT_REVOKED,
            aggregate_id=subject,
            actor=actor,
            timestamp=now,
            payload={"reason": reason, "revoked_before_ts": now + 1},
        )
        if self._bus is not None:
            self._bus.publish(RevocationSignal(kind="subject", target_id=subject, reason=reason, revoked_at=now))

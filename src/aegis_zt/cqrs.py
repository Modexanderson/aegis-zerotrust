"""CQRS & Event-Sourcing Security Ledger with SHA-256 tamper-evident hash chaining."""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SecurityEventType(str, Enum):
    GRANT_CREATED = "GrantCreated"
    STAGE_TOKEN_EXCHANGED = "StageTokenExchanged"
    GRANT_REVOKED = "GrantRevoked"
    SUBJECT_REVOKED = "SubjectRevoked"
    TOKEN_JTI_REVOKED = "TokenJtiRevoked"
    DEVICE_REGISTERED = "DeviceRegistered"
    DEVICE_KEY_ROTATED = "DeviceKeyRotated"
    AUTH_DECISION_AUDITED = "AuthDecisionAudited"


@dataclass(frozen=True)
class SecurityEvent:
    """Immutable event-sourced record linked to the previous record via SHA-256."""

    sequence: int
    event_id: str
    event_type: SecurityEventType
    aggregate_id: str
    actor: str
    timestamp: int
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str

    @staticmethod
    def compute_hash(
        *,
        sequence: int,
        event_id: str,
        event_type: SecurityEventType,
        aggregate_id: str,
        actor: str,
        timestamp: int,
        payload: dict[str, Any],
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "aggregate_id": aggregate_id,
                "actor": actor,
                "event_id": event_id,
                "event_type": event_type.value,
                "payload": payload,
                "prev_hash": prev_hash,
                "sequence": sequence,
                "timestamp": timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def to_dynamodb_item(self) -> dict[str, Any]:
        """Serialize event into DynamoDB single-table Event Store format."""
        return {
            "PK": f"AGG#{self.aggregate_id}",
            "SK": f"SEQ#{self.sequence:012d}",
            "GSI1PK": f"TYPE#{self.event_type.value}",
            "GSI1SK": f"TS#{self.timestamp}#{self.event_id}",
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "event_hash": self.event_hash,
        }


GENESIS_HASH = "0" * 64


class SecurityEventStore:
    """Append-only event store dispatching events synchronously to CQRS read-model projections."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: list[SecurityEvent] = []
        self._subscribers: list[Callable[[SecurityEvent], None]] = []

    def subscribe(self, handler: Callable[[SecurityEvent], None]) -> None:
        with self._lock:
            self._subscribers.append(handler)

    def append(
        self,
        *,
        event_type: SecurityEventType,
        aggregate_id: str,
        actor: str,
        payload: dict[str, Any],
        timestamp: int | None = None,
    ) -> SecurityEvent:
        ts = timestamp if timestamp is not None else int(time.time())
        with self._lock:
            seq = len(self._events) + 1
            prev_hash = self._events[-1].event_hash if self._events else GENESIS_HASH
            event_id = str(uuid.uuid4())
            digest = SecurityEvent.compute_hash(
                sequence=seq,
                event_id=event_id,
                event_type=event_type,
                aggregate_id=aggregate_id,
                actor=actor,
                timestamp=ts,
                payload=payload,
                prev_hash=prev_hash,
            )
            event = SecurityEvent(
                sequence=seq,
                event_id=event_id,
                event_type=event_type,
                aggregate_id=aggregate_id,
                actor=actor,
                timestamp=ts,
                payload=payload,
                prev_hash=prev_hash,
                event_hash=digest,
            )
            self._events.append(event)
            subscribers = list(self._subscribers)

        for handler in subscribers:
            handler(event)
        return event

    def all_events(self) -> list[SecurityEvent]:
        with self._lock:
            return list(self._events)

    def stream_for_aggregate(self, aggregate_id: str) -> list[SecurityEvent]:
        with self._lock:
            return [e for e in self._events if e.aggregate_id == aggregate_id]

    def verify_integrity(self) -> bool:
        """Cryptographically verify the entire SHA-256 hash chain for tamper detection."""
        with self._lock:
            expected_prev = GENESIS_HASH
            for idx, ev in enumerate(self._events, start=1):
                if ev.sequence != idx or ev.prev_hash != expected_prev:
                    return False
                recomputed = SecurityEvent.compute_hash(
                    sequence=ev.sequence,
                    event_id=ev.event_id,
                    event_type=ev.event_type,
                    aggregate_id=ev.aggregate_id,
                    actor=ev.actor,
                    timestamp=ev.timestamp,
                    payload=ev.payload,
                    prev_hash=ev.prev_hash,
                )
                if recomputed != ev.event_hash:
                    return False
                expected_prev = ev.event_hash
            return True


@dataclass
class GrantReadModel:
    grant_id: str
    job_id: str
    subject: str
    worker_sub: str
    scopes: list[str]
    created_at: int
    expires_at: int
    revoked: bool = False
    revoked_reason: str | None = None
    exchange_count: int = 0
    last_exchanged_at: int | None = None
    issued_stage_jtis: list[str] = field(default_factory=list)


class SecurityAuditProjection:
    """CQRS Read-Model Projection materialized in real time from the SecurityEventStore."""

    def __init__(self, store: SecurityEventStore) -> None:
        self._lock = threading.RLock()
        self.grants: dict[str, GrantReadModel] = {}
        self.revoked_subjects: dict[str, str] = {}
        self.device_rotations: dict[str, int] = {}
        self.auth_decisions: dict[str, int] = {"allow": 0, "deny": 0, "shadow_warn": 0}
        store.subscribe(self.apply)

    def apply(self, event: SecurityEvent) -> None:
        with self._lock:
            p = event.payload
            if event.event_type == SecurityEventType.GRANT_CREATED:
                self.grants[event.aggregate_id] = GrantReadModel(
                    grant_id=event.aggregate_id,
                    job_id=p["job_id"],
                    subject=p["subject"],
                    worker_sub=p["worker_sub"],
                    scopes=list(p["scopes"]),
                    created_at=event.timestamp,
                    expires_at=p["expires_at"],
                )
            elif event.event_type == SecurityEventType.STAGE_TOKEN_EXCHANGED:
                grant = self.grants.get(event.aggregate_id)
                if grant:
                    grant.exchange_count += 1
                    grant.last_exchanged_at = event.timestamp
                    grant.issued_stage_jtis.append(p["stage_jti"])
            elif event.event_type == SecurityEventType.GRANT_REVOKED:
                grant = self.grants.get(event.aggregate_id)
                if grant:
                    grant.revoked = True
                    grant.revoked_reason = p.get("reason", "revoked")
            elif event.event_type == SecurityEventType.SUBJECT_REVOKED:
                self.revoked_subjects[event.aggregate_id] = p.get("reason", "permissions_revoked")
                for grant in self.grants.values():
                    if grant.subject == event.aggregate_id and not grant.revoked:
                        grant.revoked = True
                        grant.revoked_reason = f"cascade:{p.get('reason', 'subject_revoked')}"
            elif event.event_type == SecurityEventType.DEVICE_KEY_ROTATED:
                self.device_rotations[event.aggregate_id] = self.device_rotations.get(event.aggregate_id, 0) + 1
            elif event.event_type == SecurityEventType.AUTH_DECISION_AUDITED:
                outcome = p.get("outcome", "deny")
                self.auth_decisions[outcome] = self.auth_decisions.get(outcome, 0) + 1

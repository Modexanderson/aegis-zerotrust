"""Real-time Zero Trust Revocation Plane (In-Memory, Redis, and RabbitMQ AMQP Fan-Out)."""

from __future__ import annotations

import json
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RevocationSignal:
    """Broadcast signal emitted when a token, execution grant, or principal is revoked."""

    kind: str  # "jti" | "grant" | "subject"
    target_id: str
    reason: str
    revoked_at: int


class RevocationStore(ABC):
    """Low-latency revocation state plane checked during JWT verification and Token Exchange."""

    @abstractmethod
    def revoke_jti(self, jti: str, *, ttl_seconds: int = 3600, reason: str = "token_revoked") -> None: ...

    @abstractmethod
    def revoke_grant(self, grant_id: str, *, ttl_seconds: int = 86400, reason: str = "grant_revoked") -> None: ...

    @abstractmethod
    def revoke_subject(
        self,
        subject: str,
        *,
        revoked_before_ts: int | None = None,
        ttl_seconds: int = 86400,
        reason: str = "subject_permissions_revoked",
    ) -> None: ...

    @abstractmethod
    def check_revoked(
        self,
        *,
        jti: str,
        subject: str,
        issued_at: int,
        grant_id: str | None = None,
    ) -> str | None:
        """Return revocation reason if revoked, or None if active."""


class InMemoryRevocationStore(RevocationStore):
    """Thread-safe sub-microsecond in-memory revocation store for local runtime and unit testing."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._jtis: dict[str, tuple[float, str]] = {}
        self._grants: dict[str, tuple[float, str]] = {}
        self._subjects: dict[str, tuple[float, int, str]] = {}

    def revoke_jti(self, jti: str, *, ttl_seconds: int = 3600, reason: str = "token_revoked") -> None:
        with self._lock:
            self._jtis[jti] = (time.monotonic() + ttl_seconds, reason)

    def revoke_grant(self, grant_id: str, *, ttl_seconds: int = 86400, reason: str = "grant_revoked") -> None:
        with self._lock:
            self._grants[grant_id] = (time.monotonic() + ttl_seconds, reason)

    def revoke_subject(
        self,
        subject: str,
        *,
        revoked_before_ts: int | None = None,
        ttl_seconds: int = 86400,
        reason: str = "subject_permissions_revoked",
    ) -> None:
        cutoff = revoked_before_ts if revoked_before_ts is not None else int(time.time()) + 1
        with self._lock:
            self._subjects[subject] = (time.monotonic() + ttl_seconds, cutoff, reason)

    def check_revoked(
        self,
        *,
        jti: str,
        subject: str,
        issued_at: int,
        grant_id: str | None = None,
    ) -> str | None:
        now = time.monotonic()
        with self._lock:
            jti_entry = self._jtis.get(jti)
            if jti_entry and now < jti_entry[0]:
                return f"jti:{jti_entry[1]}"

            if grant_id:
                grant_entry = self._grants.get(grant_id)
                if grant_entry and now < grant_entry[0]:
                    return f"grant:{grant_entry[1]}"

            sub_entry = self._subjects.get(subject)
            if sub_entry and now < sub_entry[0]:
                _, cutoff_ts, reason = sub_entry
                if issued_at <= cutoff_ts:
                    return f"subject:{reason}"
        return None


class RedisRevocationStore(RevocationStore):
    """Production distributed Redis revocation store using single-roundtrip pipelined lookups."""

    def __init__(self, redis_client: Any, key_prefix: str = "aegis:rev:") -> None:
        self._redis = redis_client
        self._prefix = key_prefix

    def revoke_jti(self, jti: str, *, ttl_seconds: int = 3600, reason: str = "token_revoked") -> None:
        self._redis.setex(f"{self._prefix}jti:{jti}", ttl_seconds, reason)

    def revoke_grant(self, grant_id: str, *, ttl_seconds: int = 86400, reason: str = "grant_revoked") -> None:
        self._redis.setex(f"{self._prefix}grant:{grant_id}", ttl_seconds, reason)

    def revoke_subject(
        self,
        subject: str,
        *,
        revoked_before_ts: int | None = None,
        ttl_seconds: int = 86400,
        reason: str = "subject_permissions_revoked",
    ) -> None:
        cutoff = revoked_before_ts if revoked_before_ts is not None else int(time.time()) + 1
        payload = json.dumps({"cutoff": cutoff, "reason": reason})
        self._redis.setex(f"{self._prefix}sub:{subject}", ttl_seconds, payload)

    def check_revoked(
        self,
        *,
        jti: str,
        subject: str,
        issued_at: int,
        grant_id: str | None = None,
    ) -> str | None:
        pipe = self._redis.pipeline(transaction=False)
        pipe.get(f"{self._prefix}jti:{jti}")
        pipe.get(f"{self._prefix}sub:{subject}")
        if grant_id:
            pipe.get(f"{self._prefix}grant:{grant_id}")
        results = pipe.execute()

        jti_val = results[0]
        if jti_val:
            return f"jti:{jti_val.decode() if isinstance(jti_val, bytes) else jti_val}"

        if grant_id and results[2]:
            g_val = results[2]
            return f"grant:{g_val.decode() if isinstance(g_val, bytes) else g_val}"

        sub_val = results[1]
        if sub_val:
            raw = sub_val.decode() if isinstance(sub_val, bytes) else sub_val
            parsed = json.loads(raw)
            if issued_at <= int(parsed["cutoff"]):
                return f"subject:{parsed['reason']}"
        return None


class RevocationEventBus(ABC):
    """Asynchronous fan-out bus pushing revocation signals to active long-running workers."""

    @abstractmethod
    def publish(self, signal: RevocationSignal) -> None: ...

    @abstractmethod
    def subscribe(self, callback: Callable[[RevocationSignal], None]) -> None: ...


class InMemoryRevocationBus(RevocationEventBus):
    def __init__(self) -> None:
        self._subscribers: list[Callable[[RevocationSignal], None]] = []

    def publish(self, signal: RevocationSignal) -> None:
        for cb in list(self._subscribers):
            cb(signal)

    def subscribe(self, callback: Callable[[RevocationSignal], None]) -> None:
        self._subscribers.append(callback)


class RabbitMQRevocationBus(RevocationEventBus):
    """RabbitMQ fanout exchange adapter (`aegis.security.revocations`) for EKS worker pods."""

    def __init__(self, pika_connection: Any, exchange_name: str = "aegis.security.revocations") -> None:
        self._conn = pika_connection
        self._exchange = exchange_name
        self._channel = self._conn.channel()
        self._channel.exchange_declare(exchange=self._exchange, exchange_type="fanout", durable=True)

    def publish(self, signal: RevocationSignal) -> None:
        body = json.dumps(
            {
                "kind": signal.kind,
                "target_id": signal.target_id,
                "reason": signal.reason,
                "revoked_at": signal.revoked_at,
            }
        ).encode("utf-8")
        self._channel.basic_publish(exchange=self._exchange, routing_key="", body=body)

    def subscribe(self, callback: Callable[[RevocationSignal], None]) -> None:
        result = self._channel.queue_declare(queue="", exclusive=True)
        queue_name = result.method.queue
        self._channel.queue_bind(exchange=self._exchange, queue=queue_name)

        def _on_msg(_ch: Any, _method: Any, _props: Any, body: bytes) -> None:
            data = json.loads(body.decode("utf-8"))
            callback(
                RevocationSignal(
                    kind=data["kind"],
                    target_id=data["target_id"],
                    reason=data["reason"],
                    revoked_at=int(data["revoked_at"]),
                )
            )

        self._channel.basic_consume(queue=queue_name, on_message_callback=_on_msg, auto_ack=True)

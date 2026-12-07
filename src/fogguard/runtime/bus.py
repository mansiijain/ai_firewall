"""Pub/sub message bus abstractions (InMemoryBus + NatsJetStreamBus) with retries & DLQ."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

_LOGGER = logging.getLogger(__name__)


@dataclass
class BusEnvelope:
    """Typed pub/sub event carrying security metadata and idempotency key."""

    topic: str
    payload: dict[str, Any]
    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    message_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    idempotency_key: str | None = None
    security_label: str = "INTERNAL"
    integrity_level: str = "UNTRUSTED"
    attempt: int = 0
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_json_bytes(self) -> bytes:
        return json.dumps(asdict(self), separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> BusEnvelope:
        data = json.loads(raw.decode("utf-8"))
        return cls(**data)


MessageHandler = Callable[[BusEnvelope], Awaitable[None]]


class MessageBus(Protocol):
    """Protocol implemented by InMemoryBus and NatsJetStreamBus."""

    async def publish(self, envelope: BusEnvelope) -> None: ...

    async def subscribe(self, topic: str, handler: MessageHandler) -> None: ...

    async def close(self) -> None: ...


class InMemoryBus:
    """Async deterministic pub/sub bus with idempotency dedup, exponential jitter, and DLQ."""

    def __init__(
        self,
        *,
        max_retries: int = 2,
        base_backoff_s: float = 0.005,
        seed: int = 42,
    ) -> None:
        self._subscribers: dict[str, list[MessageHandler]] = defaultdict(list)
        self._seen_keys: set[str] = set()
        self.dlq: list[dict[str, Any]] = []
        self.published_count: int = 0
        self.dedup_skipped_count: int = 0
        self.delivered_count: int = 0
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.seed = seed

    async def subscribe(self, topic: str, handler: MessageHandler) -> None:
        self._subscribers[topic].append(handler)

    async def publish(self, envelope: BusEnvelope) -> None:
        self.published_count += 1
        if envelope.idempotency_key is not None:
            scoped_key = f"{envelope.topic}:{envelope.idempotency_key}"
            if scoped_key in self._seen_keys:
                self.dedup_skipped_count += 1
                return
            self._seen_keys.add(scoped_key)

        handlers = list(self._subscribers.get(envelope.topic, []))
        for handler in handlers:
            last_exc: Exception | None = None
            for attempt in range(self.max_retries + 1):
                envelope.attempt = attempt
                try:
                    await handler(envelope)
                    self.delivered_count += 1
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    if attempt < self.max_retries:
                        h = hashlib.blake2b(
                            f"{self.seed}:{envelope.message_id}:{attempt}".encode(),
                            digest_size=2,
                        ).digest()
                        jitter = (int.from_bytes(h, "big") / 65535.0) * self.base_backoff_s
                        delay = (self.base_backoff_s * (2**attempt)) + jitter
                        await asyncio.sleep(delay)
            if last_exc is not None:
                self.dlq.append(
                    {
                        "topic": envelope.topic,
                        "message_id": envelope.message_id,
                        "correlation_id": envelope.correlation_id,
                        "error": str(last_exc),
                        "attempts": envelope.attempt + 1,
                        "payload": envelope.payload,
                    }
                )

    async def close(self) -> None:
        self._subscribers.clear()


class NatsJetStreamBus:
    """NATS JetStream pub/sub bus adapter (used in Compose and k3s deployments)."""

    def __init__(
        self, servers: str = "nats://127.0.0.1:4222", stream_name: str = "FOGGUARD"
    ) -> None:
        self.servers = servers
        self.stream_name = stream_name
        self._nc: Any = None
        self._js: Any = None
        self._subs: list[Any] = []

    async def connect(self) -> None:
        import nats  # type: ignore[import-not-found]

        self._nc = await nats.connect(self.servers, connect_timeout=3)
        self._js = self._nc.jetstream()
        try:
            await self._js.add_stream(name=self.stream_name, subjects=["fogguard.>"])
        except Exception as exc:
            _LOGGER.debug("JetStream stream setup notice: %s", exc)

    async def publish(self, envelope: BusEnvelope) -> None:
        if self._js is None:
            await self.connect()
        await self._js.publish(envelope.topic, envelope.to_json_bytes())

    async def subscribe(self, topic: str, handler: MessageHandler) -> None:
        if self._js is None:
            await self.connect()

        async def _cb(msg: Any) -> None:
            env = BusEnvelope.from_json_bytes(msg.data)
            await handler(env)
            await msg.ack()

        sub = await self._js.subscribe(topic, cb=_cb)
        self._subs.append(sub)

    async def close(self) -> None:
        for sub in self._subs:
            await sub.unsubscribe()
        if self._nc is not None:
            await self._nc.close()
            self._nc = None
            self._js = None

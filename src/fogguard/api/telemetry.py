"""Live alert ring buffer, correlation ID helpers, and WebSocket event broadcaster."""

from __future__ import annotations

import logging
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("fogguard.api")


@dataclass
class AlertRingBuffer:
    """Bounded in-memory live alert & telemetry buffer for dashboard consumption."""

    max_items: int = 250
    alerts: deque[dict[str, Any]] = field(default_factory=deque)
    total_flows: int = 0
    total_attacks: int = 0

    def push(self, item: dict[str, Any]) -> None:
        self.total_flows += 1
        if float(item.get("attack_prob", 0.0)) >= 0.5:
            self.total_attacks += 1
        while len(self.alerts) >= self.max_items:
            self.alerts.popleft()
        self.alerts.append(item)

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        items = list(self.alerts)
        return list(reversed(items[-limit:]))


class WebSocketBroadcaster:
    """Thread-safe/async WebSocket client fanout manager."""

    def __init__(self) -> None:
        self.connections: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.connections.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.connections:
            self.connections.remove(ws)

    async def broadcast(self, event: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self.connections):
            try:
                await ws.send_json(event)
            except Exception as exc:
                logger.debug("Closing dead WebSocket subscriber: %s", exc)
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


def new_correlation_id() -> str:
    return uuid.uuid4().hex


def structured_log_event(
    *, correlation_id: str, tenant: str, action: str, latency_ms: float
) -> dict[str, Any]:
    return {
        "ts": datetime.now(UTC).isoformat(),
        "correlation_id": correlation_id,
        "tenant": tenant,
        "action": action,
        "latency_ms": round(latency_ms, 3),
    }

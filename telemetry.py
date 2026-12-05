"""Runtime telemetry, serverless billing/DoW metering, drift tracking, and SQLite persistence."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

# AWS Lambda-style unit pricing (us-east-1 baseline)
LAMBDA_COST_PER_GB_SEC = 0.0000166667
LAMBDA_COST_PER_REQ = 0.0000002
DEFAULT_MEMORY_MB = 512


def estimate_invocation_cost_usd(
    duration_ms: float, memory_mb: int = DEFAULT_MEMORY_MB
) -> float:
    """Estimate serverless invocation cost in USD from execution duration and memory."""
    billed_sec = max(duration_ms, 1.0) / 1000.0
    gb_seconds = (memory_mb / 1024.0) * billed_sec
    return LAMBDA_COST_PER_REQ + gb_seconds * LAMBDA_COST_PER_GB_SEC


class TelemetryStore:
    """Thread-safe sliding-window client telemetry and SQLite/JSONL audit store."""

    def __init__(
        self,
        db_path: str = "artifacts/runtime_telemetry.db",
        jsonl_path: str | None = None,
        memory_mb: int = DEFAULT_MEMORY_MB,
    ):
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.memory_mb = memory_mb
        self._lock = threading.Lock()

        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        if jsonl_path:
            Path(jsonl_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

        # Sliding 60s window per client: tuples of
        # (ts, payload_bytes, payload_hash, latency_ms, cost_usd, extreme_ratio)
        self._client_windows: dict[str, deque[tuple[float, int, str, float, float, float]]] = (
            defaultdict(deque)
        )
        self._action_counts: Counter[str] = Counter()
        self._latencies: deque[float] = deque(maxlen=1000)
        self._confidences: deque[float] = deque(maxlen=1000)
        self._z_magnitudes: deque[float] = deque(maxlen=1000)
        self._total_cost_usd = 0.0
        self._total_cost_saved_usd = 0.0
        self._hydrate_counters()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    client_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    action TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    dow_score REAL NOT NULL,
                    est_cost_usd REAL NOT NULL,
                    cost_saved_usd REAL NOT NULL,
                    reasons TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS blocklist (
                    client_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL
                );
                CREATE TABLE IF NOT EXISTS allowlist (
                    client_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    client_id TEXT NOT NULL,
                    predicted_label TEXT NOT NULL,
                    true_label TEXT NOT NULL,
                    action TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    features_json TEXT NOT NULL
                );
                """
            )

    def _hydrate_counters(self) -> None:
        cur = self._conn.cursor()
        for row in cur.execute("SELECT action, COUNT(*) AS n FROM events GROUP BY action"):
            self._action_counts[row["action"]] = int(row["n"])
        row = cur.execute(
            "SELECT COALESCE(SUM(est_cost_usd), 0) AS c, "
            "COALESCE(SUM(cost_saved_usd), 0) AS s FROM events"
        ).fetchone()
        if row:
            self._total_cost_usd = float(row["c"])
            self._total_cost_saved_usd = float(row["s"])

    def _prune_window(self, client_id: str, now: float) -> deque:
        win = self._client_windows[client_id]
        cutoff = now - 60.0
        while win and win[0][0] < cutoff:
            win.popleft()
        return win

    def get_client_snapshot(self, client_id: str, now: float | None = None) -> dict[str, Any]:
        """Return sliding-window runtime telemetry for a client without mutating counters."""
        now = time.time() if now is None else now
        with self._lock:
            win = self._prune_window(client_id, now)
            recent_10s = [e for e in win if e[0] >= now - 10.0]
            n60 = len(win)
            n10 = len(recent_10s)
            rps_10s = n10 / 10.0
            rps_60s = max(n60 / 60.0, 0.05)
            burst_ratio = rps_10s / rps_60s if n10 > 0 else 0.0

            hashes = [e[2] for e in win if e[2]]
            repeat_ratio = (
                1.0 - (len(set(hashes)) / len(hashes)) if len(hashes) >= 5 else 0.0
            )
            avg_payload = sum(e[1] for e in win) / n60 if n60 else 0.0
            avg_lat = sum(e[3] for e in win) / n60 if n60 else 0.0
            cost_60s = sum(e[4] for e in win)
            extreme_ratio = sum(e[5] for e in win) / n60 if n60 else 0.0

            return {
                "client_id": client_id,
                "requests_10s": n10,
                "requests_60s": n60,
                "rps_10s": round(rps_10s, 3),
                "burst_ratio": round(burst_ratio, 3),
                "avg_payload_bytes": round(avg_payload, 1),
                "avg_latency_ms": round(avg_lat, 3),
                "est_cost_usd_60s": cost_60s,
                "repeat_payload_ratio": round(repeat_ratio, 3),
                "extreme_value_ratio": round(extreme_ratio, 3),
            }

    def record_request(
        self,
        *,
        client_id: str,
        endpoint: str,
        payload_bytes: int,
        payload_hash: str,
        latency_ms: float,
        action: str,
        classification: str,
        confidence: float,
        dow_score: float,
        cost_saved_usd: float = 0.0,
        extreme_ratio: float = 0.0,
        reasons: list[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Record a request into sliding windows, SQLite events table, and optional JSONL."""
        now = time.time() if now is None else now
        reasons_list = reasons or []
        est_cost = estimate_invocation_cost_usd(latency_ms, self.memory_mb)

        with self._lock:
            win = self._prune_window(client_id, now)
            win.append((now, payload_bytes, payload_hash, latency_ms, est_cost, extreme_ratio))

            self._action_counts[action] += 1
            self._latencies.append(latency_ms)
            self._confidences.append(confidence)
            self._total_cost_usd += est_cost
            self._total_cost_saved_usd += cost_saved_usd

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO events (
                        ts, client_id, endpoint, payload_bytes, latency_ms,
                        action, classification, confidence, dow_score,
                        est_cost_usd, cost_saved_usd, reasons
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        client_id,
                        endpoint,
                        int(payload_bytes),
                        float(latency_ms),
                        action,
                        classification,
                        float(confidence),
                        float(dow_score),
                        float(est_cost),
                        float(cost_saved_usd),
                        json.dumps(reasons_list),
                    ),
                )

            event = {
                "ts": now,
                "src": client_id,
                "client_id": client_id,
                "endpoint": endpoint,
                "payload_bytes": payload_bytes,
                "latency_ms": round(latency_ms, 2),
                "action": action,
                "classification": classification,
                "confidence": round(confidence, 4),
                "dow_risk": round(dow_score, 4),
                "est_cost_usd": round(est_cost, 9),
                "cost_saved_usd": round(cost_saved_usd, 9),
                "reasons": reasons_list,
            }
            if self.jsonl_path:
                with open(self.jsonl_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event) + "\n")
            return event

    def record_drift_sample(self, mean_abs_z: float) -> None:
        with self._lock:
            self._z_magnitudes.append(float(mean_abs_z))

    def get_recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts, client_id, endpoint, latency_ms, action, classification,
                       confidence, dow_score, est_cost_usd, cost_saved_usd, reasons
                FROM events
                WHERE action != 'ALLOW'
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "ts": r["ts"],
                "src": r["client_id"],
                "client_id": r["client_id"],
                "endpoint": r["endpoint"],
                "latency_ms": round(float(r["latency_ms"]), 2),
                "action": r["action"],
                "classification": r["classification"],
                "confidence": round(float(r["confidence"]), 4),
                "dow_risk": round(float(r["dow_score"]), 4),
                "est_cost_usd": round(float(r["est_cost_usd"]), 9),
                "cost_saved_usd": round(float(r["cost_saved_usd"]), 9),
                "reasons": json.loads(r["reasons"]),
            }
            for r in rows
        ]

    def clear_alerts(self) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM events WHERE action != 'ALLOW'")
            for k in list(self._action_counts.keys()):
                if k != "ALLOW":
                    self._action_counts[k] = 0
            return cur.rowcount

    def upsert_block(
        self, client_id: str, reason: str, expires_at: float | None = None
    ) -> None:
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO blocklist (client_id, reason, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(client_id) DO UPDATE SET
                    reason = excluded.reason,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (client_id, reason, now, expires_at),
            )

    def remove_block(self, client_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM blocklist WHERE client_id = ?", (client_id,))
            return cur.rowcount > 0

    def get_active_blocks(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        now = time.time() if now is None else now
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "DELETE FROM blocklist WHERE expires_at IS NOT NULL AND expires_at <= ?",
                    (now,),
                )
            rows = self._conn.execute(
                "SELECT client_id, reason, created_at, expires_at FROM blocklist"
            ).fetchall()
        return {
            r["client_id"]: {
                "client_id": r["client_id"],
                "reason": r["reason"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
            }
            for r in rows
        }

    def add_allowlist(self, client_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO allowlist (client_id, created_at) VALUES (?, ?)",
                (client_id, time.time()),
            )
            self._conn.execute("DELETE FROM blocklist WHERE client_id = ?", (client_id,))

    def remove_allowlist(self, client_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM allowlist WHERE client_id = ?", (client_id,))
            return cur.rowcount > 0

    def get_allowlist(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT client_id FROM allowlist ORDER BY client_id").fetchall()
        return [r["client_id"] for r in rows]

    def record_feedback(
        self,
        *,
        client_id: str,
        predicted_label: str,
        true_label: str,
        action: str,
        notes: str = "",
        features: list[float] | None = None,
    ) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO feedback (
                    ts, client_id, predicted_label, true_label, action, notes, features_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    client_id,
                    predicted_label,
                    true_label,
                    action,
                    notes,
                    json.dumps(features or []),
                ),
            )
            return int(cur.lastrowid)

    def get_feedback(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, client_id, predicted_label, true_label, action, notes, features_json "
                "FROM feedback ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "ts": r["ts"],
                "client_id": r["client_id"],
                "predicted_label": r["predicted_label"],
                "true_label": r["true_label"],
                "action": r["action"],
                "notes": r["notes"],
                "features": json.loads(r["features_json"]),
            }
            for r in rows
        ]

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            lats = sorted(self._latencies)
            n_lat = len(lats)
            p50 = lats[n_lat // 2] if n_lat else 0.0
            p95 = lats[min(n_lat - 1, int(round(0.95 * (n_lat - 1))))] if n_lat else 0.0
            avg_conf = (
                sum(self._confidences) / len(self._confidences) if self._confidences else 0.0
            )
            mean_z = (
                sum(self._z_magnitudes) / len(self._z_magnitudes) if self._z_magnitudes else 0.0
            )
            total = sum(self._action_counts.values())
            return {
                "total_requests": total,
                "actions": dict(self._action_counts),
                "latency_p50_ms": round(p50, 3),
                "latency_p95_ms": round(p95, 3),
                "avg_confidence": round(avg_conf, 4),
                "mean_abs_feature_z": round(mean_z, 3),
                "total_est_cost_usd": round(self._total_cost_usd, 8),
                "total_cost_saved_usd": round(self._total_cost_saved_usd, 8),
            }

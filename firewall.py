"""Active AI Firewall Engine implementing Monitor-Analyse-Plan-Execute (MAPE) security controls."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import torch

from anomaly import RuntimeAnomalyDetector
from model import DCNNBiLSTM
from telemetry import TelemetryStore, estimate_invocation_cost_usd


@dataclass
class FirewallConfig:
    confidence_to_block: float = 0.60
    rate_capacity: float = 20.0
    rate_refill_per_sec: float = 5.0
    auto_block_strikes: int = 3
    block_ttl_seconds: float = 300.0
    clip_z: float | None = 10.0
    db_path: str = "artifacts/runtime_telemetry.db"
    jsonl_path: str | None = None
    model_version: str = "v1.0-cicids2017"


class TokenBucketLimiter:
    """Thread-safe per-client token-bucket rate limiter."""

    def __init__(self, capacity: float, refill_per_sec: float):
        self.capacity = capacity
        self.refill_per_sec = refill_per_sec
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_id: str, now: float | None = None) -> tuple[bool, float]:
        now = time.time() if now is None else now
        with self._lock:
            tokens, last_ts = self._buckets.get(client_id, (self.capacity, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.capacity, tokens + elapsed * self.refill_per_sec)
            if tokens >= 1.0:
                tokens -= 1.0
                self._buckets[client_id] = (tokens, now)
                return True, tokens
            self._buckets[client_id] = (tokens, now)
            return False, tokens


class FirewallEngine:
    """Combines DCNN-BiLSTM flow IDS, runtime DoW anomaly detection, and active mitigation."""

    def __init__(
        self,
        *,
        feature_names: list[str],
        classes: list[str],
        scaler: Any,
        encoder: Any,
        model: DCNNBiLSTM,
        training_metrics: dict[str, Any] | None = None,
        config: FirewallConfig | None = None,
    ):
        self.feature_names = feature_names
        self.classes = classes
        self.scaler = scaler
        self.encoder = encoder
        self.model = model
        self.training_metrics = training_metrics or {}
        self.config = config or FirewallConfig()

        self.telemetry = TelemetryStore(
            db_path=self.config.db_path, jsonl_path=self.config.jsonl_path
        )
        self.anomaly_detector = RuntimeAnomalyDetector()
        self.rate_limiter = TokenBucketLimiter(
            capacity=self.config.rate_capacity,
            refill_per_sec=self.config.rate_refill_per_sec,
        )
        self._strikes: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    @classmethod
    def from_artifacts(
        cls, artifacts_dir: str = "artifacts", config: FirewallConfig | None = None
    ) -> "FirewallEngine":
        art = Path(artifacts_dir)
        meta = json.loads((art / "meta.json").read_text(encoding="utf-8"))
        scaler = joblib.load(art / "scaler.pkl")
        encoder = joblib.load(art / "encoder.pkl")
        ckpt = torch.load(art / "sf_ids_model.pth", map_location="cpu", weights_only=True)
        model = DCNNBiLSTM(ckpt["num_features"], ckpt["num_classes"])
        model.load_state_dict(ckpt["state_dict"])
        model.eval()

        metrics_path = art / "metrics.json"
        training_metrics = (
            json.loads(metrics_path.read_text(encoding="utf-8"))
            if metrics_path.exists()
            else {}
        )
        cfg = config or FirewallConfig(
            db_path=str(art / "runtime_telemetry.db"),
            model_version=meta.get("model_version", "v1.0-cicids2017"),
        )
        return cls(
            feature_names=meta["feature_names"],
            classes=meta["classes"],
            scaler=scaler,
            encoder=encoder,
            model=model,
            training_metrics=training_metrics,
            config=cfg,
        )

    def to_vector(
        self,
        *,
        features: dict[str, float] | None = None,
        values: list[float] | None = None,
    ) -> np.ndarray:
        """Validate and convert dict or list payload into a finite (1, F) float64 vector."""
        if values is not None and features is not None:
            raise ValueError("Send either 'features' or 'values', not both")
        if values is not None:
            if len(values) != len(self.feature_names):
                raise ValueError(
                    f"Expected {len(self.feature_names)} values, got {len(values)}"
                )
            arr = np.asarray(values, dtype=np.float64).reshape(1, -1)
        elif features is not None:
            missing = [f for f in self.feature_names if f not in features]
            if missing:
                raise ValueError(f"Missing {len(missing)} features, e.g. {missing[:3]}")
            arr = np.asarray(
                [[features[f] for f in self.feature_names]], dtype=np.float64
            )
        else:
            raise ValueError("Send 'features' (dict) or 'values' (list)")

        if not np.isfinite(arr).all():
            raise ValueError("Input contains non-finite (NaN or Inf) feature values")
        return arr

    def _is_allowlisted(self, client_id: str) -> bool:
        return client_id in set(self.telemetry.get_allowlist())

    def _register_strike(self, client_id: str, reason: str, now: float) -> bool:
        with self._lock:
            self._strikes[client_id] += 1
            if self._strikes[client_id] >= self.config.auto_block_strikes:
                self.telemetry.upsert_block(
                    client_id,
                    reason=reason,
                    expires_at=now + self.config.block_ttl_seconds,
                )
                return True
        return False

    def block_client(
        self, client_id: str, reason: str = "Manual block", ttl_seconds: float | None = None
    ) -> None:
        expires = (time.time() + ttl_seconds) if ttl_seconds is not None else None
        self.telemetry.upsert_block(client_id, reason=reason, expires_at=expires)

    def unblock_client(self, client_id: str) -> bool:
        with self._lock:
            self._strikes.pop(client_id, None)
        return self.telemetry.remove_block(client_id)

    def allow_client(self, client_id: str) -> None:
        with self._lock:
            self._strikes.pop(client_id, None)
        self.telemetry.add_allowlist(client_id)

    def evaluate_flow(
        self,
        vector: np.ndarray,
        *,
        client_id: str | None = None,
        endpoint: str = "/predict",
        auto_block: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Run active perimeter check + DCNN-BiLSTM flow classification + telemetry logging."""
        now = time.time() if now is None else now
        cid = client_id or "anonymous"
        t0 = time.perf_counter()
        payload_bytes = int(vector.nbytes)
        payload_hash = hashlib.sha256(vector.tobytes()).hexdigest()[:16]

        allowlisted = self._is_allowlisted(cid)
        active_blocks = self.telemetry.get_active_blocks(now=now)
        if not allowlisted and cid in active_blocks:
            latency = (time.perf_counter() - t0) * 1000.0
            saved = estimate_invocation_cost_usd(5.0)
            reasons = [f"Active perimeter block: {active_blocks[cid]['reason']}"]
            self.telemetry.record_request(
                client_id=cid,
                endpoint=endpoint,
                payload_bytes=payload_bytes,
                payload_hash=payload_hash,
                latency_ms=latency,
                action="BLOCK",
                classification="BLOCKED_IP",
                confidence=1.0,
                dow_score=1.0,
                cost_saved_usd=saved,
                reasons=reasons,
                now=now,
            )
            return {
                "classification": "BLOCKED_IP",
                "confidence": 1.0,
                "action": "BLOCK",
                "latency_ms": round(latency, 2),
                "dow_risk": 1.0,
                "anomaly_score": 1.0,
                "cost_saved_usd": round(saved, 9),
                "reasons": reasons,
                "enforced": True,
                "isolated": False,
                "http_status": 403,
            }

        scaled = self.scaler.transform(vector)
        mean_abs_z = float(np.mean(np.abs(scaled)))
        extreme_ratio = float(np.mean(np.abs(scaled) > 8.0))
        self.telemetry.record_drift_sample(mean_abs_z)

        if self.config.clip_z is not None:
            scaled = np.clip(scaled, -self.config.clip_z, self.config.clip_z)

        x = torch.tensor(scaled, dtype=torch.float32)
        with torch.no_grad():
            probs = torch.softmax(self.model(x), dim=1)[0]
        idx = int(probs.argmax())
        label = str(self.encoder.inverse_transform([idx])[0])
        conf = float(probs[idx])
        malicious = label.upper() != "BENIGN"

        snap = self.telemetry.get_client_snapshot(cid, now=now)
        snap["extreme_value_ratio"] = max(snap.get("extreme_value_ratio", 0.0), extreme_ratio)
        anomaly = self.anomaly_detector.score(snap)

        reasons = list(anomaly.reasons)
        if malicious:
            reasons.insert(0, f"DCNN-BiLSTM detected '{label}' ({conf:.1%} confidence)")

        if malicious and conf >= self.config.confidence_to_block:
            action = "BLOCK"
            if auto_block and not allowlisted:
                self._register_strike(cid, f"Repeated {label} detections", now)
        elif malicious:
            action = "REVIEW"
        elif not allowlisted and anomaly.is_anomalous:
            action = "REVIEW"
        else:
            action = "ALLOW"

        latency = (time.perf_counter() - t0) * 1000.0
        saved = estimate_invocation_cost_usd(5.0) if action == "BLOCK" else 0.0
        self.telemetry.record_request(
            client_id=cid,
            endpoint=endpoint,
            payload_bytes=payload_bytes,
            payload_hash=payload_hash,
            latency_ms=latency,
            action=action,
            classification=label,
            confidence=conf,
            dow_score=anomaly.dow_risk_score,
            cost_saved_usd=saved,
            extreme_ratio=extreme_ratio,
            reasons=reasons,
            now=now,
        )
        return {
            "classification": label,
            "confidence": round(conf, 4),
            "action": action,
            "latency_ms": round(latency, 2),
            "dow_risk": anomaly.dow_risk_score,
            "anomaly_score": anomaly.anomaly_score,
            "cost_saved_usd": round(saved, 9),
            "reasons": reasons,
            "enforced": False,
            "isolated": False,
            "http_status": 200,
        }

    def evaluate_protected_ml(
        self,
        *,
        inputs: list[float],
        client_id: str | None = None,
        endpoint: str = "/v1/ml/infer",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Protect a target serverless ML workload with rate limits, DoW detection, and isolation."""
        now = time.time() if now is None else now
        cid = client_id or "anonymous"
        t0 = time.perf_counter()

        arr = np.asarray(inputs, dtype=np.float64)
        if arr.size == 0 or not np.isfinite(arr).all():
            raise ValueError("Protected ML inputs must be a non-empty list of finite numbers")

        payload_bytes = int(arr.nbytes)
        payload_hash = hashlib.sha256(arr.tobytes()).hexdigest()[:16]
        extreme_ratio = float(np.mean(np.abs(arr) > 1e4))
        allowlisted = self._is_allowlisted(cid)

        # 1. Active blocklist short-circuit
        active_blocks = self.telemetry.get_active_blocks(now=now)
        if not allowlisted and cid in active_blocks:
            latency = (time.perf_counter() - t0) * 1000.0
            saved = estimate_invocation_cost_usd(25.0)
            reasons = [f"Active perimeter block: {active_blocks[cid]['reason']}"]
            self.telemetry.record_request(
                client_id=cid,
                endpoint=endpoint,
                payload_bytes=payload_bytes,
                payload_hash=payload_hash,
                latency_ms=latency,
                action="BLOCK",
                classification="BLOCKED_IP",
                confidence=1.0,
                dow_score=1.0,
                cost_saved_usd=saved,
                extreme_ratio=extreme_ratio,
                reasons=reasons,
                now=now,
            )
            return {
                "action": "BLOCK",
                "threat_type": "Blocked-Client",
                "dow_risk": 1.0,
                "anomaly_score": 1.0,
                "prediction": None,
                "isolated": False,
                "enforced": True,
                "cost_saved_usd": round(saved, 9),
                "latency_ms": round(latency, 2),
                "reasons": reasons,
                "http_status": 403,
            }

        # 2. Token-bucket rate limit check
        rate_ok, _ = self.rate_limiter.allow(cid, now=now)
        snap = self.telemetry.get_client_snapshot(cid, now=now)
        snap["extreme_value_ratio"] = max(snap.get("extreme_value_ratio", 0.0), extreme_ratio)
        snap["avg_payload_bytes"] = max(snap.get("avg_payload_bytes", 0.0), float(payload_bytes))
        anomaly = self.anomaly_detector.score(snap)
        reasons = list(anomaly.reasons)

        if not allowlisted and not rate_ok:
            reasons.insert(0, "Token-bucket rate limit exceeded")
            auto_banned = self._register_strike(cid, "Rate-limit / Denial-of-Wallet flood", now)
            action = "BLOCK" if auto_banned else "THROTTLE"
            http_status = 403 if auto_banned else 429
            saved = estimate_invocation_cost_usd(25.0)
            latency = (time.perf_counter() - t0) * 1000.0
            self.telemetry.record_request(
                client_id=cid,
                endpoint=endpoint,
                payload_bytes=payload_bytes,
                payload_hash=payload_hash,
                latency_ms=latency,
                action=action,
                classification="Denial-of-Wallet",
                confidence=max(0.85, anomaly.dow_risk_score),
                dow_score=max(0.85, anomaly.dow_risk_score),
                cost_saved_usd=saved,
                extreme_ratio=extreme_ratio,
                reasons=reasons,
                now=now,
            )
            return {
                "action": action,
                "threat_type": "Denial-of-Wallet",
                "dow_risk": round(max(0.85, anomaly.dow_risk_score), 4),
                "anomaly_score": anomaly.anomaly_score,
                "prediction": None,
                "isolated": False,
                "enforced": True,
                "cost_saved_usd": round(saved, 9),
                "latency_ms": round(latency, 2),
                "reasons": reasons,
                "http_status": http_status,
            }

        # 3. Payload / runtime anomaly isolation (skips expensive downstream ML inference)
        if not allowlisted and (extreme_ratio >= 0.25 or anomaly.is_anomalous):
            self._register_strike(cid, f"Runtime anomaly: {anomaly.threat_type}", now)
            saved = estimate_invocation_cost_usd(25.0)
            latency = (time.perf_counter() - t0) * 1000.0
            self.telemetry.record_request(
                client_id=cid,
                endpoint=endpoint,
                payload_bytes=payload_bytes,
                payload_hash=payload_hash,
                latency_ms=latency,
                action="ISOLATE",
                classification=anomaly.threat_type,
                confidence=anomaly.dow_risk_score,
                dow_score=anomaly.dow_risk_score,
                cost_saved_usd=saved,
                extreme_ratio=extreme_ratio,
                reasons=reasons or ["Out-of-bounds or anomalous payload routed to sandbox"],
                now=now,
            )
            return {
                "action": "ISOLATE",
                "threat_type": anomaly.threat_type,
                "dow_risk": anomaly.dow_risk_score,
                "anomaly_score": anomaly.anomaly_score,
                "prediction": {"sandboxed": True, "score": 0.0},
                "isolated": True,
                "enforced": True,
                "cost_saved_usd": round(saved, 9),
                "latency_ms": round(latency, 2),
                "reasons": reasons or ["Out-of-bounds or anomalous payload routed to sandbox"],
                "http_status": 200,
            }

        # 4. Execute protected target ML workload (lightweight scoring model)
        raw_score = float(np.tanh(np.mean(arr)))
        prediction = {
            "risk_probability": round(0.5 * (raw_score + 1.0), 4),
            "label": "HIGH_RISK" if raw_score > 0.2 else "NORMAL",
        }
        latency = (time.perf_counter() - t0) * 1000.0
        self.telemetry.record_request(
            client_id=cid,
            endpoint=endpoint,
            payload_bytes=payload_bytes,
            payload_hash=payload_hash,
            latency_ms=latency,
            action="ALLOW",
            classification="BENIGN",
            confidence=round(1.0 - anomaly.dow_risk_score, 4),
            dow_score=anomaly.dow_risk_score,
            cost_saved_usd=0.0,
            extreme_ratio=extreme_ratio,
            reasons=reasons,
            now=now,
        )
        return {
            "action": "ALLOW",
            "threat_type": "NORMAL",
            "dow_risk": anomaly.dow_risk_score,
            "anomaly_score": anomaly.anomaly_score,
            "prediction": prediction,
            "isolated": False,
            "enforced": False,
            "cost_saved_usd": 0.0,
            "latency_ms": round(latency, 2),
            "reasons": reasons,
            "http_status": 200,
        }

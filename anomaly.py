"""Runtime API & Denial-of-Wallet (DoW) anomaly detector using IsolationForest + statistical rules."""
from __future__ import annotations

from dataclasses import dataclass
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


RUNTIME_FEATURE_KEYS = (
    "rps_10s",
    "burst_ratio",
    "avg_payload_bytes",
    "avg_latency_ms",
    "est_cost_usd_60s",
    "repeat_payload_ratio",
    "extreme_value_ratio",
)


@dataclass(frozen=True)
class AnomalyResult:
    anomaly_score: float
    dow_risk_score: float
    is_anomalous: bool
    threat_type: str
    reasons: list[str]


class RuntimeAnomalyDetector:
    """Combines a scaled IsolationForest on normal runtime telemetry with DoW risk rules."""

    def __init__(self, random_state: int = 42):
        rng = np.random.RandomState(random_state)
        n = 500
        # Include cold/first-request (0s) and typical healthy traffic profiles
        baseline = np.column_stack(
            [
                rng.uniform(0.0, 3.0, n),         # rps_10s
                rng.uniform(0.0, 2.5, n),         # burst_ratio
                rng.uniform(0.0, 4096.0, n),      # avg_payload_bytes
                rng.uniform(0.0, 25.0, n),        # avg_latency_ms
                rng.uniform(0.0, 5e-4, n),        # est_cost_usd_60s
                rng.uniform(0.0, 0.25, n),        # repeat_payload_ratio
                rng.uniform(0.0, 0.05, n),        # extreme_value_ratio
            ]
        )
        # Ensure pure zero-history first-request vectors are well represented in-distribution
        zeros = np.zeros((30, len(RUNTIME_FEATURE_KEYS)), dtype=np.float64)
        baseline = np.vstack([baseline, zeros])

        self._scaler = StandardScaler()
        scaled = self._scaler.fit_transform(baseline)
        self._model = IsolationForest(
            n_estimators=100, contamination=0.02, random_state=random_state
        )
        self._model.fit(scaled)

    def _extract_vector(self, snapshot: dict) -> np.ndarray:
        return np.asarray(
            [[float(snapshot.get(k, 0.0)) for k in RUNTIME_FEATURE_KEYS]],
            dtype=np.float64,
        )

    def score(self, snapshot: dict) -> AnomalyResult:
        """Evaluate runtime client snapshot for DoW bursts, extraction probes, or payload abuse."""
        vec = self._extract_vector(snapshot)
        raw_df = float(self._model.decision_function(self._scaler.transform(vec))[0])
        # decision_function > 0 for inliers, < 0 for outliers
        ml_anomaly = float(np.clip(0.5 - raw_df * 2.5, 0.0, 1.0))

        rps = float(snapshot.get("rps_10s", 0.0))
        burst = float(snapshot.get("burst_ratio", 0.0))
        payload_bytes = float(snapshot.get("avg_payload_bytes", 0.0))
        cost_60s = float(snapshot.get("est_cost_usd_60s", 0.0))
        repeat_ratio = float(snapshot.get("repeat_payload_ratio", 0.0))
        extreme_ratio = float(snapshot.get("extreme_value_ratio", 0.0))

        reasons: list[str] = []
        rule_risk = 0.0

        if rps >= 10.0:
            rule_risk = max(rule_risk, min(1.0, rps / 25.0))
            reasons.append(f"High request rate ({rps:.1f} req/s) — Denial-of-Wallet risk")
        if burst >= 4.0 and rps >= 3.0:
            rule_risk = max(rule_risk, min(1.0, burst / 8.0))
            reasons.append(f"Traffic burst spike ({burst:.1f}x baseline)")
        if cost_60s >= 0.005:
            rule_risk = max(rule_risk, min(1.0, cost_60s / 0.02))
            reasons.append(f"Elevated 60s serverless billing rate (${cost_60s:.4f})")
        if repeat_ratio >= 0.75:
            rule_risk = max(rule_risk, 0.65)
            reasons.append(f"Repeated identical payloads ({repeat_ratio:.0%}) — possible probing")
        if extreme_ratio >= 0.3:
            rule_risk = max(rule_risk, 0.75)
            reasons.append(f"Extreme out-of-distribution tensor values ({extreme_ratio:.0%})")
        if payload_bytes >= 32768:
            rule_risk = max(rule_risk, 0.65)
            reasons.append(f"Oversized payload ({payload_bytes:.0f} bytes)")

        if raw_df < -0.05 and not reasons:
            reasons.append(f"Runtime IsolationForest anomaly (score={ml_anomaly:.2f})")

        dow_risk = float(np.clip(max(rule_risk, 0.65 * ml_anomaly + 0.35 * rule_risk), 0.0, 1.0))
        is_anomalous = dow_risk >= 0.60 or len(reasons) > 0

        if rps >= 10.0 or cost_60s >= 0.005 or (burst >= 4.0 and rps >= 3.0):
            threat_type = "Denial-of-Wallet"
        elif repeat_ratio >= 0.75:
            threat_type = "Model-Extraction-Probe"
        elif extreme_ratio >= 0.3 or payload_bytes >= 32768:
            threat_type = "Adversarial-Payload"
        elif is_anomalous:
            threat_type = "Runtime-Anomaly"
        else:
            threat_type = "NORMAL"

        return AnomalyResult(
            anomaly_score=round(ml_anomaly, 4),
            dow_risk_score=round(dow_risk, 4),
            is_anomalous=is_anomalous,
            threat_type=threat_type,
            reasons=reasons,
        )

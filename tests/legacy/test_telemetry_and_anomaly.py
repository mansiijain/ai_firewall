"""Tests for runtime telemetry, Denial-of-Wallet cost metering, and anomaly detection."""
import numpy as np
import pytest

from telemetry import TelemetryStore, estimate_invocation_cost_usd
from anomaly import RuntimeAnomalyDetector


def test_cost_estimation_scales_with_duration_and_memory():
    c_fast = estimate_invocation_cost_usd(duration_ms=2.0, memory_mb=512)
    c_slow = estimate_invocation_cost_usd(duration_ms=200.0, memory_mb=1024)
    assert c_fast > 0.0
    assert c_slow > c_fast * 10


def test_telemetry_tracks_sliding_window_rps_and_cost(tmp_path):
    store = TelemetryStore(db_path=str(tmp_path / "telemetry.db"))
    now = 1000.0
    for i in range(15):
        store.record_request(
            client_id="10.0.0.5",
            endpoint="/v1/ml/infer",
            payload_bytes=256,
            payload_hash=f"h{i}",
            latency_ms=4.0,
            action="ALLOW",
            classification="BENIGN",
            confidence=0.98,
            dow_score=0.05,
            cost_saved_usd=0.0,
            now=now + i * 0.1,
        )

    snap = store.get_client_snapshot("10.0.0.5", now=now + 1.5)
    assert snap["requests_10s"] == 15
    assert snap["rps_10s"] == pytest.approx(1.5, rel=0.05)
    assert snap["avg_latency_ms"] == pytest.approx(4.0, rel=0.05)
    assert snap["est_cost_usd_60s"] > 0.0

    summary = store.get_summary()
    assert summary["total_requests"] == 15
    assert summary["actions"]["ALLOW"] == 15


def test_telemetry_persists_alerts_blocklist_and_feedback(tmp_path):
    db_file = tmp_path / "telemetry.db"
    store = TelemetryStore(db_path=str(db_file))
    store.record_request(
        client_id="192.168.1.99",
        endpoint="/predict",
        payload_bytes=512,
        payload_hash="abc",
        latency_ms=1.2,
        action="BLOCK",
        classification="Web Attack",
        confidence=0.99,
        dow_score=0.85,
        cost_saved_usd=0.0001,
        reasons=["Malicious flow signature"],
        now=2000.0,
    )
    store.upsert_block("192.168.1.99", reason="Repeated attack", expires_at=2060.0)
    store.record_feedback(
        client_id="192.168.1.99",
        predicted_label="Web Attack",
        true_label="BENIGN",
        action="BLOCK",
        notes="False positive during load test",
        features=[0.0] * 4,
    )

    # Reload from SQLite to confirm persistence
    reloaded = TelemetryStore(db_path=str(db_file))
    alerts = reloaded.get_recent_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0]["client_id"] == "192.168.1.99"
    assert alerts[0]["action"] == "BLOCK"

    blocked = reloaded.get_active_blocks(now=2010.0)
    assert "192.168.1.99" in blocked
    assert reloaded.get_active_blocks(now=2070.0) == {}

    fb = reloaded.get_feedback(limit=10)
    assert len(fb) == 1
    assert fb[0]["true_label"] == "BENIGN"


def test_runtime_anomaly_detector_flags_dow_burst_and_allows_normal():
    detector = RuntimeAnomalyDetector()

    normal_snap = {
        "rps_10s": 0.4,
        "burst_ratio": 1.0,
        "avg_payload_bytes": 320.0,
        "avg_latency_ms": 2.5,
        "est_cost_usd_60s": 0.00001,
        "repeat_payload_ratio": 0.0,
        "extreme_value_ratio": 0.0,
    }
    res_normal = detector.score(normal_snap)
    assert res_normal.is_anomalous is False
    assert res_normal.dow_risk_score < 0.4

    dow_snap = {
        "rps_10s": 45.0,
        "burst_ratio": 8.0,
        "avg_payload_bytes": 65536.0,
        "avg_latency_ms": 180.0,
        "est_cost_usd_60s": 0.05,
        "repeat_payload_ratio": 0.9,
        "extreme_value_ratio": 0.6,
    }
    res_dow = detector.score(dow_snap)
    assert res_dow.is_anomalous is True
    assert res_dow.dow_risk_score >= 0.7
    assert any("Denial-of-Wallet" in r or "rate" in r.lower() for r in res_dow.reasons)

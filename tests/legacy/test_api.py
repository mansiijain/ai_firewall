"""API integration tests for FastAPI AI Firewall Gateway."""
import math
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from main import app

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "legacy" / "artifacts"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTIFACTS_DIR", str(ARTIFACTS_DIR))
    monkeypatch.setenv("TELEMETRY_DB_PATH", str(tmp_path / "api_test.db"))
    monkeypatch.setenv("RATE_CAPACITY", "4")
    monkeypatch.setenv("RATE_REFILL_PER_SEC", "0.01")
    monkeypatch.setenv("AUTO_BLOCK_STRIKES", "2")
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    with TestClient(app) as c:
        yield c


def _sample_flow(label: str = "BENIGN") -> list[float]:
    df = pd.read_csv(ARTIFACTS_DIR / "demo_traffic.csv")
    feat_cols = [c for c in df.columns if c != "Label"]
    sub = df[df["Label"] == label] if label == "BENIGN" else df[df["Label"] != "BENIGN"]
    return sub.iloc[0][feat_cols].astype(float).tolist()


def test_health_metrics_and_demo_flows(client):
    r_health = client.get("/health")
    assert r_health.status_code == 200
    body = r_health.json()
    assert body["status"] == "ok"
    assert body["features"] == 68
    assert "BENIGN" in body["classes"]

    r_demo = client.get("/demo-flows?limit=5")
    assert r_demo.status_code == 200
    assert r_demo.json()["count"] == 5

    r_metrics = client.get("/metrics")
    assert r_metrics.status_code == 200
    assert "training" in r_metrics.json()
    assert "runtime" in r_metrics.json()


def test_predict_and_batch_and_validation(client):
    benign = _sample_flow("BENIGN")
    attack = _sample_flow("ATTACK")

    r_ok = client.post("/predict", json={"values": benign, "src": "10.0.0.10"})
    assert r_ok.status_code == 200
    assert r_ok.json()["action"] == "ALLOW"

    r_att = client.post("/predict", json={"values": attack, "src": "10.0.0.11"})
    assert r_att.status_code == 200
    assert r_att.json()["action"] == "BLOCK"

    r_batch = client.post(
        "/predict/batch",
        json={"flows": [{"values": benign, "src": "10.0.0.12"}, {"values": attack, "src": "10.0.0.13"}]},
    )
    assert r_batch.status_code == 200
    assert r_batch.json()["count"] == 2

    # Wrong length -> 400
    r_bad = client.post("/predict", json={"values": [1.0, 2.0]})
    assert r_bad.status_code == 400

    # Empty body -> 400
    r_empty = client.post("/predict", json={})
    assert r_empty.status_code == 400

    # Non-finite value (Infinity via 1e309) rejected with 400 or 422
    bad_payload = "[" + ", ".join(["1e309"] + ["0.0"] * (len(benign) - 1)) + "]"
    r_inf = client.post(
        "/predict",
        content=f'{{"values": {bad_payload}}}',
        headers={"Content-Type": "application/json"},
    )
    assert r_inf.status_code in (400, 422)


def test_protected_ml_dow_throttles_blocks_and_unblocks(client):
    statuses = []
    for i in range(7):
        res = client.post(
            "/v1/ml/infer",
            json={"inputs": [0.2 + i * 0.05, 0.3, 0.1, 0.5], "src": "10.50.0.1"},
        )
        statuses.append(res.status_code)

    assert statuses[0] == 200
    assert 429 in statuses
    assert 403 in statuses

    # Verify IP appears in blocklist
    bl = client.get("/blocklist").json()
    assert any(b["client_id"] == "10.50.0.1" for b in bl["blocked"])

    # Unblock and verify alerts + explain + feedback
    r_unblock = client.post("/blocklist/unblock", json={"client_id": "10.50.0.1"})
    assert r_unblock.status_code == 200
    assert r_unblock.json()["status"] == "unblocked"

    alerts = client.get("/alerts").json()
    assert len(alerts["recent"]) >= 1

    r_exp = client.post("/explain", json=alerts["recent"][0])
    assert r_exp.status_code == 200
    assert "explanation" in r_exp.json()

    r_fb = client.post(
        "/feedback",
        json={
            "client_id": "10.50.0.1",
            "predicted_label": "Denial-of-Wallet",
            "true_label": "BENIGN",
            "action": "BLOCK",
            "notes": "Load test traffic",
        },
    )
    assert r_fb.status_code == 200
    assert client.get("/feedback").json()["count"] == 1


def test_admin_api_key_enforcement(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTIFACTS_DIR", str(ARTIFACTS_DIR))
    monkeypatch.setenv("TELEMETRY_DB_PATH", str(tmp_path / "admin.db"))
    monkeypatch.setenv("ADMIN_API_KEY", "secret-token")

    with TestClient(app) as c:
        r_no_key = c.post("/blocklist/block", json={"client_id": "1.2.3.4"})
        assert r_no_key.status_code == 401

        r_ok = c.post(
            "/blocklist/block",
            json={"client_id": "1.2.3.4"},
            headers={"X-API-Key": "secret-token"},
        )
        assert r_ok.status_code == 200

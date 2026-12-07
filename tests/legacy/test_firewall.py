"""Tests for active FirewallEngine MAPE policy, rate limiting, blocklist, and isolation."""
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

from firewall import FirewallConfig, FirewallEngine

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "legacy" / "artifacts"


def _load_demo_rows():
    df = pd.read_csv(ARTIFACTS_DIR / "demo_traffic.csv")
    feat_cols = [c for c in df.columns if c != "Label"]
    benign = df[df["Label"] == "BENIGN"].iloc[0][feat_cols].astype(float).tolist()
    attack = df[df["Label"] != "BENIGN"].iloc[0][feat_cols].astype(float).tolist()
    return benign, attack


def test_firewall_evaluates_benign_and_attack_flows(tmp_path):
    benign, attack = _load_demo_rows()
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(db_path=str(tmp_path / "fw.db")),
    )

    r_ok = engine.evaluate_flow(engine.to_vector(values=benign), client_id="10.1.1.1")
    assert r_ok["classification"] == "BENIGN"
    assert r_ok["action"] == "ALLOW"

    r_att = engine.evaluate_flow(engine.to_vector(values=attack), client_id="10.1.1.2")
    assert r_att["classification"] != "BENIGN"
    assert r_att["action"] == "BLOCK"


def test_firewall_rejects_nan_and_inf_inputs(tmp_path):
    benign, _ = _load_demo_rows()
    bad = list(benign)
    bad[0] = float("nan")
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(db_path=str(tmp_path / "fw.db")),
    )
    with pytest.raises(ValueError, match="non-finite"):
        engine.to_vector(values=bad)


def test_firewall_active_blocklist_and_allowlist_override(tmp_path):
    benign, _ = _load_demo_rows()
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(db_path=str(tmp_path / "fw.db")),
    )

    engine.block_client("10.9.9.9", reason="Manual SOC ban", ttl_seconds=120)
    res = engine.evaluate_flow(engine.to_vector(values=benign), client_id="10.9.9.9")
    assert res["action"] == "BLOCK"
    assert res["enforced"] is True
    assert res["http_status"] == 403

    # Allowlisting clears and bypasses block
    engine.allow_client("10.9.9.9")
    res2 = engine.evaluate_flow(engine.to_vector(values=benign), client_id="10.9.9.9")
    assert res2["action"] == "ALLOW"
    assert res2["http_status"] == 200


def test_firewall_token_bucket_throttles_bursts_and_auto_blocks(tmp_path):
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(
            db_path=str(tmp_path / "fw.db"),
            rate_capacity=3.0,
            rate_refill_per_sec=0.1,
            auto_block_strikes=2,
            block_ttl_seconds=60,
        ),
    )

    actions = []
    statuses = []
    for i in range(6):
        r = engine.evaluate_protected_ml(
            inputs=[0.1 + i * 0.05, 0.2, 0.3, 0.4],
            client_id="10.8.8.8",
            now=1000.0 + i * 0.01,
        )
        actions.append(r["action"])
        statuses.append(r["http_status"])

    assert actions[:3] == ["ALLOW", "ALLOW", "ALLOW"]
    assert any(a in ("THROTTLE", "ISOLATE", "BLOCK") for a in actions[3:])
    assert 429 in statuses or 403 in statuses


def test_firewall_isolates_extreme_adversarial_tensor(tmp_path):
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(db_path=str(tmp_path / "fw.db"), rate_capacity=50.0),
    )
    r = engine.evaluate_protected_ml(
        inputs=[1e9, -1e9, 1e8, 0.0],
        client_id="10.7.7.7",
        now=5000.0,
    )
    assert r["action"] in ("ISOLATE", "BLOCK")
    assert r["isolated"] is True
    assert r["cost_saved_usd"] > 0.0


def test_firewall_isolates_repeated_extraction_probes(tmp_path):
    engine = FirewallEngine.from_artifacts(
        str(ARTIFACTS_DIR),
        config=FirewallConfig(db_path=str(tmp_path / "fw.db"), rate_capacity=50.0, auto_block_strikes=10),
    )
    results = [
        engine.evaluate_protected_ml(
            inputs=[0.25, 0.5, 0.1, 0.8],
            client_id="10.6.6.6",
            now=6000.0 + i * 0.5,
        )
        for i in range(8)
    ]
    assert any(r["action"] == "ISOLATE" and r["threat_type"] == "Model-Extraction-Probe" for r in results)

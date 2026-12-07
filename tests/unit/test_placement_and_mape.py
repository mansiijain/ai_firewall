"""Unit & scale tests for Phase 6 placement strategies, Paper A simulator, and MAPE loop."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.placement.mape import MapeController, TelemetrySnapshot
from fogguard.placement.simulator import compare_all_strategies, run_placement_simulation
from fogguard.placement.strategies import ALL_STRATEGIES, SecurityAwareStrategy, build_strategy
from fogguard.placement.topology import build_synthetic_topology
from fogguard.runtime.orchestrator import WorkflowOrchestrator

runner = CliRunner()


def _load_plan() -> dict:
    return json.loads(
        Path("artifacts/workflows/detect-and-respond.plan.json").read_text(encoding="utf-8")
    )


def test_all_eight_strategies_instantiate_and_run_cleanly() -> None:
    plan = _load_plan()
    topo = build_synthetic_topology(n_nodes=18, seed=42)
    sample_stage = plan["stages"][4]  # infer_ids (trust_min=2, edge-local)
    src = topo.iot_sources()[0]

    for name in ALL_STRATEGIES:
        strat = build_strategy(name, seed=42)
        dec = strat.select_node(sample_stage, src, topo)
        assert dec.node_id is not None, f"Strategy {name} failed to place stage"
        strat.observe_outcome(dec.node_id, dec.predicted_latency_ms)


def test_security_aware_two_stage_explains_rejections_and_zero_violations() -> None:
    topo = build_synthetic_topology(n_nodes=24, seed=42)
    strict_stage = {
        "id": "enforce_guard",
        "function": "enforce",
        "target_tier": "edge",
        "trust_min": 3,
        "privacy_zone": "edge-local",
        "memory_mb": 128,
        "max_latency_ms": 10.0,
    }
    strat = SecurityAwareStrategy()
    dec = strat.select_node(strict_stage, topo.iot_sources()[0], topo)
    assert dec.node_id is not None
    assert dec.trust_satisfied is True
    assert dec.privacy_satisfied is True
    assert len(dec.rejected_summary) > 0
    assert "trust" in dec.reason

    # Unplaceable trust_min=4 returns None with explanation instead of bypassing security
    impossible = {**strict_stage, "trust_min": 4}
    dec_bad = strat.select_node(impossible, topo.iot_sources()[0], topo)
    assert dec_bad.node_id is None
    assert dec_bad.eligible_candidates == 0


def test_cloud_disconnect_and_paper_a_qualitative_comparison(tmp_path: Path) -> None:
    plan = _load_plan()
    report = compare_all_strategies(
        plan,
        n_nodes=30,
        n_flows=150,
        cloud_disconnect_at=0.4,
        failure_rate=0.05,
        seed=42,
        out_dir=tmp_path,
    )
    by_name = {r["strategy"]: r for r in report["results"]}
    assert set(by_name.keys()) == set(ALL_STRATEGIES.keys())

    # Paper A qualitative findings:
    # 1. SecurityAware sustains 0 trust & 0 privacy violations across failures + cloud disconnect
    sec = by_name["security_aware"]
    assert sec["trust_violation_rate"] == 0.0
    assert sec["privacy_violation_rate"] == 0.0
    assert sec["security_compliant_rate"] == 1.0
    assert sec["placed_flow_rate"] == 1.0

    # 2. Dynamic strategies maintain 100% flow placement under disconnect
    assert by_name["latency_greedy_ucb"]["placed_flow_rate"] == 1.0
    assert (tmp_path / "placement_comparison.md").exists()
    assert (tmp_path / "placement_comparison.json").exists()


def test_scale_mesh_up_to_200_nodes_and_mape_loop() -> None:
    plan = _load_plan()
    big_res = run_placement_simulation(
        plan,
        strategy_name="security_aware",
        n_nodes=200,
        n_flows=60,
        cloud_disconnect_at=0.5,
        failure_rate=0.05,
        seed=42,
    )
    assert big_res.nodes == 200
    assert big_res.security_compliant_rate == 1.0

    # MAPE self-adaptation test: SLA breach + cloud disconnect + untrusted node -> lite + eviction
    topo = build_synthetic_topology(n_nodes=16, seed=7)
    orch = WorkflowOrchestrator(osmotic_mode="full")
    mape = MapeController(high_queue_threshold=10, drift_threshold=0.25)

    snap_bad = TelemetrySnapshot(
        p95_latency_ms=145.0,
        queue_depth=18,
        cloud_online=False,
        untrusted_node_ids=["edge-1"],
        drift_psi=0.42,
        latency_budget_ms=80.0,
    )
    rec = mape.step(snap_bad, topo, orch)
    assert orch.osmotic_mode == "lite"
    assert not topo.cloud_reachable
    assert not topo.nodes["edge-1"].online
    assert rec.plan.retrain_recommended is True
    assert len(rec.executed_actions) >= 3

    # CLI verification
    cli_res = runner.invoke(
        app,
        ["sim", "run", "--strategy", "security_aware", "--nodes", "18", "--flows", "30", "--json"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert json.loads(cli_res.output)["security_compliant_rate"] == 1.0

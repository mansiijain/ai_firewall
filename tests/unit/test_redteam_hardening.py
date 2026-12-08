"""Unit tests for Phase 12 isolated-lab red-team load, chaos, and bounded adversarial suite."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.redteam.suite import (
    run_adversarial_and_shift_benchmark,
    run_chaos_fault_injection,
    run_full_redteam_suite,
    run_load_benchmark,
)


def test_redteam_load_chaos_and_adversarial_suite(tmp_path: Path) -> None:
    load_res = run_load_benchmark(work_dir=tmp_path / "load", count=16, seed=42)
    assert load_res["errors"] == 0
    assert load_res["throughput_rps"] > 0.0
    assert load_res["coordinator_wait_double_billed_ms"] == 0.0

    chaos_res = run_chaos_fault_injection(work_dir=tmp_path / "chaos", seed=42)
    assert chaos_res["dlq_captured_faults"] >= 1
    assert chaos_res["enforcer_flushed_orphan_count"] == 1
    assert chaos_res["enforcer_startup_reaped_orphans"] is True
    assert chaos_res["kill_switch_flushed_commands"] is True
    assert chaos_res["audit_valid_before_tamper"] is True
    assert chaos_res["audit_tamper_detected"] is True
    assert chaos_res["cloud_disconnect_trust_violation_rate"] == 0.0
    assert chaos_res["cloud_disconnect_privacy_violation_rate"] == 0.0
    assert chaos_res["cloud_disconnect_security_compliance"] >= 0.95

    adv_res = run_adversarial_and_shift_benchmark(
        work_dir=tmp_path / "adv", sample_limit=40, seed=42
    )
    assert adv_res["samples_evaluated"] > 0
    assert 0.0 <= adv_res["pgd5_eps025_accuracy"] <= 1.0
    assert adv_res["invariant_l_inf_norm_max"] <= 0.251

    # Fresh-clone fallback (when artifacts/runs/ is absent in CI) builds & evaluates cleanly
    fb_res = run_adversarial_and_shift_benchmark(
        bundle_dir=tmp_path / "missing_bundle",
        work_dir=tmp_path / "adv_fb",
        sample_limit=24,
        seed=42,
    )
    assert fb_res["is_fallback_weights"] is True
    assert fb_res["samples_evaluated"] > 0

    full = run_full_redteam_suite(
        output_dir=tmp_path / "full_rt",
        load_count=10,
        adv_samples=30,
        seed=42,
    )
    assert full["passed"] is True
    assert (tmp_path / "full_rt/redteam_report.json").exists()
    assert (tmp_path / "full_rt/redteam_report.md").exists()


def test_cli_redteam_help_and_chaos_json() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["redteam", "chaos", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["audit_tamper_detected"] is True

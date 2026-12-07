"""Tests for Phase 8 policy engine, OPA/Rego bridge, guarded enforcer & security fixes."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.enforcement.agent import (
    GuardedEnforcer,
    sign_enforcement_command,
    verify_enforcement_command,
)
from fogguard.enforcement.drivers import IptablesDriver, NftablesDriver, NoopVirtualDriver
from fogguard.enforcement.policy import (
    PolicyEngine,
    ThresholdConfig,
    export_rego,
    is_ip_allowlisted,
    load_policy_bundle,
)
from fogguard.export.signing import ensure_signing_keypair
from fogguard.functions.registry import InvocationContext, fn_enforce
from fogguard.security.audit_log import TamperEvidentAuditLog, verify_audit_log

runner = CliRunner()


def test_policy_bundles_ipv4_mapped_ipv6_allowlist_and_rego(tmp_path: Path) -> None:
    obs = load_policy_bundle("policies/observe-only.yaml")
    bal = load_policy_bundle("policies/balanced.yaml")
    strict = load_policy_bundle("policies/strict.yaml")
    assert obs.default_mode == "observe"
    assert bal.guardrails.require_approval_for_block is True
    assert strict.guardrails.require_approval_for_block is False

    # Blocking #1: IPv4-mapped IPv6 MUST NOT bypass IPv4 allowlists
    assert is_ip_allowlisted("::ffff:127.0.0.1", obs.allowlist)[0]
    assert is_ip_allowlisted("::ffff:10.0.0.1", obs.allowlist)[0]
    assert is_ip_allowlisted("::ffff:10.0.0.0/120", bal.allowlist)[0]
    mapped_out = PolicyEngine(strict).evaluate(
        {"src_ip": "::ffff:127.0.0.1", "attack_prob": 0.99, "confidence": 0.99},
        enforce_flag=True,
    )
    assert mapped_out.allowlisted is True
    assert mapped_out.effective_action == "allow"

    obs_out = PolicyEngine(obs).evaluate(
        {"src_ip": "198.51.100.25", "attack_prob": 0.99, "confidence": 0.99},
        enforce_flag=True,
    )
    assert obs_out.recommended_action == "block"
    assert obs_out.effective_action == "observe"

    strict_unsigned = PolicyEngine(strict).evaluate(
        {"src_ip": "198.51.100.25", "attack_prob": 0.99, "confidence": 0.99, "model_signed": False},
        enforce_flag=True,
    )
    assert strict_unsigned.effective_action == "observe"

    # Non-monotonic thresholds and duplicate YAML keys rejected
    with pytest.raises(ValueError):
        ThresholdConfig(alert_attack_prob=0.9, rate_limit_attack_prob=0.5, block_attack_prob=0.8)
    dup_yaml = tmp_path / "dup.yaml"
    dup_yaml.write_text(
        Path("policies/strict.yaml").read_text(encoding="utf-8") + "\nprofile: observe-only\n",
        encoding="utf-8",
    )
    with pytest.raises(Exception, match="duplicate mapping key"):
        load_policy_bundle(dup_yaml)

    rego = export_rego(strict)
    assert "package fogguard.policy" in rego
    assert "net.cidr_intersects" in rego


def test_guarded_enforcer_safe_defaults_caps_approvals_persistence_and_rollback(
    tmp_path: Path,
) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    audit = TamperEvidentAuditLog(
        tmp_path / "audit.jsonl",
        private_key_path=kp.private_key_path,
        public_key_path=kp.public_key_path,
    )
    strict = load_policy_bundle("policies/strict.yaml")
    strict.guardrails.max_actions_per_minute = 3
    strict.guardrails.max_total_active_blocks = 2
    strict.guardrails.default_ttl_seconds = 60

    state_p = tmp_path / "state.json"

    obs_enf = GuardedEnforcer(strict, state_path=state_p, audit_log=audit)
    r_obs = obs_enf.apply({"src_ip": "203.0.113.10", "attack_prob": 0.99, "confidence": 0.99})
    assert r_obs.status == "observe" and r_obs.active_rule_count == 0

    drv = NoopVirtualDriver()
    enf = GuardedEnforcer(
        strict, driver=drv, enforce_enabled=True, state_path=state_p, audit_log=audit
    )
    r_allow = enf.apply({"src_ip": "::ffff:10.0.0.1", "attack_prob": 0.99, "confidence": 0.99})
    assert r_allow.status == "allowlist_protected" and len(drv.active_targets()) == 0

    with pytest.raises(ValueError):
        enf.apply({"src_ip": "not-an-ip; rm -rf /", "attack_prob": 0.99})

    t0 = 1_000_000.0
    r1 = enf.apply(
        {"src_ip": "198.51.100.1", "attack_prob": 0.95, "confidence": 0.95}, now_epoch=t0
    )
    r2 = enf.apply(
        {"src_ip": "198.51.100.2", "attack_prob": 0.95, "confidence": 0.95}, now_epoch=t0 + 1
    )
    assert r1.status == "enforced" and r2.status == "enforced"
    assert enf.status_snapshot(now_epoch=t0 + 1)["active_rules_count"] == 2

    r3 = enf.apply(
        {"src_ip": "198.51.100.3", "attack_prob": 0.95, "confidence": 0.95}, now_epoch=t0 + 2
    )
    assert r3.status == "blast_radius_capped"

    assert len(enf.prune_expired(now_epoch=t0 + 65.0)) == 2
    assert len(drv.active_targets()) == 0

    # Balanced approval queue persists across restarts & respects blast-radius
    bal = load_policy_bundle("policies/balanced.yaml")
    bal_state = tmp_path / "bal_state.json"
    enf_bal = GuardedEnforcer(
        bal, driver=NoopVirtualDriver(), enforce_enabled=True, state_path=bal_state
    )
    r_q = enf_bal.apply(
        {"src_ip": "198.51.100.99", "attack_prob": 0.96, "confidence": 0.95}, now_epoch=t0 + 100
    )
    assert r_q.status == "queued_approval" and r_q.action_id is not None

    # Restore balanced enforcer from state.json -> queued approval still exists!
    enf_bal_restarted = GuardedEnforcer(
        bal, driver=NoopVirtualDriver(), enforce_enabled=True, state_path=bal_state
    )
    assert r_q.action_id in enf_bal_restarted.pending_approvals
    r_app = enf_bal_restarted.approve_pending(
        r_q.action_id, actor="secops-lead", now_epoch=t0 + 101
    )
    assert r_app.status == "enforced" and r_app.active_rule_count == 1
    assert enf_bal_restarted.pending_approvals[r_q.action_id].status == "approved"

    # Crash-recovery startup rollback clears persisted rules cleanly
    recovered = enf.apply(
        {"src_ip": "198.51.100.55", "attack_prob": 0.95, "confidence": 0.95}, now_epoch=t0 + 70
    )
    assert recovered.status == "enforced"
    enf_restarted = GuardedEnforcer(
        strict, driver=drv, enforce_enabled=False, state_path=state_p, audit_log=audit
    )
    flushed_n = enf_restarted.recover_or_rollback()
    assert flushed_n == 1 and len(drv.active_targets()) == 0

    ckpt = audit.write_checkpoint()
    av = verify_audit_log(
        tmp_path / "audit.jsonl",
        trusted_pub_key_path=kp.public_key_path,
        checkpoint_path=ckpt,
    )
    assert av.ok and av.entries_checked >= 4


def test_signed_command_action_ttl_age_cross_restart_replay_and_drivers(tmp_path: Path) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    strict = load_policy_bundle("policies/strict.yaml")
    state_p = tmp_path / "signed_state.json"

    cmd = sign_enforcement_command(
        target_cidr="203.0.113.88/32",
        action="block",
        ttl_seconds=45,
        reason="verified DDoS source",
        actor="secops-bot",
        private_key_path=kp.private_key_path,
    )
    assert verify_enforcement_command(cmd, trusted_pub_key_path=kp.public_key_path)[0]
    assert not verify_enforcement_command(
        replace(cmd, ttl_seconds=99999), trusted_pub_key_path=kp.public_key_path
    )[0]

    # Expired signed command rejected
    old_ts = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    old_cmd = sign_enforcement_command(
        target_cidr="203.0.113.88/32",
        action="block",
        ttl_seconds=45,
        reason="stale",
        actor="secops-bot",
        private_key_path=kp.private_key_path,
        issued_at=old_ts,
    )
    assert not verify_enforcement_command(old_cmd, trusted_pub_key_path=kp.public_key_path)[0]

    nft = NftablesDriver(execute=False)
    ipt = IptablesDriver(execute=False)
    enf = GuardedEnforcer(
        strict,
        driver=nft,
        enforce_enabled=True,
        require_signed_commands=True,
        trusted_pub_key_path=kp.public_key_path,
        state_path=state_p,
    )
    # Wrong action in signed command rejected! (rate_limit cmd cannot authorize full block)
    cmd_rl = sign_enforcement_command(
        target_cidr="203.0.113.88/32",
        action="rate_limit",
        ttl_seconds=45,
        reason="mismatch action",
        actor="secops-bot",
        private_key_path=kp.private_key_path,
    )
    r_act = enf.apply(
        {"src_ip": "203.0.113.88", "attack_prob": 0.97, "confidence": 0.95},
        signed_command=cmd_rl,
    )
    assert r_act.status == "denied" and "action mismatch" in r_act.reason

    r_ok = enf.apply(
        {"src_ip": "203.0.113.88", "attack_prob": 0.97, "confidence": 0.95},
        signed_command=cmd,
    )
    assert r_ok.status == "enforced"
    # TTL capped cleanly by signed_command.ttl_seconds (45s) instead of bundle default (180s)
    assert any("timeout 45s" in " ".join(c) for c in r_ok.commands)

    # Cross-restart replay of consumed command_id rejected!
    enf2 = GuardedEnforcer(
        strict,
        driver=NoopVirtualDriver(),
        enforce_enabled=True,
        require_signed_commands=True,
        trusted_pub_key_path=kp.public_key_path,
        state_path=state_p,
    )
    r_rep = enf2.apply(
        {"src_ip": "203.0.113.88", "attack_prob": 0.97, "confidence": 0.95},
        signed_command=cmd,
    )
    assert r_rep.status == "denied" and "Replay" in r_rep.reason

    # Drivers reject non-FogGuard table/chain names & support IPv6 + exact iptables deletion
    with pytest.raises(ValueError, match="fogguard_"):
        NftablesDriver(table_name="filter").apply_block(
            "198.51.100.1", ttl_seconds=60, action="block"
        )
    with pytest.raises(ValueError, match="FOGGUARD_"):
        IptablesDriver(chain_name="INPUT").apply_block(
            "198.51.100.1", ttl_seconds=60, action="block"
        )

    v6_cmds = nft.apply_block("2001:db8::1/128", ttl_seconds=90, action="block")
    assert any("fogguard_v6" in " ".join(c) for c in v6_cmds)

    ipt.apply_block("198.51.100.7/32", ttl_seconds=90, action="rate_limit")
    del_cmds = ipt.remove_block("198.51.100.7/32")
    assert "-D" in del_cmds[0] and "REJECT" in del_cmds[0] and "fogguard:ttl=90" in del_cmds[0]

    # Kill switch immediately flushes & persists across restart
    ks_cmds = enf.kill_switch(reason="emergency drill")
    assert ["nft", "flush", "table", "inet", "fogguard_guard"] in ks_cmds
    enf3 = GuardedEnforcer(strict, enforce_enabled=True, state_path=state_p)
    assert enf3.kill_switch_active and not enf3.enforce_enabled


def test_fn_enforce_dry_run_fail_closed_and_cli() -> None:
    strict = load_policy_bundle("policies/strict.yaml")
    drv = NoopVirtualDriver()
    enf = GuardedEnforcer(strict, driver=drv, enforce_enabled=True)

    # Blocking #4: dry_run=True NEVER triggers enforcer.apply
    ctx_dry = InvocationContext(
        correlation_id="c1",
        stage_id="enforce_guard",
        dry_run=True,
        model_cache={"enforcer": enf},
    )
    out_dry = asyncio.run(
        fn_enforce({"src_ip": "203.0.113.5", "attack_prob": 0.99, "confidence": 0.99}, ctx_dry)
    )
    assert out_dry["enforced"] is False and out_dry["mode"] == "observe"
    assert len(drv.active_targets()) == 0

    # dry_run=False WITHOUT enforcer NEVER claims enforced=True
    ctx_no_enf = InvocationContext(correlation_id="c2", stage_id="enforce_guard", dry_run=False)
    out_no_enf = asyncio.run(
        fn_enforce({"src_ip": "203.0.113.5", "attack_prob": 0.99, "confidence": 0.99}, ctx_no_enf)
    )
    assert out_no_enf["enforced"] is False and out_no_enf["status"] == "denied_no_enforcer"

    cli_dr = runner.invoke(app, ["enforcement", "dry-run", "--ip", "203.0.113.5", "--json"])
    assert cli_dr.exit_code == 0, cli_dr.output
    assert json.loads(cli_dr.output)["result"]["status"] == "observe"

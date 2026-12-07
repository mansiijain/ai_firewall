"""Comprehensive tests for Phase 7 defense-in-depth security controls & regressions."""

from __future__ import annotations

import json
import math
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography import x509
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.export.signing import ensure_signing_keypair
from fogguard.security.attestation import (
    AttestationEvidence,
    issue_signed_quote,
    verify_node_attestation,
)
from fogguard.security.audit_log import TamperEvidentAuditLog, verify_audit_log
from fogguard.security.clemmys import ClemmysChainVerifier, mint_clemmys_envelope
from fogguard.security.rbac import (
    TokenAuthenticator,
    issue_local_mtls_bundle,
    spiffe_uri,
)
from fogguard.security.receipts import issue_execution_receipt, verify_receipt_chain
from fogguard.security.trapeze import FacetedStore
from fogguard.security.valve_ifc import CapabilityProfile, ValveSidecar, ValveViolationError
from fogguard.security.wasm_sandbox import (
    WasmSandboxTrapError,
    run_wasm_module_bytes,
    run_wasm_policy_kernel,
)
from fogguard.workflow.schema import SecLevel

runner = CliRunner()


def test_valve_runtime_ifc_egress_and_cleanup(tmp_path: Path) -> None:
    sidecar = ValveSidecar(mode="enforcing")
    sidecar.register_profile(
        CapabilityProfile(
            function_name="audit",
            max_clearance=SecLevel.INTERNAL,
            allowed_topics=frozenset({"fogguard.audit.events"}),
            allowed_egress=frozenset({"https://audit.internal"}),
            allow_filesystem_write=False,
        )
    )
    # Profile with empty allowed_topics MUST still deny-by-default any topic publish
    sidecar.register_profile(
        CapabilityProfile(function_name="locked_fn", max_clearance=SecLevel.INTERNAL)
    )

    sidecar.pre_invoke(
        stage_id="audit_ledger",
        function_name="audit",
        incoming_label="INTERNAL",
        target_topic="fogguard.audit.events",
        requested_egress="https://audit.internal",
    )

    with pytest.raises(ValveViolationError, match="ERR_VALVE_CLEARANCE"):
        sidecar.pre_invoke(stage_id="audit_ledger", function_name="audit", incoming_label="SECRET")
    with pytest.raises(ValveViolationError, match="ERR_VALVE_EGRESS_DENIED"):
        sidecar.pre_invoke(
            stage_id="audit_ledger",
            function_name="audit",
            incoming_label="INTERNAL",
            requested_egress="https://evil.example/exfil",
        )
    with pytest.raises(ValveViolationError, match="ERR_VALVE_TOPIC_DENIED"):
        sidecar.pre_invoke(
            stage_id="audit_ledger",
            function_name="audit",
            incoming_label="INTERNAL",
            target_topic="rogue.topic",
        )
    with pytest.raises(ValveViolationError, match="ERR_VALVE_TOPIC_DENIED"):
        sidecar.pre_invoke(
            stage_id="locked",
            function_name="locked_fn",
            incoming_label="INTERNAL",
            target_topic="any.topic",
        )
    with pytest.raises(ValveViolationError, match="ERR_VALVE_FS_WRITE_DENIED"):
        sidecar.pre_invoke(
            stage_id="audit_ledger",
            function_name="audit",
            incoming_label="INTERNAL",
            requested_fs_write=True,
        )

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "residual_secret.txt").write_text("secret-key", encoding="utf-8")
    ephem = {"cached_flow": "sensitive"}
    sidecar.post_invoke_cleanup(scratch_dir=scratch, ephemeral_state=ephem)
    assert list(scratch.iterdir()) == []
    assert ephem == {}
    assert sidecar.cleanups_performed == 1

    learner = ValveSidecar(mode="learning")
    learner.pre_invoke(
        stage_id="s1",
        function_name="new_fn",
        incoming_label="CONFIDENTIAL",
        target_topic="t.learned",
    )
    assert "t.learned" in learner.learned_topics["new_fn"]


def test_trapeze_faceted_store_isolation() -> None:
    store = FacetedStore()
    store.write(
        tenant="campus-a",
        caller_tenant="campus-a",
        key="flow-1",
        value={"ip": "10.0.0.5"},
        writer_label="SECRET",
    )
    store.write(
        tenant="campus-a",
        caller_tenant="campus-a",
        key="flow-1",
        value={"prob": 0.91},
        writer_label="INTERNAL",
    )

    assert store.read(
        tenant="campus-a", caller_tenant="campus-a", key="flow-1", reader_clearance="INTERNAL"
    ) == {"prob": 0.91}
    assert (
        store.read(
            tenant="campus-a",
            caller_tenant="campus-a",
            key="flow-1",
            reader_clearance="PUBLIC",
            default={},
        )
        == {}
    )
    assert store.read(
        tenant="campus-a", caller_tenant="campus-a", key="flow-1", reader_clearance="SECRET"
    ) == {"ip": "10.0.0.5"}
    with pytest.raises(PermissionError, match="Cross-tenant faceted read denied"):
        store.read(
            tenant="campus-a", caller_tenant="campus-b", key="flow-1", reader_clearance="SECRET"
        )
    with pytest.raises(PermissionError, match="Cross-tenant faceted write denied"):
        store.write(
            tenant="campus-a",
            caller_tenant="campus-b",
            key="flow-1",
            value={"tamper": True},
            writer_label="PUBLIC",
        )


def test_wasm_sandbox_traps_infinite_loop_and_disallows_imports() -> None:
    blk = run_wasm_policy_kernel(attack_prob=0.92)
    assert blk["recommended_action"] == "block_candidate"
    assert blk["sandbox"] == "wasmtime"
    assert blk["fuel_consumed"] > 0

    with pytest.raises(ValueError, match="finite"):
        run_wasm_policy_kernel(attack_prob=math.nan)

    inf_wat = '(module (func (export "spin") (loop $L (br $L))))'
    with pytest.raises(WasmSandboxTrapError, match="fuel"):
        run_wasm_module_bytes(inf_wat, "spin", fuel_limit=500)

    imp_wat = '(module (import "env" "host_exec" (func)) (func (export "noop")))'
    with pytest.raises(WasmSandboxTrapError, match="Disallowed host imports"):
        run_wasm_module_bytes(imp_wat, "noop")

    with pytest.raises(WasmSandboxTrapError):
        run_wasm_module_bytes("(invalid wat syntax", "noop")


def test_attestation_tiers_and_simulation_gate(tmp_path: Path) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    m_digest = "a" * 64
    nonce = "challenge-xyz"

    r0 = verify_node_attestation(
        AttestationEvidence(
            node_id="iot-0", provider="none", measurement_sha256=m_digest, nonce=nonce
        ),
        expected_nonce=nonce,
        allowed_measurements={m_digest},
    )
    assert r0.effective_trust_level == 0

    q1 = issue_signed_quote(
        node_id="edge-0",
        provider="signed-digest",
        measurement_sha256=m_digest,
        nonce=nonce,
        private_key_path=kp.private_key_path,
    )
    r1 = verify_node_attestation(
        q1,
        expected_nonce=nonce,
        allowed_measurements={m_digest},
        trusted_pub_key_path=kp.public_key_path,
    )
    assert r1.verified and r1.effective_trust_level == 1

    # TPM: simulated quote rejected by default, accepted when allow_simulated=True
    q2_sim = issue_signed_quote(
        node_id="edge-1",
        provider="tpm",
        measurement_sha256=m_digest,
        nonce=nonce,
        pcr_values={"pcr0": "b" * 64},
        private_key_path=kp.private_key_path,
        hardware_simulated=True,
    )
    r2_prod = verify_node_attestation(
        q2_sim,
        expected_nonce=nonce,
        allowed_measurements={m_digest},
        trusted_pub_key_path=kp.public_key_path,
        allow_simulated=False,
    )
    assert not r2_prod.verified and r2_prod.effective_trust_level == 0

    r2_ci = verify_node_attestation(
        q2_sim,
        expected_nonce=nonce,
        allowed_measurements={m_digest},
        trusted_pub_key_path=kp.public_key_path,
        allow_simulated=True,
    )
    assert r2_ci.verified and r2_ci.effective_trust_level == 2

    # SGX-Gramine: stripping hardware_simulated=True -> False MUST break Ed25519 signature!
    q3_sim = issue_signed_quote(
        node_id="fog-0",
        provider="sgx-gramine",
        measurement_sha256=m_digest,
        nonce=nonce,
        private_key_path=kp.private_key_path,
        hardware_simulated=True,
    )
    stripped_quote = replace(q3_sim, hardware_simulated=False)
    r3_forged = verify_node_attestation(
        stripped_quote,
        expected_nonce=nonce,
        allowed_measurements={m_digest},
        trusted_pub_key_path=kp.public_key_path,
        allow_simulated=False,
    )
    assert not r3_forged.verified and r3_forged.effective_trust_level == 0

    r3_ci = verify_node_attestation(
        q3_sim,
        expected_nonce=nonce,
        allowed_measurements={m_digest},
        trusted_pub_key_path=kp.public_key_path,
        allow_simulated=True,
    )
    assert r3_ci.verified and r3_ci.effective_trust_level == 3 and r3_ci.hardware_simulated


def test_clemmys_chain_replay_and_reordering_blocked(tmp_path: Path) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    plan_sha = "c" * 64
    verifier = ClemmysChainVerifier(
        trusted_pub_key_path=kp.public_key_path,
        expected_plan_sha256=plan_sha,
        allowed_stages={"capture", "infer", "decide"},
    )
    p0 = {"flow": 1}
    env0 = mint_clemmys_envelope(
        correlation_id="corr-1",
        workflow_plan_sha256=plan_sha,
        stage_id="capture",
        hop_index=0,
        tenant_id="campus-a",
        security_label="CONFIDENTIAL",
        payload=p0,
        private_key_path=kp.private_key_path,
    )
    # Out-of-order check: submitting hop_index=1 before hop 0 is rejected
    p1 = {"score": 0.91}
    env_early = mint_clemmys_envelope(
        correlation_id="corr-early",
        workflow_plan_sha256=plan_sha,
        stage_id="infer",
        hop_index=1,
        tenant_id="campus-a",
        security_label="CONFIDENTIAL",
        payload=p1,
        private_key_path=kp.private_key_path,
    )
    ok_early, msg_early = verifier.verify_hop(env_early, p1)
    assert not ok_early and "Out-of-order" in msg_early

    ok0, _ = verifier.verify_hop(env0, p0)
    assert ok0

    ok_rep, msg_rep = verifier.verify_hop(env0, p0)
    assert not ok_rep and "Replay" in msg_rep

    # Skipped hop index=2 after hop 0 rejected
    env_skip = mint_clemmys_envelope(
        correlation_id="corr-1",
        workflow_plan_sha256=plan_sha,
        stage_id="decide",
        hop_index=2,
        tenant_id="campus-a",
        security_label="INTERNAL",
        payload=p1,
        prev_chain_digest=env0.chain_digest,
        private_key_path=kp.private_key_path,
    )
    ok_skip, msg_skip = verifier.verify_hop(env_skip, p1)
    assert not ok_skip and "Out-of-order" in msg_skip

    # Cross-tenant hop hijack on hop 1 rejected
    env_xtenant = mint_clemmys_envelope(
        correlation_id="corr-1",
        workflow_plan_sha256=plan_sha,
        stage_id="infer",
        hop_index=1,
        tenant_id="evil-tenant",
        security_label="CONFIDENTIAL",
        payload=p1,
        prev_chain_digest=env0.chain_digest,
        private_key_path=kp.private_key_path,
    )
    ok_xt, msg_xt = verifier.verify_hop(env_xtenant, p1)
    assert not ok_xt and "Cross-tenant" in msg_xt

    env1 = mint_clemmys_envelope(
        correlation_id="corr-1",
        workflow_plan_sha256=plan_sha,
        stage_id="infer",
        hop_index=1,
        tenant_id="campus-a",
        security_label="CONFIDENTIAL",
        payload=p1,
        prev_chain_digest=env0.chain_digest,
        private_key_path=kp.private_key_path,
    )
    ok_bad_p, _ = verifier.verify_hop(env1, {"score": 0.01})
    assert not ok_bad_p
    ok1, _ = verifier.verify_hop(env1, p1)
    assert ok1


def test_sfaas_receipt_discontinuity_detected(tmp_path: Path) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    r1 = issue_execution_receipt(
        correlation_id="c-10",
        stage_id="featurize",
        worker_node_id="edge-0",
        input_payload={"pkt": 1},
        output_payload={"vec": [1, 2]},
        billed_ms=1.5,
        security_label="CONFIDENTIAL",
        private_key_path=kp.private_key_path,
    )
    r2_good = issue_execution_receipt(
        correlation_id="c-10",
        stage_id="infer",
        worker_node_id="edge-0",
        input_payload={"vec": [1, 2]},
        output_payload={"prob": 0.9},
        billed_ms=2.0,
        security_label="CONFIDENTIAL",
        private_key_path=kp.private_key_path,
    )
    ok, _ = verify_receipt_chain([r1, r2_good], trusted_pub_key_path=kp.public_key_path)
    assert ok

    # Duplicate receipt replay rejected
    ok_dup, msg_dup = verify_receipt_chain([r1, r1], trusted_pub_key_path=kp.public_key_path)
    assert not ok_dup and "Duplicate" in msg_dup

    r2_mitm = issue_execution_receipt(
        correlation_id="c-10",
        stage_id="infer",
        worker_node_id="edge-0",
        input_payload={"vec": [999, 999]},
        output_payload={"prob": 0.01},
        billed_ms=2.0,
        security_label="CONFIDENTIAL",
        private_key_path=kp.private_key_path,
    )
    ok_bad, msg_bad = verify_receipt_chain([r1, r2_mitm], trusted_pub_key_path=kp.public_key_path)
    assert not ok_bad and "discontinuity" in msg_bad


def test_audit_log_tamper_truncation_and_cli_verify(tmp_path: Path) -> None:
    kp = ensure_signing_keypair(tmp_path / "keys")
    log_p = tmp_path / "audit.jsonl"
    log = TamperEvidentAuditLog(
        log_p,
        private_key_path=kp.private_key_path,
        public_key_path=kp.public_key_path,
    )
    for i in range(4):
        log.append(
            tenant="campus-edge",
            event_type="flow.decision",
            actor="fogguard-orchestrator",
            payload_summary={"seq_i": i, "action": "observe"},
            receipt_id=f"rcpt-{i}",
        )
    ckpt_p = log.write_checkpoint()

    res = verify_audit_log(log_p, trusted_pub_key_path=kp.public_key_path, checkpoint_path=ckpt_p)
    assert res.ok and res.entries_checked == 4 and res.checkpoint_verified

    cli_ok = runner.invoke(
        app, ["audit", "verify", str(log_p), "--pub-key", str(kp.public_key_path), "--json"]
    )
    assert cli_ok.exit_code == 0, cli_ok.output

    # Deleting checkpoint fails closed by default!
    ckpt_backup = ckpt_p.read_text(encoding="utf-8")
    ckpt_p.unlink()
    res_nockpt = verify_audit_log(log_p, trusted_pub_key_path=kp.public_key_path)
    assert not res_nockpt.ok and "checkpoint" in res_nockpt.reason.lower()
    cli_nockpt = runner.invoke(
        app, ["audit", "verify", str(log_p), "--pub-key", str(kp.public_key_path), "--json"]
    )
    assert cli_nockpt.exit_code != 0
    ckpt_p.write_text(ckpt_backup, encoding="utf-8")

    # Modify 1 field inside entry 1 -> tamper detected & reopening ledger refuses append
    orig_lines = log_p.read_text(encoding="utf-8").splitlines()
    tampered_rec = json.loads(orig_lines[1])
    tampered_rec["payload_summary"]["action"] = "allow"
    mod_lines = list(orig_lines)
    mod_lines[1] = json.dumps(tampered_rec)
    log_p.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")
    res_tamper = verify_audit_log(log_p, trusted_pub_key_path=kp.public_key_path)
    assert not res_tamper.ok
    with pytest.raises(ValueError, match="Refusing to append"):
        TamperEvidentAuditLog(
            log_p, private_key_path=kp.private_key_path, public_key_path=kp.public_key_path
        )

    # Restore valid entries, then truncate last entry -> checkpoint detects tail truncation
    log_p.write_text("\n".join(orig_lines[:3]) + "\n", encoding="utf-8")
    res_trunc = verify_audit_log(
        log_p, trusted_pub_key_path=kp.public_key_path, checkpoint_path=ckpt_p
    )
    assert not res_trunc.ok and "truncation" in res_trunc.reason.lower()


def test_rbac_constant_time_and_mtls_bundle(tmp_path: Path) -> None:
    auth = TokenAuthenticator()
    with pytest.raises(ValueError, match="at least 16"):
        auth.register_token("short", subject="x", tenant_id="tenant-a", role="viewer")

    tok_sec = "tok-secops-campus-a-secret-01"
    tok_view = "tok-viewer-campus-a-secret-01"
    tok_adm_scoped = "tok-admin-tenant-a-secret-01"
    auth.register_token(tok_sec, subject="alice", tenant_id="tenant-a", role="secops")
    auth.register_token(tok_view, subject="bob", tenant_id="tenant-a", role="viewer")
    auth.register_token(tok_adm_scoped, subject="carol", tenant_id="tenant-a", role="admin")

    p = auth.authenticate(tok_sec, required_permission="approve:enforce", target_tenant="tenant-a")
    assert p.spiffe_id == "spiffe://fogguard.local/ns/tenant-a/sa/cli"

    # Tenant-scoped admin cannot cross into tenant-b (only platform / '*' admins may)
    with pytest.raises(PermissionError, match="Cross-tenant"):
        auth.authenticate(
            tok_adm_scoped, required_permission="read:alerts", target_tenant="tenant-b"
        )
    with pytest.raises(PermissionError, match="Cross-tenant"):
        auth.authenticate(tok_sec, required_permission="read:alerts", target_tenant="tenant-b")
    with pytest.raises(PermissionError, match="lacks"):
        auth.authenticate(tok_view, required_permission="write:policy", target_tenant="tenant-a")
    with pytest.raises(ValueError, match="Unsafe"):
        spiffe_uri("bad/tenant", "cli")

    mtls = issue_local_mtls_bundle(
        tmp_path / "mtls", service_name="orchestrator", tenant_id="tenant-a"
    )
    cert = x509.load_pem_x509_certificate(mtls["leaf_cert"].read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    assert "spiffe://fogguard.local/ns/tenant-a/sa/orchestrator" in uris

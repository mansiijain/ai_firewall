"""Isolated-lab defensive load, chaos fault-injection, and adversarial robustness benchmarks."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import pandas as pd
import torch
from fastapi.testclient import TestClient
from safetensors.torch import load_file as load_safetensors
from safetensors.torch import save_file as save_safetensors

from fogguard.data.contracts import load_contract
from fogguard.data.synthetic import generate_synthetic_cicids2018
from fogguard.enforcement.agent import GuardedEnforcer
from fogguard.enforcement.drivers import NoopVirtualDriver
from fogguard.enforcement.policy import load_policy_bundle
from fogguard.export.onnx_export import export_run_to_onnx
from fogguard.export.signing import ensure_signing_keypair
from fogguard.models.neural import build_neural_model
from fogguard.placement.simulator import run_placement_simulation
from fogguard.runtime.bus import BusEnvelope, InMemoryBus
from fogguard.runtime.orchestrator import WorkflowOrchestrator
from fogguard.security.audit_log import TamperEvidentAuditLog, verify_audit_log


def _git_short_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    arr = np.asarray(values, dtype=np.float64)
    return float(np.percentile(arr, pct))


def run_load_benchmark(
    *,
    work_dir: Path = Path("artifacts/redteam/load_rt"),
    count: int = 80,
    seed: int = 42,
) -> dict[str, Any]:
    """Measure real API + WorkflowOrchestrator + ONNX end-to-end throughput & tail latency."""
    from fogguard.api.app import create_app

    rng = np.random.Generator(np.random.PCG64(seed))
    api_app = create_app(work_dir=work_dir)
    latencies_ms: list[float] = []
    errors = 0
    wait_double_bill_total = 0.0

    t_start = time.perf_counter()
    with TestClient(api_app) as client:
        for i in range(count):
            is_attack = i % 2 == 1
            payload = {
                "flow_id": f"load-{i:04d}",
                "src_ip": f"198.51.100.{(i % 200) + 10}",
                "dst_ip": "10.0.0.5",
                "packet_count": 180 if is_attack else int(rng.integers(5, 25)),
                "osmotic_override": "lite" if i % 4 == 0 else "full",
                "features": {
                    "Tot Fwd Pkts": float(rng.integers(80, 300) if is_attack else 6),
                    "Fwd Pkt Len Max": float(1460.0 if is_attack else 512.0),
                    "Flow Pkts/s": float(15000.0 if is_attack else 120.0),
                },
            }
            req_t0 = time.perf_counter()
            resp = client.post("/api/v1/flows/score", json=payload)
            elapsed_ms = (time.perf_counter() - req_t0) * 1000.0
            latencies_ms.append(elapsed_ms)
            if resp.status_code != 200:
                errors += 1
            else:
                body = resp.json()
                wait_double_bill_total += float(body.get("trilemma_wait_billed_ms", 0.0))
        api_app.state.container.refresh_audit_checkpoint()

    total_sec = max(1e-6, time.perf_counter() - t_start)
    return {
        "requests": count,
        "errors": errors,
        "throughput_rps": round(count / total_sec, 2),
        "total_duration_sec": round(total_sec, 3),
        "p50_ms": round(_percentile(latencies_ms, 50.0), 3),
        "p95_ms": round(_percentile(latencies_ms, 95.0), 3),
        "p99_ms": round(_percentile(latencies_ms, 99.0), 3),
        "coordinator_wait_double_billed_ms": round(wait_double_bill_total, 4),
        "observe_default_enforced": False,
    }


def run_chaos_fault_injection(
    *,
    work_dir: Path = Path("artifacts/redteam/chaos_rt"),
    seed: int = 42,
) -> dict[str, Any]:
    """Inject controlled worker crashes, cloud partitions, enforcer restarts, and audit flips."""
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Message bus transient handler failure + DLQ containment
    bus = InMemoryBus(max_retries=2, base_backoff_s=0.001, seed=seed)

    async def _always_fail(_msg: BusEnvelope) -> None:
        raise RuntimeError("Injected transient FaaS worker failure")

    async def _run_bus_chaos() -> int:
        await bus.subscribe("fogguard.chaos.test", _always_fail)
        await bus.publish(
            BusEnvelope(
                topic="fogguard.chaos.test",
                payload={"probe": 1},
                correlation_id="chaos-1",
            )
        )
        return len(bus.dlq)

    dlq_hits = asyncio.run(_run_bus_chaos())

    # Also confirm orchestrator survives worker fault without raising unhandled crash
    plan_p = Path("artifacts/workflows/detect-and-respond.plan.json")
    plan = json.loads(plan_p.read_text(encoding="utf-8")) if plan_p.exists() else {"stages": []}
    orch = WorkflowOrchestrator(osmotic_mode="auto", dry_run=True)
    wf_ok = orch.invoke_sync(
        plan,
        {"flow_id": "chaos-recovery", "src_ip": "198.51.100.77", "packet_count": 30},
    )

    # 2. Cloud disconnect partition + node failures -> SecurityAware fallback
    sim = run_placement_simulation(
        plan,
        strategy_name="security_aware",
        n_nodes=24,
        n_flows=100,
        cloud_disconnect_at=0.25,
        failure_rate=0.10,
        seed=seed,
    )

    # 3. Enforcer startup crash-recovery rollback (orphan rule flush + persistent kill switch)
    enf_state = work_dir / "chaos_enforcer_state.json"
    enf_state.write_text(
        json.dumps(
            {
                "active_rules": {
                    "203.0.113.99/32": {
                        "target_cidr": "203.0.113.99/32",
                        "action": "block",
                        "expires_at_epoch": time.time() - 60.0,
                    }
                },
                "kill_switch_active": False,
                "seen_command_ids": [],
            }
        ),
        encoding="utf-8",
    )
    bundle = load_policy_bundle(Path("policies/observe-only.yaml"))
    recovered = GuardedEnforcer(
        bundle,
        driver=NoopVirtualDriver(),
        enforce_enabled=False,
        state_path=enf_state,
    )
    flushed_orphans = recovered.recover_or_rollback(actor="chaos-startup-recovery")
    recovered_snap = recovered.status_snapshot()
    ks_cmds = recovered.kill_switch(actor="chaos-test", reason="Isolated crash-recovery probe")

    # 4. Tamper-evident audit log fault detection (byte flip -> deterministic reject)
    keys_dir = work_dir / "keys"
    kp = ensure_signing_keypair(keys_dir)
    audit_path = work_dir / "chaos_audit.jsonl"
    if audit_path.exists():
        audit_path.unlink()
    ckpt_path = work_dir / "chaos_audit.checkpoint.json"
    if ckpt_path.exists():
        ckpt_path.unlink()
    ledger = TamperEvidentAuditLog(
        audit_path,
        private_key_path=kp.private_key_path,
        public_key_path=kp.public_key_path,
        checkpoint_path=ckpt_path,
        signer_id="fogguard-chaos",
    )
    ledger.append(tenant="chaos", event_type="probe.1", actor="test", payload_summary={"ok": True})
    ledger.write_checkpoint()
    before_tamper = verify_audit_log(
        audit_path,
        trusted_pub_key_path=kp.public_key_path,
        checkpoint_path=ckpt_path,
    )
    raw_rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
    raw_rec["payload_summary"]["ok"] = False
    audit_path.write_text(json.dumps(raw_rec) + "\n", encoding="utf-8")
    after_tamper = verify_audit_log(
        audit_path,
        trusted_pub_key_path=kp.public_key_path,
        checkpoint_path=ckpt_path,
    )

    return {
        "dlq_captured_faults": dlq_hits,
        "orchestrator_recovery_label": wf_ok.effective_security_label,
        "cloud_disconnect_placed_rate": round(sim.placed_flow_rate, 4),
        "cloud_disconnect_security_compliance": round(sim.security_compliant_rate, 4),
        "cloud_disconnect_trust_violation_rate": round(sim.trust_violation_rate, 4),
        "cloud_disconnect_privacy_violation_rate": round(sim.privacy_violation_rate, 4),
        "cloud_disconnect_p95_ms": round(sim.p95_latency_ms, 3),
        "enforcer_flushed_orphan_count": flushed_orphans,
        "enforcer_startup_reaped_orphans": (
            flushed_orphans == 1 and recovered_snap["active_rules_count"] == 0
        ),
        "kill_switch_flushed_commands": len(ks_cmds) >= 1,
        "audit_valid_before_tamper": before_tamper.ok,
        "audit_tamper_detected": not after_tamper.ok,
    }


def _load_sample_matrix(
    *,
    prep: dict[str, Any],
    work_dir: Path,
    sample_limit: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, str]:
    """Load standardized & raw sample matrices with explicit real vs synthetic provenance."""
    feat_names = list(prep["feature_names"])
    mean = np.asarray(prep["mean"], dtype=np.float32)
    scale = np.asarray(prep["scale"], dtype=np.float32)
    scale = np.where(scale == 0.0, 1.0, scale)
    clip_z = float(prep.get("clip_z", 10.0) or 10.0)
    classes = list(prep["classes"])
    class_to_idx = {c: i for i, c in enumerate(classes)}

    real_pq = Path("data/processed/cicflow-v1/cicids2018-ddos.parquet")
    meta_pq = real_pq.with_suffix(".meta.json")
    if real_pq.exists():
        meta_synth = False
        if meta_pq.exists():
            meta_obj = json.loads(meta_pq.read_text(encoding="utf-8"))
            meta_synth = bool(meta_obj.get("is_synthetic", False))
        df = pd.read_parquet(real_pq)
        parts: list[pd.DataFrame] = []
        per_cls = max(10, sample_limit // max(1, len(classes)))
        for cls in classes:
            sub = df[df["Label"] == cls]
            if len(sub) > 0:
                parts.append(sub.sample(n=min(len(sub), per_cls), random_state=seed))
        sample_df = pd.concat(parts, ignore_index=True).head(sample_limit)
        data_origin = "synthetic / pending real data" if meta_synth else "real-cicids2018"
    else:
        syn_csv = work_dir / "adversarial_fallback_cicids2018.csv"
        generate_synthetic_cicids2018(syn_csv, n_rows=max(sample_limit * 2, 300), seed=seed)
        sample_df = pd.read_csv(syn_csv).head(sample_limit)
        data_origin = "synthetic / pending real data"

    x_raw = np.zeros((len(sample_df), len(feat_names)), dtype=np.float32)
    for j, fname in enumerate(feat_names):
        if fname in sample_df.columns:
            col = pd.to_numeric(sample_df[fname], errors="coerce").fillna(0.0).to_numpy()
            x_raw[:, j] = np.nan_to_num(col, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float32)

    y_idx = np.asarray(
        [class_to_idx.get(str(v), 0) for v in sample_df["Label"]],
        dtype=np.int64,
    )
    x_std = np.clip((x_raw - mean) / scale, -clip_z, clip_z).astype(np.float32)
    return x_raw, x_std, y_idx, np.asarray([mean, scale], dtype=np.float32), data_origin


def _apply_invariant_clip(
    z_adv: np.ndarray,
    z_clean: np.ndarray,
    *,
    mean: np.ndarray,
    scale: np.ndarray,
    z_min: np.ndarray,
    z_max: np.ndarray,
    mutable_mask: np.ndarray,
    eps: float,
) -> np.ndarray:
    delta = np.clip(z_adv - z_clean, -eps, eps) * mutable_mask
    candidate = np.clip(z_clean + delta, z_min, z_max)
    # Round trip raw non-negative check cleanly without drifting outside domain
    raw_val = candidate * scale + mean
    raw_val = np.where(raw_val < 0.0, np.maximum(0.0, z_clean * scale + mean), raw_val)
    return np.asarray((raw_val - mean) / scale, dtype=np.float32)


def ensure_fallback_onnx_bundle(
    dest_dir: Path,
    *,
    model_name: str = "dcnn_bilstm",
    seed: int = 42,
) -> Path:
    """Create a deterministic lightweight ONNX + safetensors bundle for fresh-clone tests."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if (dest_dir / "preprocessor.json").exists() and (dest_dir / "model.onnx").exists():
        return dest_dir

    contract = load_contract("cicflow-v1")
    fnames = contract.feature_names(numeric_only=True)
    num_features = len(fnames)
    num_classes = len(contract.classes)

    torch.manual_seed(seed)
    model = build_neural_model(model_name, num_features=num_features, num_classes=num_classes)
    save_safetensors(model.state_dict(), os.fspath(dest_dir / "model.safetensors"))
    prep_obj = {
        "model": model_name,
        "profile": "cicflow-v1",
        "num_features": num_features,
        "num_classes": num_classes,
        "feature_names": fnames,
        "classes": contract.classes,
        "mean": [0.0] * num_features,
        "scale": [1.0] * num_features,
        "clip_z": 10.0,
    }
    (dest_dir / "preprocessor.json").write_text(json.dumps(prep_obj, indent=2), encoding="utf-8")
    export_run_to_onnx(dest_dir)
    return dest_dir


def _ensure_adversarial_bundle(bundle_dir: Path, work_dir: Path, seed: int) -> tuple[Path, bool]:
    """Return existing flagship bundle or create a deterministic lightweight fallback."""
    if (bundle_dir / "preprocessor.json").exists() and (bundle_dir / "model.safetensors").exists():
        return bundle_dir, False
    fb_dir = ensure_fallback_onnx_bundle(
        work_dir / "fallback_bundle", model_name="dcnn_bilstm", seed=seed
    )
    return fb_dir, True


def run_adversarial_and_shift_benchmark(
    *,
    bundle_dir: Path = Path("artifacts/runs/cicids2018_honest_flagship"),
    work_dir: Path = Path("artifacts/redteam/adv_rt"),
    sample_limit: int = 120,
    seed: int = 42,
) -> dict[str, Any]:
    """Run defensive invariant-bounded FGSM/PGD + distribution-shift tests against own model."""
    work_dir.mkdir(parents=True, exist_ok=True)
    resolved_dir, is_fallback_weights = _ensure_adversarial_bundle(bundle_dir, work_dir, seed)
    prep_path = resolved_dir / "preprocessor.json"
    weights_path = resolved_dir / "model.safetensors"

    prep: dict[str, Any] = json.loads(prep_path.read_text(encoding="utf-8"))
    feat_names = list(prep["feature_names"])
    num_features = int(prep["num_features"])
    num_classes = int(prep["num_classes"])
    clip_z = float(prep.get("clip_z", 10.0) or 10.0)

    model = build_neural_model(
        str(prep["model"]), num_features=num_features, num_classes=num_classes
    )
    model.load_state_dict(load_safetensors(os.fspath(weights_path)))
    model.eval()

    x_raw, x_std, y_true, stats, data_origin = _load_sample_matrix(
        prep=prep, work_dir=work_dir, sample_limit=sample_limit, seed=seed
    )
    mean, scale = stats[0], stats[1]

    contract = load_contract("cicflow-v1")
    specs = {f.name: f for f in contract.features}
    z_min = np.full(num_features, -clip_z, dtype=np.float32)
    z_max = np.full(num_features, clip_z, dtype=np.float32)
    mutable_mask = np.ones(num_features, dtype=np.float32)
    for idx, fname in enumerate(feat_names):
        spec = specs.get(fname)
        if fname in {"Dst Port", "Protocol"} or (spec is not None and spec.dtype == "int64"):
            mutable_mask[idx] = 0.0
        if spec is not None and spec.min_value is not None:
            z_min[idx] = max(-clip_z, float((spec.min_value - mean[idx]) / scale[idx]))
        if spec is not None and spec.max_value is not None:
            z_max[idx] = min(clip_z, float((spec.max_value - mean[idx]) / scale[idx]))

    # PyTorch clean accuracy
    with torch.no_grad():
        clean_logits = model(torch.from_numpy(x_std)).numpy()
    clean_preds = np.argmax(clean_logits, axis=1)
    clean_acc = float(np.mean(clean_preds == y_true))

    loss_fn = torch.nn.CrossEntropyLoss()
    y_t = torch.from_numpy(y_true)

    # 1. Bounded FGSM (eps = 0.15 in standardized space, contract-invariant clipped)
    x_t = torch.from_numpy(x_std.copy()).requires_grad_(True)
    loss = loss_fn(model(x_t), y_t)
    loss.backward()
    assert x_t.grad is not None
    fgsm_cand = x_std + 0.15 * x_t.grad.sign().detach().numpy()
    x_fgsm = _apply_invariant_clip(
        fgsm_cand,
        x_std,
        mean=mean,
        scale=scale,
        z_min=z_min,
        z_max=z_max,
        mutable_mask=mutable_mask,
        eps=0.15,
    )
    with torch.no_grad():
        fgsm_acc = float(
            np.mean(np.argmax(model(torch.from_numpy(x_fgsm)).numpy(), axis=1) == y_true)
        )

    # 2. Bounded 5-step PGD (eps = 0.25, alpha = 0.06)
    x_pgd = x_std.copy()
    for _ in range(5):
        xt = torch.from_numpy(x_pgd).requires_grad_(True)
        model.zero_grad()
        loss_fn(model(xt), y_t).backward()
        assert xt.grad is not None
        step_cand = x_pgd + 0.06 * xt.grad.sign().detach().numpy()
        x_pgd = _apply_invariant_clip(
            step_cand,
            x_std,
            mean=mean,
            scale=scale,
            z_min=z_min,
            z_max=z_max,
            mutable_mask=mutable_mask,
            eps=0.25,
        )
    with torch.no_grad():
        pgd_acc = float(
            np.mean(np.argmax(model(torch.from_numpy(x_pgd)).numpy(), axis=1) == y_true)
        )

    # Check INT8/FP32 ONNX transfer if exported ONNX model exists
    int8_path = resolved_dir / "model_int8.onnx"
    onnx_transfer_path = int8_path if int8_path.exists() else (resolved_dir / "model.onnx")
    onnx_pgd_transfer_acc: float | None = None
    if onnx_transfer_path.exists():
        sess = ort.InferenceSession(
            os.fspath(onnx_transfer_path), providers=["CPUExecutionProvider"]
        )
        onnx_logits = np.asarray(sess.run(["logits"], {"features": x_pgd})[0])
        onnx_pgd_transfer_acc = float(np.mean(np.argmax(onnx_logits, axis=1) == y_true))

    # 3. Distribution shift (rate scaling + seeded z-noise sigma=0.25)
    rng = np.random.Generator(np.random.PCG64(seed))
    noise = rng.normal(loc=0.0, scale=0.25, size=x_std.shape).astype(np.float32) * mutable_mask
    x_shift = np.clip(x_std + noise, z_min, z_max).astype(np.float32)
    with torch.no_grad():
        shift_preds = np.argmax(model(torch.from_numpy(x_shift)).numpy(), axis=1)
    shift_acc = float(np.mean(shift_preds == y_true))
    prediction_stability = float(np.mean(shift_preds == clean_preds))

    return {
        "bundle_dir": os.fspath(resolved_dir),
        "model": f"{prep['model']} (fallback-ci)" if is_fallback_weights else str(prep["model"]),
        "is_fallback_weights": is_fallback_weights,
        "data_origin": data_origin,
        "samples_evaluated": int(len(x_raw)),
        "clean_accuracy": round(clean_acc, 4),
        "fgsm_eps015_accuracy": round(fgsm_acc, 4),
        "pgd5_eps025_accuracy": round(pgd_acc, 4),
        "int8_onnx_pgd_transfer_accuracy": (
            round(onnx_pgd_transfer_acc, 4) if onnx_pgd_transfer_acc is not None else None
        ),
        "distribution_shift_accuracy": round(shift_acc, 4),
        "distribution_shift_stability": round(prediction_stability, 4),
        "invariant_l_inf_norm_max": round(float(np.max(np.abs(x_pgd - x_std))), 4),
    }


def run_full_redteam_suite(
    *,
    output_dir: Path = Path("artifacts/redteam"),
    load_count: int = 80,
    adv_samples: int = 120,
    seed: int = 42,
) -> dict[str, Any]:
    """Execute complete isolated-lab red-team suite and persist signed/hashed evidence artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    cfg = {
        "load_count": load_count,
        "adv_samples": adv_samples,
        "seed": seed,
        "scope": "defensive-isolated-lab",
    }
    config_hash = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode("utf-8")).hexdigest()[:16]

    load_res = run_load_benchmark(work_dir=output_dir / "load_rt", count=load_count, seed=seed)
    chaos_res = run_chaos_fault_injection(work_dir=output_dir / "chaos_rt", seed=seed)
    adv_res = run_adversarial_and_shift_benchmark(
        work_dir=output_dir / "adv_rt", sample_limit=adv_samples, seed=seed
    )

    passed = (
        load_res["errors"] == 0
        and load_res["coordinator_wait_double_billed_ms"] == 0.0
        and chaos_res["dlq_captured_faults"] >= 1
        and chaos_res["enforcer_startup_reaped_orphans"] is True
        and chaos_res["audit_valid_before_tamper"] is True
        and chaos_res["audit_tamper_detected"] is True
        and chaos_res["cloud_disconnect_trust_violation_rate"] == 0.0
        and chaos_res["cloud_disconnect_privacy_violation_rate"] == 0.0
        and chaos_res["cloud_disconnect_security_compliance"] >= 0.95
    )

    report = {
        "schema": "fogguard-redteam/v1",
        "executed_at": datetime.now(UTC).isoformat(),
        "git_commit": _git_short_commit(),
        "config_hash": config_hash,
        "seed": seed,
        "passed": passed,
        "load": load_res,
        "chaos": chaos_res,
        "adversarial_and_shift": adv_res,
    }
    json_path = output_dir / "redteam_report.json"
    md_path = output_dir / "redteam_report.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = "\n".join(
        [
            "# FogGuard Isolated-Lab Red-Team & Hardening Report",
            "",
            f"- Executed: `{report['executed_at']}` | Commit: `{report['git_commit']}` | "
            f"Config hash: `{config_hash}` | Seed: `{seed}`",
            f"- Overall Status: **{'PASS' if passed else 'FAIL'}**",
            f"- Data Provenance: `{adv_res['data_origin']}` (`n={adv_res['samples_evaluated']}`)",
            "",
            "## 1. Load & Trilemma Accounting Benchmark",
            f"- Requests: `{load_res['requests']}` | Errors: `{load_res['errors']}`",
            f"- Throughput: `{load_res['throughput_rps']} RPS`",
            f"- Latency: `p50={load_res['p50_ms']} ms`, `p95={load_res['p95_ms']} ms`, "
            f"`p99={load_res['p99_ms']} ms`",
            f"- Coordinator Wait Double-Billed: "
            f"`{load_res['coordinator_wait_double_billed_ms']} ms`",
            "",
            "## 2. Chaos Fault Injection",
            f"- Bus DLQ Faults Captured: `{chaos_res['dlq_captured_faults']}`",
            f"- Cloud Disconnect Security Compliance: "
            f"`{chaos_res['cloud_disconnect_security_compliance']}` "
            f"(p95=`{chaos_res['cloud_disconnect_p95_ms']} ms`)",
            f"- Startup Crash-Recovery Reaped Orphan Rules: "
            f"`{chaos_res['enforcer_startup_reaped_orphans']}`",
            f"- Audit Tamper Detected Deterministically: `{chaos_res['audit_tamper_detected']}`",
            "",
            "## 3. Invariant-Bounded Adversarial & Distribution Shift",
            f"- Clean Holdout Accuracy: `{adv_res['clean_accuracy']}`",
            f"- Bounded FGSM (`eps=0.15`) Accuracy: `{adv_res['fgsm_eps015_accuracy']}`",
            f"- Bounded 5-step PGD (`eps=0.25`) Accuracy: `{adv_res['pgd5_eps025_accuracy']}`",
            f"- INT8 ONNX Transfer PGD Accuracy: `{adv_res['int8_onnx_pgd_transfer_accuracy']}`",
            f"- Distribution Shift (`sigma=0.25`) Accuracy / Stability: "
            f"`{adv_res['distribution_shift_accuracy']}` / "
            f"`{adv_res['distribution_shift_stability']}`",
            "",
        ]
    )
    md_path.write_text(md, encoding="utf-8")
    return report

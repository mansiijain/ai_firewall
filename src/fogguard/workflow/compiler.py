"""DAG compiler & Ed25519 plan signer for validated fogguard-workflow/v1 definitions."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fogguard.export.signing import (
    ensure_signing_keypair,
    sign_artifact_bundle,
    verify_artifact_bundle,
)
from fogguard.workflow.analyzer import AnalysisReport, analyze_workflow
from fogguard.workflow.parser import load_workflow
from fogguard.workflow.schema import WorkflowSpec


class WorkflowCompileError(ValueError):
    """Raised when workflow compilation is blocked by static analysis errors."""


def _canonical_plan_sha256(plan: dict[str, Any]) -> str:
    basis = {k: v for k, v in plan.items() if k not in {"compiled_at", "plan_sha256"}}
    encoded = json.dumps(basis, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def compile_workflow_spec(
    spec: WorkflowSpec,
    *,
    strict_warnings: bool = False,
    source_path: str = "<memory>",
) -> tuple[dict[str, Any], AnalysisReport]:
    """Analyze and compile a WorkflowSpec into a deterministic executable DAG plan."""
    report = analyze_workflow(spec)
    if not report.passed:
        errs = [d.message for d in report.diagnostics if d.severity == "error"]
        raise WorkflowCompileError(
            f"Workflow '{spec.metadata.name}' failed static analysis ({len(errs)} errors): "
            + "; ".join(errs[:3])
        )
    if strict_warnings and report.warnings_count > 0:
        warns = [d.message for d in report.diagnostics if d.severity == "warning"]
        raise WorkflowCompileError(
            f"Workflow '{spec.metadata.name}' blocked in strict-warnings mode: "
            + "; ".join(warns[:3])
        )

    nodes = spec.node_map()
    compiled_stages = []
    for nid in report.topological_order:
        n = nodes[nid]
        compiled_stages.append(
            {
                "id": n.id,
                "function": n.function,
                "kind": n.kind,
                "input_type": n.input_type,
                "output_type": n.output_type,
                "effective_confidentiality": report.effective_labels.get(n.id, n.sec_level.name),
                "max_clearance": n.clearance_level.name,
                "integrity_in": n.min_integrity_in.name,
                "integrity_out": n.out_integrity.name,
                "target_tier": n.target_tier,
                "trust_min": n.trust_min,
                "privacy_zone": n.privacy_zone,
                "sandbox": n.sandbox,
                "max_latency_ms": n.max_latency_ms,
                "memory_mb": n.memory_mb,
                "idempotent": n.idempotent,
                "retries": n.retries,
                "timeout_ms": n.timeout_ms,
                "branches": [arm.model_dump() for arm in n.branches],
                "parallel_targets": list(n.parallel_targets),
                "join_target": n.join_target,
                "collection_field": n.collection_field,
                "unwrap_default": n.unwrap_default,
                "declassify": n.declassify.model_dump() if n.declassify else None,
                "recursion": n.recursion.model_dump() if n.recursion else None,
            }
        )

    norm_src = source_path if source_path == "<memory>" else Path(source_path).as_posix()
    plan_core: dict[str, Any] = {
        "schema": "fogguard-compiled-plan/v1",
        "workflow_name": spec.metadata.name,
        "version": spec.metadata.version,
        "tenant": spec.metadata.tenant,
        "compliance_profile": spec.metadata.compliance_profile,
        "source_path": norm_src,
        "compiled_at": datetime.now(UTC).isoformat(),
        "critical_path_ms": round(report.critical_path_ms, 3),
        "placement": spec.placement.model_dump(),
        "triggers": [t.model_dump() for t in spec.triggers],
        "stages": compiled_stages,
        "edges": [
            {
                "from": e.source,
                "to": e.target,
                "kind": e.kind,
                "mode": e.mode,
                "guard": e.guard,
                "unwraps_maybe": e.unwraps_maybe,
            }
            for e in spec.resolved_edges()
        ],
        "analysis_summary": {
            "errors": report.errors_count,
            "warnings": report.warnings_count,
            "notes": report.notes_count,
            "effective_labels": report.effective_labels,
        },
    }
    plan_core["plan_sha256"] = _canonical_plan_sha256(plan_core)
    return plan_core, report


def compile_workflow_file(
    workflow_path: Path,
    *,
    out_path: Path | None = None,
    strict_warnings: bool = False,
) -> tuple[Path, dict[str, Any], AnalysisReport]:
    """Load, verify, compile, and write a workflow DAG plan JSON to disk."""
    spec = load_workflow(workflow_path)
    plan, report = compile_workflow_spec(
        spec,
        strict_warnings=strict_warnings,
        source_path=os.fspath(workflow_path),
    )
    default_dir = Path("artifacts/workflows").resolve()
    if out_path is not None:
        dest = out_path
    else:
        dest = (default_dir / f"{spec.metadata.name}.plan.json").resolve()
        if not dest.is_relative_to(default_dir):
            raise WorkflowCompileError("Compiled output path escapes artifacts/workflows")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(plan, indent=2, allow_nan=False), encoding="utf-8")
    return dest, plan, report


def sign_compiled_plan(
    plan_path: Path,
    *,
    keys_dir: Path = Path("artifacts/keys"),
) -> tuple[Path, dict[str, Any]]:
    """Sign a compiled workflow plan JSON with Ed25519."""
    if not plan_path.exists():
        raise FileNotFoundError(f"Compiled plan not found: {plan_path}")
    kp = ensure_signing_keypair(keys_dir)
    sig_path = plan_path.with_name(plan_path.stem + ".sig.json")
    envelope = sign_artifact_bundle(
        [plan_path],
        private_key_path=kp.private_key_path,
        public_key_path=kp.public_key_path,
        output_sig_path=sig_path,
    )
    return sig_path, envelope


def verify_compiled_plan(
    plan_path: Path,
    *,
    sig_path: Path | None = None,
    trusted_pub_key: Path | None = None,
    allow_untrusted_embedded_key: bool = False,
) -> tuple[bool, str]:
    """Fail-closed Ed25519 signature, manifest-binding, and plan_sha256 verification."""
    if not plan_path.exists():
        return False, f"Compiled plan not found: {plan_path}"
    sp = sig_path or plan_path.with_name(plan_path.stem + ".sig.json")
    ok, msg = verify_artifact_bundle(
        sp,
        trusted_public_key_path=trusted_pub_key,
        artifact_dir=plan_path.parent,
        allow_untrusted_embedded_key=allow_untrusted_embedded_key,
    )
    if not ok:
        return False, msg

    # Verify manifest actually signs this exact plan file and plan_sha256 is consistent
    try:
        envelope = json.loads(sp.read_text(encoding="utf-8"))
        files_map = envelope["manifest"]["files"]
        base_dir = plan_path.parent.resolve()
        rel_key = plan_path.resolve().relative_to(base_dir).as_posix()
        if rel_key not in files_map and plan_path.name not in files_map:
            return False, f"Signed manifest does not cover plan '{plan_path.name}'"

        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        expected_sha = plan_data.get("plan_sha256", "")
        if _canonical_plan_sha256(plan_data) != expected_sha:
            return False, "Compiled plan internal plan_sha256 mismatch"
    except (json.JSONDecodeError, KeyError, ValueError, OSError) as exc:
        return False, f"Plan verification error: {exc}"

    return True, msg

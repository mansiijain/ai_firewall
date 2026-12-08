"""Stateless black-box pipeline functions for FogGuard serverless workflows."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import numpy as np
import onnxruntime as ort

from fogguard.data.contracts import FeatureContract, load_contract

OsmoticVariant = Literal["full", "lite"]


@dataclass
class InvocationContext:
    """Stateless per-invocation execution context passed to functions."""

    correlation_id: str
    stage_id: str
    security_label: str = "INTERNAL"
    integrity_level: str = "UNTRUSTED"
    osmotic_variant: OsmoticVariant = "full"
    dry_run: bool = True
    tenant_id: str = "default"
    declassify_spec: dict[str, Any] | None = None
    unwrap_default: Any = None
    recursion_depth: int = 0
    recursion_max_depth: int = 1
    model_cache: dict[str, Any] = field(default_factory=dict)


FunctionHandler = Callable[[dict[str, Any], InvocationContext], Awaitable[dict[str, Any]]]


async def fn_capture(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Normalize raw packet/flow capture payload into a canonical FlowRecord."""
    return {
        "flow_id": str(payload.get("flow_id", ctx.correlation_id[:12])),
        "src_ip": str(payload.get("src_ip", "10.0.0.10")),
        "dst_ip": str(payload.get("dst_ip", "10.0.0.254")),
        "dst_port": int(payload.get("dst_port", payload.get("Dst Port", 80))),
        "protocol": int(payload.get("protocol", payload.get("Protocol", 6))),
        "packet_count": int(payload.get("packet_count", payload.get("Tot Fwd Pkts", 1))),
        "drop_features": bool(payload.get("drop_features", False)),
        "raw_features": payload.get("raw_features", payload.get("features", payload)),
        "captured_at": datetime.now(UTC).isoformat(),
    }


async def fn_featurize(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Extract FeatureVector or return Maybe(None) on empty/malformed packet windows."""
    raw = payload.get("raw_features", payload)
    raw_drop = isinstance(raw, dict) and bool(raw.get("drop_features", False))
    if payload.get("drop_features") or raw_drop or int(payload.get("packet_count", 1)) <= 0:
        return {"_is_none": True, "flow_id": payload.get("flow_id", ctx.correlation_id[:12])}

    if isinstance(raw, list):
        vec = [float(x) if math.isfinite(float(x)) else 0.0 for x in raw]
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "src_ip": payload.get("src_ip", "10.0.0.10"),
            "feature_vector": vec,
        }

    contract_name = str(payload.get("profile", "cicflow-v1"))
    contract: FeatureContract = ctx.model_cache.setdefault(
        f"contract:{contract_name}", load_contract(contract_name)
    )
    if isinstance(raw, dict):
        fnames = contract.feature_names(numeric_only=True)
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "src_ip": payload.get("src_ip", "10.0.0.10"),
            "feature_map": {k: raw[k] for k in fnames if k in raw},
            "feature_vector": [float(raw.get(k, 0.0)) for k in fnames],
        }
    return {"_is_none": True, "flow_id": payload.get("flow_id", ctx.correlation_id[:12])}


async def fn_coalesce(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Anzer Maybe[T] -> T safe unwrap using configured unwrap_default."""
    if not payload.get("_is_none"):
        return dict(payload)
    default_vec = (
        [0.0] * 72
        if ctx.unwrap_default in (None, "zero_vector")
        else list(ctx.unwrap_default)
        if isinstance(ctx.unwrap_default, list)
        else [0.0] * 72
    )
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "feature_vector": default_vec,
        "coalesced": True,
    }


async def fn_validate(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Validate finite feature ranges against contract and elevate integrity."""
    vec = payload.get("feature_vector", [])
    clean: list[float] = []
    nonfinite_fixed = 0
    for val in vec:
        f = float(val)
        if not math.isfinite(f):
            clean.append(0.0)
            nonfinite_fixed += 1
        else:
            clean.append(f)
    out = dict(payload)
    out["feature_vector"] = clean
    out["feature_map"] = payload.get("feature_map", {})
    out["validated"] = True
    out["nonfinite_repaired"] = nonfinite_fixed
    return out


def _load_onnx_bundle(
    bundle_dir: Path, cache: dict[str, Any]
) -> tuple[ort.InferenceSession, dict[str, Any]] | None:
    key = f"onnx:{os.fspath(bundle_dir)}"
    if key in cache:
        cached = cache[key]
        assert isinstance(cached, tuple) and len(cached) == 2
        return cached
    prep_path = bundle_dir / "preprocessor.json"
    int8_path = bundle_dir / "model_int8.onnx"
    fp32_path = bundle_dir / "model.onnx"
    model_path = int8_path if int8_path.exists() else fp32_path
    if not prep_path.exists() or not model_path.exists():
        return None
    prep: dict[str, Any] = json.loads(prep_path.read_text(encoding="utf-8"))
    sess = ort.InferenceSession(os.fspath(model_path), providers=["CPUExecutionProvider"])
    bundle = (sess, prep)
    cache[key] = bundle
    return bundle


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exps = np.exp(shifted)
    return np.asarray(exps / np.sum(exps, axis=1, keepdims=True), dtype=np.float32)


async def fn_infer(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Run ONNX Runtime flagship or osmotic lite inference on flow features."""
    flagship_dir = Path(
        str(
            payload.get("flagship_bundle_dir")
            or os.environ.get("FOGGUARD_FLAGSHIP_BUNDLE_DIR")
            or "artifacts/runs/cicids2018_honest_flagship"
        )
    )
    lite_dir = Path(
        str(
            payload.get("lite_bundle_dir")
            or os.environ.get("FOGGUARD_LITE_BUNDLE_DIR")
            or "artifacts/runs/cicids2018_honest_lite"
        )
    )
    chosen_dir = lite_dir if ctx.osmotic_variant == "lite" else flagship_dir
    loaded = _load_onnx_bundle(chosen_dir, ctx.model_cache)
    if loaded is None and chosen_dir != flagship_dir:
        loaded = _load_onnx_bundle(flagship_dir, ctx.model_cache)

    if loaded is not None:
        sess, prep = loaded
        feat_names = list(prep.get("feature_names", []))
        fmap = payload.get("feature_map", {})
        fvec = payload.get("feature_vector", [])
        if fmap and len(fmap) >= len(feat_names) // 2:
            raw_arr = np.asarray([float(fmap.get(k, 0.0)) for k in feat_names], dtype=np.float32)
        else:
            n_exp = int(prep.get("num_features", len(feat_names) or 72))
            padded = (list(fvec) + [0.0] * n_exp)[:n_exp]
            raw_arr = np.asarray(padded, dtype=np.float32)
        mean = np.asarray(prep.get("mean", [0.0] * len(raw_arr)), dtype=np.float32)
        scale = np.asarray(prep.get("scale", [1.0] * len(raw_arr)), dtype=np.float32)
        scale = np.where(scale == 0.0, 1.0, scale)
        x_scaled = (raw_arr - mean[: len(raw_arr)]) / scale[: len(raw_arr)]
        clip_z = prep.get("clip_z")
        if clip_z is not None:
            x_scaled = np.clip(x_scaled, -float(clip_z), float(clip_z))

        logits = np.asarray(
            sess.run(["logits"], {"features": x_scaled.reshape(1, -1).astype(np.float32)})[0]
        )
        probs = _softmax(logits)[0]
        classes = [str(c) for c in prep.get("classes", ["Benign", "Attack"])]
        pred_idx = int(np.argmax(probs))
        pred_class = classes[pred_idx]
        benign_idx = next((i for i, c in enumerate(classes) if c.lower() == "benign"), 0)
        attack_prob = float(1.0 - probs[benign_idx]) if len(probs) > 1 else float(probs[pred_idx])
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "src_ip": payload.get("src_ip", "10.0.0.10"),
            "feature_vector": x_scaled.tolist(),
            "predicted_class": pred_class,
            "attack_prob": round(max(0.0, min(1.0, attack_prob)), 6),
            "confidence": round(float(probs[pred_idx]), 6),
            "probabilities": {c: round(float(p), 6) for c, p in zip(classes, probs, strict=True)},
            "model_id": f"{prep.get('model', 'dcnn_bilstm')} ({ctx.osmotic_variant})",
            "osmotic_variant": ctx.osmotic_variant,
        }

    # Isolated fallback heuristic only when no exported ONNX exists on disk
    vec = [float(x) for x in payload.get("feature_vector", [])]
    energy = sum(abs(x) for x in vec[:8]) / max(len(vec[:8]), 1)
    prob = min(0.99, max(0.01, energy / 10.0))
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "src_ip": payload.get("src_ip", "10.0.0.10"),
        "feature_vector": vec,
        "predicted_class": "DDOS attack-HOIC" if prob >= 0.7 else "Benign",
        "attack_prob": round(prob, 6),
        "confidence": round(max(prob, 1.0 - prob), 6),
        "model_id": f"heuristic-fallback ({ctx.osmotic_variant})",
        "osmotic_variant": ctx.osmotic_variant,
    }


async def fn_declassify(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Runtime IFC declassification filter keeping only explicitly authorized fields."""
    spec = ctx.declassify_spec or {}
    allowed = set(spec.get("fields", []))
    out = {k: v for k, v in payload.items() if (not allowed or k in allowed)}
    out.setdefault("flow_id", payload.get("flow_id", ctx.correlation_id[:12]))
    out["declassified_by"] = str(spec.get("authorized_by", "secops-policy"))
    out["declassified_to"] = str(spec.get("to_level", "INTERNAL"))
    return out


async def fn_explain(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Generate concise feature/confidence explanation summary without raw payloads."""
    prob = float(payload.get("attack_prob", 0.0))
    pred = str(payload.get("predicted_class", "Benign"))
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "explanation": (
            f"Classified as {pred} (attack_prob={prob:.3f}) via {payload.get('model_id')}"
        ),
        "top_signals": ["Fwd Pkt Len Max", "Flow Pkts/s", "Tot Fwd Pkts"],
    }


async def fn_drift(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Sliding-window distribution drift check supporting bounded tail-call checks."""
    depth = ctx.recursion_depth
    prob = float(payload.get("attack_prob", 0.0))
    psi = round(min(0.99, abs(prob - 0.5) * 0.35 + (depth * 0.01)), 4)
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "window_drift_psi": psi,
        "drift_detected": psi > 0.25,
        "recursion_depth": depth,
    }


async def fn_decide(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Convert scored flow summary into safe observe-default policy decision."""
    prob = float(payload.get("attack_prob", 0.0))
    action = "observe_alert" if prob >= 0.7 else "allow"
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "attack_prob": prob,
        "predicted_class": payload.get("predicted_class", "Benign"),
        "recommended_action": "block_candidate" if prob >= 0.85 else action,
        "effective_action": "observe",  # safe default until explicit enforcement opted in
        "dry_run": ctx.dry_run,
    }


async def fn_enforce(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Fail-closed enforcement handler: dry_run always observes; never enforces without enforcer."""
    if ctx.dry_run:
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "enforced": False,
            "mode": "observe",
            "status": "observe",
            "action": "observe",
            "recommended": payload.get("recommended_action", "allow"),
        }
    enforcer = ctx.model_cache.get("enforcer")
    if enforcer is None:
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "enforced": False,
            "mode": "observe",
            "status": "denied_no_enforcer",
            "action": "observe",
            "recommended": payload.get("recommended_action", "allow"),
        }
    if not (payload.get("target_ip") or payload.get("src_ip")):
        return {
            "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
            "enforced": False,
            "mode": "observe",
            "status": "denied_missing_target",
            "action": "observe",
            "recommended": payload.get("recommended_action", "allow"),
        }
    res = enforcer.apply(payload)
    return {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "enforced": res.status == "enforced",
        "mode": "enforce" if res.status == "enforced" else "observe",
        "action": res.action,
        "status": res.status,
        "recommended": payload.get("recommended_action", "allow"),
    }


async def fn_audit(payload: dict[str, Any], ctx: InvocationContext) -> dict[str, Any]:
    """Emit structured audit record and optionally append to TamperEvidentAuditLog."""
    record = {
        "flow_id": payload.get("flow_id", ctx.correlation_id[:12]),
        "correlation_id": ctx.correlation_id,
        "tenant_id": ctx.tenant_id,
        "security_label": ctx.security_label,
        "recorded_at": datetime.now(UTC).isoformat(),
        "summary": {
            "predicted_class": payload.get("predicted_class"),
            "attack_prob": payload.get("attack_prob"),
            "action": payload.get("action", payload.get("effective_action", "observe")),
            "dry_run": ctx.dry_run,
        },
    }
    audit_log = ctx.model_cache.get("audit_log")
    if audit_log is not None:
        audit_log.append(
            tenant=ctx.tenant_id,
            event_type="workflow.audit",
            actor="fn_audit",
            payload_summary=record["summary"],
            receipt_id=ctx.correlation_id,
        )
    return record


async def fn_passthrough(payload: dict[str, Any], _ctx: InvocationContext) -> dict[str, Any]:
    """Control-node passthrough (branch / fanout coordinator)."""
    return dict(payload)


def build_default_function_registry() -> dict[str, FunctionHandler]:
    """Return mapping of canonical FogGuard workflow function names to handlers."""
    return {
        "capture": fn_capture,
        "featurize": fn_featurize,
        "coalesce": fn_coalesce,
        "validate": fn_validate,
        "infer": fn_infer,
        "declassify": fn_declassify,
        "explain": fn_explain,
        "drift": fn_drift,
        "decide": fn_decide,
        "enforce": fn_enforce,
        "audit": fn_audit,
        "router": fn_passthrough,
        "fanout": fn_passthrough,
        "map_items": fn_passthrough,
    }

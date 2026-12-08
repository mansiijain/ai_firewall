"""Unit & Hypothesis property tests for Phase 5 serverless runtime & pipeline functions."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.functions.registry import InvocationContext, build_default_function_registry
from fogguard.runtime.bus import BusEnvelope, InMemoryBus
from fogguard.runtime.expr import UnsafeExpressionError, safe_eval_expr
from fogguard.runtime.orchestrator import LocalRuntime, OpenFaaSRuntime, WorkflowOrchestrator
from fogguard.workflow.compiler import compile_workflow_spec
from fogguard.workflow.parser import parse_workflow_yaml

runner = CliRunner()


@pytest.fixture(autouse=True)
def _ensure_onnx_bundles(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Provide lightweight deterministic ONNX bundles when gitignored runs/ is absent in CI."""
    flag_dir = Path("artifacts/runs/cicids2018_honest_flagship")
    lite_dir = Path("artifacts/runs/cicids2018_honest_lite")
    if (flag_dir / "model.onnx").exists() and (lite_dir / "model.onnx").exists():
        return

    from fogguard.redteam.suite import ensure_fallback_onnx_bundle

    base = tmp_path_factory.mktemp("onnx_bundles")
    monkeypatch.setenv(
        "FOGGUARD_FLAGSHIP_BUNDLE_DIR",
        str(ensure_fallback_onnx_bundle(base / "dcnn_bilstm", model_name="dcnn_bilstm")),
    )
    monkeypatch.setenv(
        "FOGGUARD_LITE_BUNDLE_DIR",
        str(ensure_fallback_onnx_bundle(base / "dcnn_bilstm_lite", model_name="dcnn_bilstm_lite")),
    )


def test_ci_fallback_onnx_bundle_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify exact fresh-clone env-var bundle loading path locally as well as in CI."""
    from fogguard.redteam.suite import ensure_fallback_onnx_bundle

    fb_full = ensure_fallback_onnx_bundle(tmp_path / "full", model_name="dcnn_bilstm")
    fb_lite = ensure_fallback_onnx_bundle(tmp_path / "lite", model_name="dcnn_bilstm_lite")
    monkeypatch.setenv("FOGGUARD_FLAGSHIP_BUNDLE_DIR", str(fb_full))
    monkeypatch.setenv("FOGGUARD_LITE_BUNDLE_DIR", str(fb_lite))

    plan = json.loads(
        Path("artifacts/workflows/detect-and-respond.plan.json").read_text(encoding="utf-8")
    )
    res = WorkflowOrchestrator(osmotic_mode="auto", dry_run=True).invoke_sync(
        plan,
        {
            "flow_id": "fb-probe",
            "src_ip": "192.168.1.5",
            "packet_count": 10,
            "simulate_high_load": True,
        },
    )
    assert "dcnn_bilstm_lite (lite)" in res.stage_outputs["infer_ids"]["model_id"]


def test_flagship_plan_runs_end_to_end_with_real_onnx_and_ifc_declassification() -> None:
    plan_path = Path("artifacts/workflows/detect-and-respond.plan.json")
    assert plan_path.exists()
    plan = json.loads(plan_path.read_text(encoding="utf-8"))

    orch = WorkflowOrchestrator(osmotic_mode="full", dry_run=True)

    # Craft high-magnitude DDoS-like burst input carrying raw 5-tuple + features
    event = {
        "flow_id": "flow-ddos-01",
        "src_ip": "192.168.50.99",
        "dst_ip": "10.0.0.5",
        "packet_count": 2500,
        "Tot Fwd Pkts": 2500.0,
        "Fwd Pkt Len Max": 1460.0,
        "Flow Pkts/s": 95000.0,
        "Flow Byts/s": 50000000.0,
    }
    res = orch.invoke_sync(plan, event, idempotency_key="evt-001")
    assert res.workflow_name == "fogguard-detect-and-respond"
    assert res.effective_security_label == "INTERNAL"
    assert res.trilemma.coordinator_wait_billed_ms == 0.0
    assert res.trilemma.total_billed_ms == pytest.approx(res.trilemma.leaf_compute_ms)
    assert res.trilemma.max_call_stack_depth == 1
    assert "infer_ids" in res.stage_outputs
    assert "dcnn_bilstm (full)" in res.stage_outputs["infer_ids"]["model_id"]

    # Declassification stage must strip raw sensitive fields (src_ip, feature_vector)
    dec_out = res.stage_outputs["declassify_telemetry"]
    assert "src_ip" not in dec_out
    assert "feature_vector" not in dec_out
    assert "attack_prob" in dec_out
    assert dec_out["declassified_to"] == "INTERNAL"

    # Idempotency deduplication returns cached output without re-executing stages
    prev_inv = res.trilemma.invocations
    res_dup = orch.invoke_sync(plan, event, idempotency_key="evt-001")
    assert res_dup.correlation_id == res.correlation_id
    assert res_dup.trilemma.invocations == prev_inv


def test_osmotic_lite_switching_and_maybe_coalesce_fallback() -> None:
    plan = json.loads(
        Path("artifacts/workflows/detect-and-respond.plan.json").read_text(encoding="utf-8")
    )
    orch = WorkflowOrchestrator(osmotic_mode="auto", dry_run=True)

    # Trigger osmotic lite + Maybe(None) via drop_features=True
    event_lite = {
        "flow_id": "flow-coalesce-01",
        "src_ip": "10.0.1.5",
        "packet_count": 5,
        "drop_features": True,
        "simulate_high_load": True,
    }
    res = orch.invoke_sync(plan, event_lite)
    assert res.osmotic_switches == 1
    assert res.stage_outputs["featurize_flow"]["_is_none"] is True
    assert res.stage_outputs["coalesce_features"].get("coalesced") is True
    assert len(res.stage_outputs["coalesce_features"]["feature_vector"]) == 72
    assert "dcnn_bilstm_lite (lite)" in res.stage_outputs["infer_ids"]["model_id"]


def test_parallel_foreach_retry_dlq_and_openfaas_http_adapter() -> None:
    yaml_text = """
apiVersion: fogguard-workflow/v1
kind: Workflow
metadata:
  name: batch-test
  version: 1.0.0
triggers:
  - id: t1
    mode: pubsub
    event: batch.ready
    topic: fogguard.batch
    action: batch_step
nodes:
  - id: batch_step
    function: explain
    kind: for_each
    input_type: List[DeclassifiedSummary]
    output_type: List[Explanation]
    confidentiality: INTERNAL
    max_clearance: INTERNAL
    integrity_in: UNTRUSTED
    integrity_out: TRUSTED
  - id: par_node
    function: fanout
    kind: parallel
    input_type: JsonObject
    output_type: JsonObject
    confidentiality: INTERNAL
    max_clearance: INTERNAL
    integrity_in: TRUSTED
    integrity_out: TRUSTED
    parallel_targets: [audit_a, audit_b]
  - id: audit_a
    function: decide
    input_type: JsonObject
    output_type: PolicyDecision
    confidentiality: INTERNAL
    max_clearance: INTERNAL
    integrity_in: TRUSTED
    integrity_out: TRUSTED
  - id: audit_b
    function: audit
    kind: sink
    input_type: JsonObject
    output_type: AuditReceipt
    confidentiality: INTERNAL
    max_clearance: INTERNAL
    integrity_in: TRUSTED
    integrity_out: ATTESTED
edges:
  - from: batch_step
    to: par_node
    mode: pubsub
    topic: fogguard.par
"""
    spec = parse_workflow_yaml(yaml_text)
    plan, _ = compile_workflow_spec(spec)
    orch = WorkflowOrchestrator()
    res = orch.invoke_sync(
        plan,
        {
            "items": [
                {"flow_id": "f1", "attack_prob": 0.9, "predicted_class": "DDoS"},
                {"flow_id": "f2", "attack_prob": 0.1, "predicted_class": "Benign"},
            ]
        },
    )
    assert res.stage_outputs["batch_step"]["count"] == 2
    assert "audit_a" in res.stage_outputs
    assert "audit_b" in res.stage_outputs

    # Retry + DLQ verification on flaky message handler
    bus = InMemoryBus(max_retries=2, base_backoff_s=0.001, seed=7)
    attempts = {"n": 0}

    async def _run_bus_test() -> None:
        async def _flaky(env: BusEnvelope) -> None:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise RuntimeError("transient glitch")

        async def _always_bad(env: BusEnvelope) -> None:
            raise ValueError("permanent failure")

        await bus.subscribe("t.ok", _flaky)
        await bus.subscribe("t.bad", _always_bad)
        await bus.publish(BusEnvelope(topic="t.ok", payload={"x": 1}, idempotency_key="k1"))
        # Duplicate idempotency key is skipped cleanly
        await bus.publish(BusEnvelope(topic="t.ok", payload={"x": 1}, idempotency_key="k1"))
        await bus.publish(BusEnvelope(topic="t.bad", payload={"x": 2}))

    asyncio.run(_run_bus_test())
    assert attempts["n"] == 3
    assert bus.dedup_skipped_count == 1
    assert len(bus.dlq) == 1

    # OpenFaaSRuntime HTTP adapter test via httpx.MockTransport
    called_urls: list[str] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"echoed": True, "flow_id": body.get("flow_id")})

    of_rt = OpenFaaSRuntime(
        gateway_url="http://openfaas.local:8080",
        transport=httpx.MockTransport(_mock_handler),
    )
    of_out = asyncio.run(
        of_rt.invoke_stage(
            {"id": "s1", "function": "infer"},
            {"flow_id": "of-1"},
            InvocationContext(correlation_id="c1", stage_id="s1"),
        )
    )
    assert of_out["echoed"] is True
    assert called_urls == ["http://openfaas.local:8080/function/fogguard-infer"]


def test_safe_expr_blocks_code_injection_and_cli_run() -> None:
    assert safe_eval_expr(
        "event.attack_prob >= 0.7 and is_some(output)", event={"attack_prob": 0.8}
    )
    for bad in (
        "__import__('os').system('id')",
        "event.__class__.__mro__",
        "[x for x in [1, 2]]",
        "eval('1+1')",
    ):
        with pytest.raises(UnsafeExpressionError):
            safe_eval_expr(bad, event={"attack_prob": 0.9})

    res = runner.invoke(
        app,
        [
            "workflow",
            "run",
            "artifacts/workflows/detect-and-respond.plan.json",
            "--osmotic",
            "lite",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["trilemma"]["coordinator_wait_billed_ms"] == 0.0
    assert data["effective_security_label"] == "INTERNAL"


@given(
    chain_len=st.integers(min_value=2, max_value=8),
    recurse_depth=st.integers(min_value=1, max_value=6),
    payload_val=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
@settings(max_examples=25, deadline=None)
def test_property_serverless_trilemma_and_substitution(
    chain_len: int, recurse_depth: int, payload_val: float
) -> None:
    """Property proof: pub/sub + tail-call DAGs incur 0 wait double-billing & stack depth == 1."""
    stages: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for i in range(chain_len):
        sid = f"s_{i}"
        is_last = i == chain_len - 1
        stages.append(
            {
                "id": sid,
                "function": "drift" if is_last else "passthrough",
                "kind": "recurse" if is_last else "task",
                "effective_confidentiality": "INTERNAL",
                "integrity_out": "TRUSTED",
                "retries": 0,
                "timeout_ms": 500,
                "recursion": (
                    {"enabled": True, "max_depth": recurse_depth, "tail_call": True}
                    if is_last
                    else None
                ),
            }
        )
        if i > 0:
            edges.append({"from": f"s_{i - 1}", "to": sid, "mode": "pubsub"})

    plan = {
        "workflow_name": "prop-trilemma",
        "triggers": [{"id": "t0", "condition": "true", "action": "s_0", "topic": "t.start"}],
        "stages": stages,
        "edges": edges,
    }
    handlers = dict(build_default_function_registry())
    handlers["passthrough"] = handlers["router"]
    orch = WorkflowOrchestrator(runtime=LocalRuntime(handlers=handlers))
    result = orch.invoke_sync(plan, {"flow_id": "prop", "attack_prob": payload_val})

    # Property 1: No double-billing for orchestrator waits
    assert result.trilemma.coordinator_wait_billed_ms == 0.0
    assert result.trilemma.total_billed_ms == pytest.approx(result.trilemma.leaf_compute_ms)
    # Property 2: Tail-call elides stack frames
    assert result.trilemma.max_call_stack_depth == 1
    # Property 3: Substitution principle — client receives atomic result from black-box execution
    assert "flow_id" in result.final_output

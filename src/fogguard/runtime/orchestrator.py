"""Serverless runtime orchestrators (LocalRuntime & OpenFaaSRuntime)."""

from __future__ import annotations

import asyncio
import copy
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol

import httpx

from fogguard.functions.registry import (
    FunctionHandler,
    InvocationContext,
    OsmoticVariant,
    build_default_function_registry,
)
from fogguard.runtime.bus import BusEnvelope, InMemoryBus, MessageBus
from fogguard.runtime.expr import safe_eval_expr

OsmoticMode = Literal["auto", "full", "lite"]


@dataclass
class TrilemmaAccounting:
    """Serverless Trilemma resource & billing verification ledger (Paper A P1)."""

    leaf_compute_ms: float = 0.0
    coordinator_wait_billed_ms: float = 0.0
    total_billed_ms: float = 0.0
    max_call_stack_depth: int = 1
    invocations: int = 0


@dataclass
class StageTrace:
    """Single stage execution trace record."""

    stage_id: str
    function: str
    duration_ms: float
    security_label: str
    osmotic_variant: str
    attempt: int = 1


@dataclass
class ExecutionResult:
    """Atomic result returned to clients satisfying the Substitution Principle."""

    correlation_id: str
    workflow_name: str
    final_output: dict[str, Any]
    stage_outputs: dict[str, dict[str, Any]]
    traces: list[StageTrace] = field(default_factory=list)
    trilemma: TrilemmaAccounting = field(default_factory=TrilemmaAccounting)
    effective_security_label: str = "INTERNAL"
    osmotic_switches: int = 0
    dlq_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "workflow_name": self.workflow_name,
            "final_output": self.final_output,
            "stage_outputs": self.stage_outputs,
            "traces": [asdict(t) for t in self.traces],
            "trilemma": asdict(self.trilemma),
            "effective_security_label": self.effective_security_label,
            "osmotic_switches": self.osmotic_switches,
            "dlq_count": self.dlq_count,
        }


class RuntimeBackend(Protocol):
    """Protocol implemented by LocalRuntime and OpenFaaSRuntime."""

    async def invoke_stage(
        self,
        stage: dict[str, Any],
        payload: dict[str, Any],
        ctx: InvocationContext,
    ) -> dict[str, Any]: ...


class LocalRuntime:
    """In-process stateless async black-box function runner."""

    def __init__(
        self,
        handlers: dict[str, FunctionHandler] | None = None,
    ) -> None:
        self.handlers = handlers if handlers is not None else build_default_function_registry()
        self.model_cache: dict[str, Any] = {}

    async def invoke_stage(
        self,
        stage: dict[str, Any],
        payload: dict[str, Any],
        ctx: InvocationContext,
    ) -> dict[str, Any]:
        fn_name = str(stage["function"])
        if fn_name not in self.handlers:
            raise KeyError(f"Unregistered function handler: '{fn_name}'")
        ctx.model_cache = self.model_cache
        # Enforce black-box isolation via deep copy so sibling branches cannot mutate shared inputs
        return await self.handlers[fn_name](copy.deepcopy(payload), ctx)


class OpenFaaSRuntime:
    """Async HTTP OpenFaaS gateway runtime adapter (`/function/fogguard-<name>`)."""

    def __init__(
        self,
        gateway_url: str = "http://gateway.openfaas.svc.cluster.local:8080",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.transport = transport
        self.timeout_s = timeout_s

    async def invoke_stage(
        self,
        stage: dict[str, Any],
        payload: dict[str, Any],
        ctx: InvocationContext,
    ) -> dict[str, Any]:
        fn_name = str(stage["function"])
        url = f"{self.gateway_url}/function/fogguard-{fn_name}"
        headers = {
            "X-FogGuard-Correlation-Id": ctx.correlation_id,
            "X-FogGuard-Security-Label": ctx.security_label,
            "X-FogGuard-Osmotic-Variant": ctx.osmotic_variant,
        }
        async with httpx.AsyncClient(transport=self.transport, timeout=self.timeout_s) as client:
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError(f"OpenFaaS function '{fn_name}' returned non-dict JSON")
            return data


class WorkflowOrchestrator:
    """Event-driven FaaS orchestrator implementing Triggerflow ECA, Trilemma, and Osmotic modes."""

    def __init__(
        self,
        runtime: RuntimeBackend | None = None,
        bus: MessageBus | None = None,
        *,
        osmotic_mode: OsmoticMode = "auto",
        osmotic_queue_threshold: int = 4,
        dry_run: bool = True,
        valve_sidecar: Any | None = None,
        enforcer: Any | None = None,
        audit_log: Any | None = None,
    ) -> None:
        self.runtime: RuntimeBackend = runtime if runtime is not None else LocalRuntime()
        self.bus: MessageBus = bus if bus is not None else InMemoryBus()
        self.osmotic_mode: OsmoticMode = osmotic_mode
        self.osmotic_queue_threshold = osmotic_queue_threshold
        self.dry_run = dry_run
        self.valve_sidecar = valve_sidecar
        self._inflight = 0
        self._idempotency_results: dict[str, ExecutionResult] = {}
        if hasattr(self.runtime, "model_cache"):
            if enforcer is not None:
                self.runtime.model_cache["enforcer"] = enforcer
            if audit_log is not None:
                self.runtime.model_cache["audit_log"] = audit_log

    def _select_osmotic_variant(self, event: dict[str, Any]) -> tuple[OsmoticVariant, bool]:
        if self.osmotic_mode == "lite":
            return "lite", True
        if self.osmotic_mode == "full":
            return "full", False
        high_load = (
            self._inflight >= self.osmotic_queue_threshold
            or bool(event.get("simulate_high_load", False))
            or bool(event.get("degraded", False))
        )
        return ("lite", True) if high_load else ("full", False)

    async def _publish_step_event(
        self,
        topic: str,
        payload: dict[str, Any],
        *,
        correlation_id: str,
        sec_label: str,
        integ_level: str,
        idempotency_key: str | None = None,
    ) -> None:
        env = BusEnvelope(
            topic=topic,
            payload=payload,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            security_label=sec_label,
            integrity_level=integ_level,
        )
        await self.bus.publish(env)

    async def _run_stage_with_retry(
        self,
        stage: dict[str, Any],
        payload: dict[str, Any],
        *,
        correlation_id: str,
        sec_label: str,
        variant: OsmoticVariant,
        tenant_id: str = "default",
        recursion_depth: int = 0,
    ) -> tuple[dict[str, Any], float, int]:
        retries = int(stage.get("retries", 0))
        rec_spec = stage.get("recursion") or {}
        max_depth = int(rec_spec.get("max_depth") or 1)
        last_exc: Exception | None = None
        for attempt in range(1, retries + 2):
            ctx = InvocationContext(
                correlation_id=correlation_id,
                stage_id=str(stage["id"]),
                security_label=sec_label,
                integrity_level=str(stage.get("integrity_out", "UNTRUSTED")),
                osmotic_variant=variant,
                dry_run=self.dry_run,
                tenant_id=tenant_id,
                declassify_spec=stage.get("declassify"),
                unwrap_default=stage.get("unwrap_default"),
                recursion_depth=recursion_depth,
                recursion_max_depth=max_depth,
            )
            t0 = time.perf_counter()
            try:
                if self.valve_sidecar is not None:
                    self.valve_sidecar.pre_invoke(
                        stage_id=str(stage["id"]),
                        function_name=str(stage["function"]),
                        incoming_label=sec_label,
                    )
                timeout_s = max(0.05, float(stage.get("timeout_ms", 1000)) / 1000.0)
                out = await asyncio.wait_for(
                    self.runtime.invoke_stage(stage, payload, ctx), timeout=timeout_s
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return out, elapsed_ms, attempt
            except Exception as exc:
                last_exc = exc
                if attempt <= retries:
                    await asyncio.sleep(0.002 * (2 ** (attempt - 1)))
            finally:
                if self.valve_sidecar is not None:
                    self.valve_sidecar.post_invoke_cleanup()
        assert last_exc is not None
        if isinstance(self.bus, InMemoryBus):
            self.bus.dlq.append(
                {
                    "stage_id": stage["id"],
                    "correlation_id": correlation_id,
                    "error": str(last_exc),
                    "attempts": retries + 1,
                }
            )
        raise last_exc

    async def execute_plan(
        self,
        plan: dict[str, Any],
        event: dict[str, Any],
        *,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> ExecutionResult:
        """Execute a compiled DAG asynchronously without coordinator wait double-billing."""
        if idempotency_key and idempotency_key in self._idempotency_results:
            return copy.deepcopy(self._idempotency_results[idempotency_key])

        corr_id = correlation_id or uuid.uuid4().hex
        self._inflight += 1
        try:
            return await self._execute_plan_inner(
                plan, event, correlation_id=corr_id, idempotency_key=idempotency_key
            )
        finally:
            self._inflight -= 1

    async def _execute_plan_inner(
        self,
        plan: dict[str, Any],
        event: dict[str, Any],
        *,
        correlation_id: str,
        idempotency_key: str | None,
    ) -> ExecutionResult:
        stages_by_id: dict[str, dict[str, Any]] = {s["id"]: s for s in plan["stages"]}
        edges = list(plan.get("edges", []))
        triggers = list(plan.get("triggers", []))

        # Match Triggerflow ECA trigger
        entry_id: str | None = None
        for trig in triggers:
            cond = str(trig.get("condition", "true"))
            if safe_eval_expr(cond, event=event, context=trig.get("context")):
                entry_id = str(trig["action"])
                await self._publish_step_event(
                    str(trig.get("topic") or "fogguard.trigger"),
                    event,
                    correlation_id=correlation_id,
                    sec_label="INTERNAL",
                    integ_level="UNTRUSTED",
                )
                break
        if entry_id is None:
            return ExecutionResult(
                correlation_id=correlation_id,
                workflow_name=str(plan.get("workflow_name", "unknown")),
                final_output={"skipped": True, "reason": "No ECA trigger condition matched"},
                stage_outputs={},
            )

        variant, switched = self._select_osmotic_variant(event)
        tenant_id = str(plan.get("tenant", "default"))
        accounting = TrilemmaAccounting()
        traces: list[StageTrace] = []
        stage_outputs: dict[str, dict[str, Any]] = {}
        osmotic_switches = 1 if switched else 0

        # Adjacency map excluding self-loops
        outgoing: dict[str, list[dict[str, Any]]] = {sid: [] for sid in stages_by_id}
        for e in edges:
            if e["from"] != e["to"] and e["from"] in outgoing:
                outgoing[e["from"]].append(e)

        async def _run_subgraph(
            stage_id: str,
            in_payload: dict[str, Any],
            sec_label: str,
        ) -> tuple[dict[str, Any], str]:
            stage = stages_by_id[stage_id]
            kind = str(stage.get("kind", "task"))
            eff_sec = str(stage.get("effective_confidentiality", sec_label))

            # Execute current stage (handling bounded tail-call trampoline & for_each cleanly)
            if kind == "recurse":
                rec = stage.get("recursion") or {}
                max_depth = int(rec.get("max_depth") or 1)
                tail_call = bool(rec.get("tail_call", False))
                cur_in = in_payload
                out: dict[str, Any] = {}
                for depth in range(1, max_depth + 1):
                    out, dur_ms, att = await self._run_stage_with_retry(
                        stage,
                        cur_in,
                        correlation_id=correlation_id,
                        sec_label=eff_sec,
                        variant=variant,
                        tenant_id=tenant_id,
                        recursion_depth=depth,
                    )
                    accounting.leaf_compute_ms += dur_ms
                    accounting.invocations += 1
                    traces.append(
                        StageTrace(
                            stage_id=stage_id,
                            function=str(stage["function"]),
                            duration_ms=round(dur_ms, 4),
                            security_label=eff_sec,
                            osmotic_variant=variant,
                            attempt=att,
                        )
                    )
                    if tail_call:
                        # Tail call elides parent frame; max stack remains 1, zero wait billing
                        accounting.max_call_stack_depth = max(accounting.max_call_stack_depth, 1)
                    else:
                        accounting.max_call_stack_depth = max(
                            accounting.max_call_stack_depth, depth
                        )
                        accounting.coordinator_wait_billed_ms += dur_ms * max(0, depth - 1)
                    if not out.get("drift_detected", False):
                        break
                    cur_in = {**cur_in, **out}
            elif kind == "for_each":
                items = in_payload.get("items") or [in_payload]
                results_list: list[dict[str, Any]] = []
                for idx, item in enumerate(items):
                    out_i, dur_ms, att = await self._run_stage_with_retry(
                        stage,
                        item if isinstance(item, dict) else {"value": item},
                        correlation_id=correlation_id,
                        sec_label=eff_sec,
                        variant=variant,
                        tenant_id=tenant_id,
                        recursion_depth=idx,
                    )
                    accounting.leaf_compute_ms += dur_ms
                    accounting.invocations += 1
                    results_list.append(out_i)
                out = {"items": results_list, "count": len(results_list)}
            else:
                out, dur_ms, att = await self._run_stage_with_retry(
                    stage,
                    in_payload,
                    correlation_id=correlation_id,
                    sec_label=eff_sec,
                    variant=variant,
                    tenant_id=tenant_id,
                )
                accounting.leaf_compute_ms += dur_ms
                accounting.invocations += 1
                traces.append(
                    StageTrace(
                        stage_id=stage_id,
                        function=str(stage["function"]),
                        duration_ms=round(dur_ms, 4),
                        security_label=eff_sec,
                        osmotic_variant=variant,
                        attempt=att,
                    )
                )

            stage_outputs[stage_id] = out
            await self._publish_step_event(
                f"fogguard.stage.{stage_id}",
                out,
                correlation_id=correlation_id,
                sec_label=eff_sec,
                integ_level=str(stage.get("integrity_out", "UNTRUSTED")),
            )

            # Determine downstream transitions
            if kind == "branch":
                for arm in stage.get("branches", []):
                    if safe_eval_expr(str(arm["condition"]), event=out):
                        tgt = str(arm["target"])
                        return await _run_subgraph(tgt, out, eff_sec)
                return out, eff_sec

            if kind == "parallel" or stage.get("parallel_targets"):
                targets = list(
                    stage.get("parallel_targets") or [e["to"] for e in outgoing[stage_id]]
                )
                branch_results = await asyncio.gather(
                    *[_run_subgraph(tgt, out, eff_sec) for tgt in targets]
                )
                merged = dict(out)
                for b_out, _b_sec in branch_results:
                    merged.update(b_out)
                join_tgt = stage.get("join_target")
                if join_tgt and join_tgt in stages_by_id:
                    return await _run_subgraph(str(join_tgt), merged, eff_sec)
                return merged, eff_sec

            next_edges = outgoing.get(stage_id, [])
            if not next_edges:
                return out, eff_sec

            if len(next_edges) == 1:
                e = next_edges[0]
                if e.get("mode") == "direct_sync":
                    accounting.coordinator_wait_billed_ms += 1.0
                return await _run_subgraph(str(e["to"]), out, eff_sec)

            # Multiple non-branch outgoing edges execute concurrently
            fan_results = await asyncio.gather(
                *[_run_subgraph(str(e["to"]), out, eff_sec) for e in next_edges]
            )
            merged_out = dict(out)
            last_sec = eff_sec
            for sub_out, sub_sec in fan_results:
                merged_out.update(sub_out)
                last_sec = sub_sec
            return merged_out, last_sec

        final_out, final_sec = await _run_subgraph(entry_id, event, "INTERNAL")
        accounting.total_billed_ms = round(
            accounting.leaf_compute_ms + accounting.coordinator_wait_billed_ms, 4
        )
        accounting.leaf_compute_ms = round(accounting.leaf_compute_ms, 4)
        accounting.coordinator_wait_billed_ms = round(accounting.coordinator_wait_billed_ms, 4)

        dlq_n = len(self.bus.dlq) if isinstance(self.bus, InMemoryBus) else 0
        res = ExecutionResult(
            correlation_id=correlation_id,
            workflow_name=str(plan.get("workflow_name", "unknown")),
            final_output=final_out,
            stage_outputs=stage_outputs,
            traces=traces,
            trilemma=accounting,
            effective_security_label=final_sec,
            osmotic_switches=osmotic_switches,
            dlq_count=dlq_n,
        )
        if idempotency_key:
            self._idempotency_results[idempotency_key] = copy.deepcopy(res)
        return res

    def invoke_sync(
        self,
        plan: dict[str, Any],
        event: dict[str, Any],
        *,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> ExecutionResult:
        """Substitution-principle synchronous wrapper around async workflow execution."""
        return asyncio.run(
            self.execute_plan(
                plan,
                event,
                correlation_id=correlation_id,
                idempotency_key=idempotency_key,
            )
        )

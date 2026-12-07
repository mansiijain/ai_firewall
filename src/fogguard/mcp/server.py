"""MCP 2.x stdio/HTTP server exposing 7 FogGuard tools with guardrails & rate limiting."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from fogguard.enforcement.agent import GuardedEnforcer
from fogguard.enforcement.drivers import (
    EnforcementDriver,
    IptablesDriver,
    NftablesDriver,
    NoopVirtualDriver,
)
from fogguard.enforcement.policy import load_policy_bundle
from fogguard.export.signing import ensure_signing_keypair
from fogguard.placement.simulator import run_placement_simulation
from fogguard.placement.strategies import ALL_STRATEGIES
from fogguard.runtime.orchestrator import OsmoticMode, WorkflowOrchestrator
from fogguard.security.audit_log import TamperEvidentAuditLog, verify_audit_log
from fogguard.workflow.analyzer import analyze_workflow
from fogguard.workflow.parser import load_workflow, parse_workflow_yaml

KILL_SWITCH_CONFIRM_PHRASE = "ENGAGE_KILL_SWITCH"


class SlidingWindowRateLimiter:
    """Thread-safe per-tool sliding-window rate limiter for MCP safety."""

    def __init__(self, *, max_calls: int = 5, window_seconds: float = 60.0) -> None:
        self.max_calls = max(1, max_calls)
        self.window_seconds = max(0.1, window_seconds)
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def check_and_record(self, key: str) -> None:
        """Record a call or raise PermissionError when sliding quota is exceeded."""
        now = time.monotonic()
        with self._lock:
            q = self._events.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_calls:
                raise PermissionError(
                    f"MCP rate limit exceeded for {key}: max {self.max_calls} calls "
                    f"per {self.window_seconds:.0f}s."
                )
            q.append(now)


def _safe_contained_path(raw: str, allowed_roots: tuple[Path, ...]) -> Path:
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = (allowed_roots[0] / candidate).resolve()
    else:
        candidate = candidate.resolve()
    for root in allowed_roots:
        try:
            candidate.relative_to(root.resolve())
            return candidate
        except ValueError:
            continue
    raise PermissionError(f"Path {raw!r} escapes allowed workspace boundaries.")


class FogGuardMcpToolkit:
    """Backing service implementing the 7 FogGuard MCP capabilities with safety guardrails."""

    def __init__(
        self,
        *,
        repo_root: Path | None = None,
        work_dir: Path | None = None,
        mutate_rate_limit: int = 5,
        rate_window_seconds: float = 60.0,
    ) -> None:
        self.repo_root = (repo_root or Path.cwd()).resolve()
        self.work_dir = (work_dir or (self.repo_root / "artifacts/runtime_mcp")).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.allowed_roots = (self.repo_root, self.work_dir)
        self.limiter = SlidingWindowRateLimiter(
            max_calls=mutate_rate_limit,
            window_seconds=rate_window_seconds,
        )

        kp = ensure_signing_keypair(self.work_dir / "keys")
        self.priv_key_path = kp.private_key_path
        self.pub_key_path = kp.public_key_path
        self.audit_log = TamperEvidentAuditLog(
            self.work_dir / "audit.jsonl",
            private_key_path=self.priv_key_path,
            public_key_path=self.pub_key_path,
            checkpoint_path=self.work_dir / "audit.checkpoint.json",
            signer_id="fogguard-mcp",
        )

    def _load_plan(self) -> dict[str, Any]:
        plan_p = self.repo_root / "artifacts/workflows/detect-and-respond.plan.json"
        if plan_p.exists():
            data: Any = json.loads(plan_p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        return {"workflow_name": "none", "triggers": [], "stages": [], "edges": []}

    def inspect_system_health(self) -> dict[str, Any]:
        """Inspect FogGuard runtime health, workflow plan, model registry, and enforcement state."""
        from fogguard.cli.main import collect_doctor_report

        doctor = collect_doctor_report(self.repo_root)
        plan = self._load_plan()
        reg_p = self.repo_root / "artifacts/registry/registry.json"
        registry = (
            json.loads(reg_p.read_text(encoding="utf-8")) if reg_p.exists() else {"models": {}}
        )
        policy = load_policy_bundle(self.repo_root / "policies/observe-only.yaml")
        enforcer = GuardedEnforcer(
            policy,
            enforce_enabled=False,
            state_path=self.work_dir / "enforcement_state.json",
        )
        return {
            "doctor_healthy": doctor["healthy"],
            "required_failures": doctor["required_failures"],
            "warnings": doctor["warnings"],
            "workflow_name": plan.get("workflow_name", "none"),
            "workflow_stages": len(plan.get("stages", [])),
            "registered_models": len(registry.get("models", {})),
            "enforcement": enforcer.status_snapshot(),
        }

    def analyze_workflow_dsl(
        self,
        *,
        workflow_yaml: str = "",
        workflow_path: str = "workflows/detect-and-respond.yaml",
    ) -> dict[str, Any]:
        """Run Anzer typechecking, lattice IFC, and Trilemma static analysis on a workflow."""
        if workflow_yaml.strip():
            spec = parse_workflow_yaml(workflow_yaml)
        else:
            safe_path = _safe_contained_path(workflow_path, self.allowed_roots)
            spec = load_workflow(safe_path)
        report = analyze_workflow(spec)
        return report.to_dict()

    def simulate_placement(
        self,
        *,
        strategy: str = "security_aware",
        n_nodes: int = 30,
        n_flows: int = 120,
        seed: int = 42,
        cloud_disconnect_at: float | None = 0.5,
    ) -> dict[str, Any]:
        """Simulate Paper A P2 Cloud-IoT FaaS placement across a bounded Fog topology."""
        if strategy not in ALL_STRATEGIES:
            raise ValueError(
                f"Unknown strategy {strategy!r}. Allowed: {', '.join(sorted(ALL_STRATEGIES))}"
            )
        bounded_nodes = max(6, min(200, int(n_nodes)))
        bounded_flows = max(10, min(500, int(n_flows)))
        plan = self._load_plan()
        summary = run_placement_simulation(
            plan,
            strategy_name=strategy,
            n_nodes=bounded_nodes,
            n_flows=bounded_flows,
            cloud_disconnect_at=cloud_disconnect_at,
            seed=seed,
        )
        return summary.to_dict()

    async def score_traffic_sample(
        self,
        *,
        flow_id: str = "mcp-probe-01",
        src_ip: str = "203.0.113.42",
        dst_ip: str = "10.0.0.5",
        packet_count: int = 120,
        tot_fwd_pkts: float = 120.0,
        fwd_pkt_len_max: float = 1460.0,
        flow_pkts_s: float = 12000.0,
        osmotic_mode: str = "auto",
    ) -> dict[str, Any]:
        """Score a network flow sample through the signed workflow in safe observe mode."""
        mode: OsmoticMode = (
            "full" if osmotic_mode == "full" else ("lite" if osmotic_mode == "lite" else "auto")
        )
        plan = self._load_plan()
        orch = WorkflowOrchestrator(
            osmotic_mode=mode,
            dry_run=True,
            audit_log=self.audit_log,
        )
        event = {
            "flow_id": flow_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "packet_count": max(1, int(packet_count)),
            "Tot Fwd Pkts": float(tot_fwd_pkts),
            "Fwd Pkt Len Max": float(fwd_pkt_len_max),
            "Flow Pkts/s": float(flow_pkts_s),
        }
        result = await orch.execute_plan(plan, event)
        self.audit_log.write_checkpoint()
        return result.to_dict()

    def query_alerts_and_models(self, *, limit: int = 10) -> dict[str, Any]:
        """Inspect registered models, CPU benchmarks, and recent audit/alert entries."""
        bounded = max(1, min(50, int(limit)))
        reg_p = self.repo_root / "artifacts/registry/registry.json"
        bench_p = self.repo_root / "artifacts/export/edge_benchmark.json"
        demo_p = self.repo_root / "artifacts/deploy/local_demo_summary.json"
        reg = json.loads(reg_p.read_text(encoding="utf-8")) if reg_p.exists() else {"models": {}}
        bench = json.loads(bench_p.read_text(encoding="utf-8")) if bench_p.exists() else {}
        demo = json.loads(demo_p.read_text(encoding="utf-8")) if demo_p.exists() else {}

        audit_tail: list[dict[str, Any]] = []
        if self.audit_log.log_path.exists():
            lines = self.audit_log.log_path.read_text(encoding="utf-8").splitlines()
            audit_tail = [json.loads(ln) for ln in lines[-bounded:] if ln.strip()]

        return {
            "models": list(reg.get("models", {}).values()),
            "benchmark": bench,
            "latest_smoke_alerts_count": demo.get("alerts_count", 0),
            "mcp_audit_tail": audit_tail,
        }

    def verify_audit_ledger(
        self,
        *,
        log_path: str = "",
        pub_key_path: str = "",
        checkpoint_path: str = "",
    ) -> dict[str, Any]:
        """Verify Ed25519 signatures, hash-chain links, and checkpoint sealing on an audit log."""
        if not log_path:
            self.audit_log.write_checkpoint()
            resolved_log = self.audit_log.log_path
            resolved_pub = self.pub_key_path
            resolved_ckpt = self.audit_log.checkpoint_path
        else:
            resolved_log = _safe_contained_path(log_path, self.allowed_roots)
            if not pub_key_path:
                raise ValueError("pub_key_path is required when verifying a custom log_path.")
            resolved_pub = _safe_contained_path(pub_key_path, self.allowed_roots)
            resolved_ckpt = (
                _safe_contained_path(checkpoint_path, self.allowed_roots)
                if checkpoint_path
                else resolved_log.with_suffix(".checkpoint.json")
            )
        res = verify_audit_log(
            resolved_log,
            trusted_pub_key_path=resolved_pub,
            checkpoint_path=resolved_ckpt,
            require_checkpoint=True,
        )
        return asdict(res)

    def toggle_enforcement_kill_switch(
        self,
        *,
        confirm_action: str = "",
        reason: str = "MCP emergency kill switch",
        driver: str = "virtual",
        execute: bool = False,
    ) -> dict[str, Any]:
        """Engage persistent kill switch and flush FogGuard rules (rate-limited & gated)."""
        self.limiter.check_and_record("toggle_enforcement_kill_switch")
        if confirm_action != KILL_SWITCH_CONFIRM_PHRASE:
            self.audit_log.append(
                tenant="mcp",
                event_type="enforcement.kill_switch.denied",
                actor="mcp-client",
                payload_summary={"reason": "Missing explicit confirmation phrase"},
            )
            self.audit_log.write_checkpoint()
            raise PermissionError(
                f"Mutating kill switch requires confirm_action={KILL_SWITCH_CONFIRM_PHRASE!r}."
            )

        drv: EnforcementDriver
        if driver == "virtual":
            drv = NoopVirtualDriver()
        elif driver == "nftables":
            drv = NftablesDriver(execute=execute)
        elif driver == "iptables":
            drv = IptablesDriver(execute=execute)
        else:
            raise ValueError(
                f"Unknown driver {driver!r}. Allowed: 'virtual', 'nftables', 'iptables'."
            )

        bundle = load_policy_bundle(self.repo_root / "policies/observe-only.yaml")
        enforcer = GuardedEnforcer(
            bundle,
            driver=drv,
            enforce_enabled=False,
            state_path=self.work_dir / "enforcement_state.json",
            audit_log=self.audit_log,
            tenant="mcp",
        )
        cmds = enforcer.kill_switch(actor="mcp-operator", reason=reason)
        ckpt = self.audit_log.write_checkpoint()
        return {
            "kill_switch_active": True,
            "enforce_enabled": False,
            "driver": driver,
            "executed": execute,
            "flushed_commands": cmds,
            "checkpoint_path": str(ckpt),
        }


def build_mcp_server(
    *,
    repo_root: Path | None = None,
    work_dir: Path | None = None,
    mutate_rate_limit: int = 5,
    rate_window_seconds: float = 60.0,
) -> tuple[MCPServer, FogGuardMcpToolkit]:
    """Build configured MCP 2.x server exposing all 7 FogGuard tools."""
    toolkit = FogGuardMcpToolkit(
        repo_root=repo_root,
        work_dir=work_dir,
        mutate_rate_limit=mutate_rate_limit,
        rate_window_seconds=rate_window_seconds,
    )
    server = MCPServer(
        name="fogguard",
        instructions=(
            "FogGuard AI Firewall MCP server. Safe observe-only default; kill-switch mutation "
            "requires explicit confirmation and is rate-limited + hash-chain audited."
        ),
    )

    @server.tool(
        name="inspect_system_health",
        description="Inspect FogGuard readiness, workflow stages, registry, and safety state.",
    )
    def inspect_system_health() -> dict[str, Any]:
        return toolkit.inspect_system_health()

    @server.tool(
        name="analyze_workflow_dsl",
        description="Run Anzer typecheck, lattice IFC, and Trilemma checks on a YAML workflow.",
    )
    def analyze_workflow_dsl(
        workflow_yaml: str = "",
        workflow_path: str = "workflows/detect-and-respond.yaml",
    ) -> dict[str, Any]:
        return toolkit.analyze_workflow_dsl(
            workflow_yaml=workflow_yaml,
            workflow_path=workflow_path,
        )

    @server.tool(
        name="simulate_placement",
        description="Simulate Paper A P2 Fog placement across nodes with optional cloud partition.",
    )
    def simulate_placement(
        strategy: str = "security_aware",
        n_nodes: int = 30,
        n_flows: int = 120,
        seed: int = 42,
        cloud_disconnect_at: float | None = 0.5,
    ) -> dict[str, Any]:
        return toolkit.simulate_placement(
            strategy=strategy,
            n_nodes=n_nodes,
            n_flows=n_flows,
            seed=seed,
            cloud_disconnect_at=cloud_disconnect_at,
        )

    @server.tool(
        name="score_traffic_sample",
        description="Score a traffic flow through the compiled FaaS pipeline in observe mode.",
    )
    async def score_traffic_sample(
        flow_id: str = "mcp-probe-01",
        src_ip: str = "203.0.113.42",
        dst_ip: str = "10.0.0.5",
        packet_count: int = 120,
        tot_fwd_pkts: float = 120.0,
        fwd_pkt_len_max: float = 1460.0,
        flow_pkts_s: float = 12000.0,
        osmotic_mode: str = "auto",
    ) -> dict[str, Any]:
        return await toolkit.score_traffic_sample(
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            packet_count=packet_count,
            tot_fwd_pkts=tot_fwd_pkts,
            fwd_pkt_len_max=fwd_pkt_len_max,
            flow_pkts_s=flow_pkts_s,
            osmotic_mode=osmotic_mode,
        )

    @server.tool(
        name="query_alerts_and_models",
        description="Read model registry, ONNX benchmarks, and recent audit/alert records.",
    )
    def query_alerts_and_models(limit: int = 10) -> dict[str, Any]:
        return toolkit.query_alerts_and_models(limit=limit)

    @server.tool(
        name="verify_audit_ledger",
        description="Verify hash-chain links, Ed25519 signatures, and checkpoint integrity.",
    )
    def verify_audit_ledger(
        log_path: str = "",
        pub_key_path: str = "",
        checkpoint_path: str = "",
    ) -> dict[str, Any]:
        return toolkit.verify_audit_ledger(
            log_path=log_path,
            pub_key_path=pub_key_path,
            checkpoint_path=checkpoint_path,
        )

    @server.tool(
        name="toggle_enforcement_kill_switch",
        description=(
            "Engage emergency enforcement kill switch and flush FogGuard rules "
            "(requires confirm_action='ENGAGE_KILL_SWITCH', rate-limited)."
        ),
    )
    def toggle_enforcement_kill_switch(
        confirm_action: str = "",
        reason: str = "MCP emergency kill switch",
        driver: str = "virtual",
        execute: bool = False,
    ) -> dict[str, Any]:
        return toolkit.toggle_enforcement_kill_switch(
            confirm_action=confirm_action,
            reason=reason,
            driver=driver,
            execute=execute,
        )

    return server, toolkit

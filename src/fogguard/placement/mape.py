"""MAPE (Monitor-Analyze-Plan-Execute) self-adaptation control loop (Paper A P2)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from fogguard.placement.topology import FogTopology


@dataclass(frozen=True)
class TelemetrySnapshot:
    """Monitor input metrics observed over the current sliding window."""

    p95_latency_ms: float
    queue_depth: int
    cloud_online: bool = True
    untrusted_node_ids: list[str] = field(default_factory=list)
    drift_psi: float = 0.0
    latency_budget_ms: float = 100.0


@dataclass(frozen=True)
class AdaptationPlan:
    """Planned self-adaptation actions produced by MAPE Analyze+Plan phases."""

    triggers: list[str]
    target_osmotic_mode: Literal["auto", "full", "lite"]
    evict_nodes: list[str]
    shift_to_edge_local: bool
    retrain_recommended: bool


@dataclass(frozen=True)
class AdaptationRecord:
    """Auditable record emitted by MAPE Execute."""

    timestamp: str
    plan: AdaptationPlan
    executed_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "plan": asdict(self.plan),
            "executed_actions": self.executed_actions,
        }


class MapeController:
    """Autonomous Monitor-Analyze-Plan-Execute controller adapting Fog placement & osmotic mode."""

    def __init__(self, *, high_queue_threshold: int = 16, drift_threshold: float = 0.25) -> None:
        self.high_queue_threshold = high_queue_threshold
        self.drift_threshold = drift_threshold
        self.history: list[AdaptationRecord] = []

    def analyze_and_plan(self, snap: TelemetrySnapshot) -> AdaptationPlan:
        triggers: list[str] = []
        mode: Literal["auto", "full", "lite"] = "full"
        shift_local = False
        retrain = False

        if snap.p95_latency_ms > snap.latency_budget_ms:
            triggers.append(
                f"sla_breach({snap.p95_latency_ms:.1f}ms > {snap.latency_budget_ms:.1f}ms)"
            )
            mode = "lite"
        if snap.queue_depth >= self.high_queue_threshold:
            triggers.append(f"queue_saturation({snap.queue_depth} >= {self.high_queue_threshold})")
            mode = "lite"
        if not snap.cloud_online:
            triggers.append("cloud_disconnected")
            shift_local = True
            mode = "lite"
        if snap.untrusted_node_ids:
            triggers.append(f"untrusted_nodes({len(snap.untrusted_node_ids)})")
        if snap.drift_psi > self.drift_threshold:
            triggers.append(f"feature_drift(psi={snap.drift_psi:.3f})")
            retrain = True

        return AdaptationPlan(
            triggers=triggers,
            target_osmotic_mode=mode,
            evict_nodes=list(snap.untrusted_node_ids),
            shift_to_edge_local=shift_local,
            retrain_recommended=retrain,
        )

    def step(
        self,
        snap: TelemetrySnapshot,
        topo: FogTopology,
        orchestrator: Any | None = None,
    ) -> AdaptationRecord:
        """Run one complete Monitor -> Analyze -> Plan -> Execute adaptation cycle."""
        plan = self.analyze_and_plan(snap)
        executed: list[str] = []

        if plan.shift_to_edge_local and topo.cloud_reachable:
            topo.partition_cloud(disconnected=True)
            executed.append("partition_cloud:local_edge_fallback")
        elif snap.cloud_online and not topo.cloud_reachable:
            topo.partition_cloud(disconnected=False)
            executed.append("restore_cloud_links")

        for nid in plan.evict_nodes:
            topo.set_node_online(nid, online=False)
            executed.append(f"evict_node:{nid}")

        if orchestrator is not None and hasattr(orchestrator, "osmotic_mode"):
            if orchestrator.osmotic_mode != plan.target_osmotic_mode:
                orchestrator.osmotic_mode = plan.target_osmotic_mode
                executed.append(f"set_osmotic_mode:{plan.target_osmotic_mode}")

        if plan.retrain_recommended:
            executed.append("emit_drift_retrain_flag")

        rec = AdaptationRecord(
            timestamp=datetime.now(UTC).isoformat(),
            plan=plan,
            executed_actions=executed,
        )
        self.history.append(rec)
        return rec

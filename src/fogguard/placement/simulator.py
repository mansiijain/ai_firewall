"""Discrete-event Fog continuum simulator evaluating all 8 strategies & Paper A findings."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

from fogguard.placement.strategies import ALL_STRATEGIES, build_strategy
from fogguard.placement.topology import build_synthetic_topology


@dataclass(frozen=True)
class SimulationSummary:
    """Aggregate benchmark metrics for a single strategy simulation run."""

    strategy: str
    nodes: int
    flows_simulated: int
    cloud_disconnect_enabled: bool
    failure_injection_enabled: bool
    placed_flow_rate: float
    p50_latency_ms: float
    p95_latency_ms: float
    cross_tier_bandwidth_mb: float
    trust_violation_rate: float
    privacy_violation_rate: float
    security_compliant_rate: float
    total_cost_units: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_placement_simulation(
    plan: dict[str, Any],
    *,
    strategy_name: str = "security_aware",
    n_nodes: int = 24,
    n_flows: int = 200,
    cloud_disconnect_at: float | None = 0.5,
    failure_rate: float = 0.05,
    seed: int = 42,
) -> SimulationSummary:
    """Simulate placing a compiled workflow DAG across n_flows events on an IoT-Fog-Cloud mesh."""
    topo = build_synthetic_topology(n_nodes=n_nodes, seed=seed)
    strategy = build_strategy(strategy_name, seed=seed)
    rng = np.random.Generator(np.random.PCG64(seed + 101))

    # Focus on security-critical active runtime stages excluding passive audit if disconnected
    stages: list[dict[str, Any]] = list(plan.get("stages", []))
    iot_sources = topo.iot_sources() or list(topo.nodes.keys())[:1]

    latencies: list[float] = []
    cross_bw_mb = 0.0
    placed_flows = 0
    trust_violations = 0
    privacy_violations = 0
    compliant_flows = 0
    total_stages = 0
    cost_units = 0.0
    disabled_edges: list[str] = []

    disconnect_idx = int(n_flows * cloud_disconnect_at) if cloud_disconnect_at is not None else -1

    for idx in range(n_flows):
        if disconnect_idx >= 0 and idx == disconnect_idx:
            topo.partition_cloud(disconnected=True)

        # Transient edge/fog failure injection
        if failure_rate > 0.0 and idx % max(1, int(1.0 / max(failure_rate, 0.01))) == 0 and idx > 0:
            edge_pool = [
                nid for nid, n in topo.nodes.items() if n.tier in {"edge", "fog"} and n.online
            ]
            if len(edge_pool) > 2:
                victim = edge_pool[int(rng.integers(0, len(edge_pool)))]
                topo.set_node_online(victim, online=False)
                disabled_edges.append(victim)
        if disabled_edges and idx % 20 == 0:
            topo.set_node_online(disabled_edges.pop(0), online=True)

        src_node = iot_sources[idx % len(iot_sources)]
        cur_src = src_node
        flow_lat = 0.0
        flow_ok = True
        flow_trust_bad = False
        flow_priv_bad = False
        allocated: list[tuple[str, int]] = []

        for st in stages:
            # Skip optional cloud-only audit ledger during active cloud partition outage
            if (
                not topo.cloud_reachable
                and st.get("kind") == "sink"
                and st.get("target_tier") == "cloud"
            ):
                continue

            total_stages += 1
            dec = strategy.select_node(st, cur_src, topo)
            if dec.node_id is None or math.isinf(dec.predicted_latency_ms):
                flow_ok = False
                break

            node = topo.nodes[dec.node_id]
            mem = int(st.get("memory_mb", 64))
            node.free_ram_mb = max(0, node.free_ram_mb - mem)
            node.active_load += 0.25
            allocated.append((dec.node_id, mem))

            flow_lat += dec.predicted_latency_ms
            strategy.observe_outcome(dec.node_id, dec.predicted_latency_ms)

            if not dec.trust_satisfied:
                trust_violations += 1
                flow_trust_bad = True
            if not dec.privacy_satisfied:
                privacy_violations += 1
                flow_priv_bad = True

            # Estimate cross-tier bytes pushed away from IoT/Edge source
            if node.node_id != cur_src:
                cross_bw_mb += 0.05 if node.tier == "cloud" else 0.015
            cost_units += node.cost_per_ms * dec.predicted_latency_ms
            cur_src = dec.node_id

        for nid, mem in allocated:
            topo.nodes[nid].free_ram_mb = min(
                topo.nodes[nid].ram_mb, topo.nodes[nid].free_ram_mb + mem
            )
            topo.nodes[nid].active_load = max(0.0, topo.nodes[nid].active_load - 0.25)

        if flow_ok:
            placed_flows += 1
            latencies.append(flow_lat)
            if not flow_trust_bad and not flow_priv_bad:
                compliant_flows += 1

    arr = np.asarray(latencies, dtype=np.float64) if latencies else np.asarray([0.0])
    denom_stages = max(total_stages, 1)
    return SimulationSummary(
        strategy=strategy_name,
        nodes=n_nodes,
        flows_simulated=n_flows,
        cloud_disconnect_enabled=cloud_disconnect_at is not None,
        failure_injection_enabled=failure_rate > 0.0,
        placed_flow_rate=round(placed_flows / max(n_flows, 1), 4),
        p50_latency_ms=round(float(np.percentile(arr, 50)), 2),
        p95_latency_ms=round(float(np.percentile(arr, 95)), 2),
        cross_tier_bandwidth_mb=round(cross_bw_mb, 3),
        trust_violation_rate=round(trust_violations / denom_stages, 4),
        privacy_violation_rate=round(privacy_violations / denom_stages, 4),
        security_compliant_rate=round(compliant_flows / max(n_flows, 1), 4),
        total_cost_units=round(cost_units, 3),
    )


def compare_all_strategies(
    plan: dict[str, Any],
    *,
    n_nodes: int = 30,
    n_flows: int = 200,
    cloud_disconnect_at: float | None = 0.5,
    failure_rate: float = 0.05,
    seed: int = 42,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Run all 8 Paper A placement strategies under identical conditions and write reports."""
    rows = [
        run_placement_simulation(
            plan,
            strategy_name=name,
            n_nodes=n_nodes,
            n_flows=n_flows,
            cloud_disconnect_at=cloud_disconnect_at,
            failure_rate=failure_rate,
            seed=seed,
        ).to_dict()
        for name in ALL_STRATEGIES
    ]
    report = {
        "n_nodes": n_nodes,
        "n_flows": n_flows,
        "cloud_disconnect_at": cloud_disconnect_at,
        "failure_rate": failure_rate,
        "seed": seed,
        "results": rows,
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "placement_comparison.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        lines = [
            "# Fog Placement Strategy Comparison (Paper A P2 + P3)",
            "",
            (
                f"Topology: {n_nodes} nodes | Flows: {n_flows} | "
                f"Cloud disconnect: {cloud_disconnect_at} | Seed: {seed}"
            ),
            "",
            (
                "| Strategy | Placed Rate | p50 (ms) | p95 (ms) | Cross-Tier MB | "
                "Trust Viol | Privacy Viol | Compliant Rate |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for r in rows:
            lines.append(
                f"| `{r['strategy']}` | {r['placed_flow_rate']:.3f} | {r['p50_latency_ms']:.2f} | "
                f"{r['p95_latency_ms']:.2f} | {r['cross_tier_bandwidth_mb']:.3f} | "
                f"{r['trust_violation_rate']:.4f} | {r['privacy_violation_rate']:.4f} | "
                f"{r['security_compliant_rate']:.3f} |"
            )
        (out_dir / "placement_comparison.md").write_text("\n".join(lines), encoding="utf-8")
    return report

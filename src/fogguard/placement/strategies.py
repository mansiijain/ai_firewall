"""Eight Fog placement strategies grounded in Paper A P2 + two-stage SecurityAware."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Protocol

import numpy as np

from fogguard.placement.topology import FogNode, FogTopology


@dataclass(frozen=True)
class PlacementDecision:
    """Traceable node selection result with security & feasibility explanation."""

    strategy: str
    stage_id: str
    node_id: str | None
    tier: str | None
    predicted_latency_ms: float
    trust_satisfied: bool
    privacy_satisfied: bool
    eligible_candidates: int
    rejected_summary: dict[str, str] = field(default_factory=dict)
    reason: str = ""


class PlacementStrategy(Protocol):
    """Protocol shared by all 8 placement strategies."""

    name: str

    def select_node(
        self,
        stage: dict[str, Any],
        source_node: str,
        topo: FogTopology,
    ) -> PlacementDecision: ...

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None: ...


def _stage_compute_ms(stage: dict[str, Any], node: FogNode) -> float:
    base = float(stage.get("max_latency_ms", 10.0)) * 0.4
    cpu_factor = 4.0 / max(node.cpu_cores, 1.0)
    queue_penalty = node.active_load * 2.5
    onnx_bonus = 0.7 if (node.has_onnx_acc and stage.get("function") == "infer") else 1.0
    return base * cpu_factor * onnx_bonus + queue_penalty


def _make_decision(
    *,
    strategy: str,
    stage: dict[str, Any],
    source_node: str,
    topo: FogTopology,
    chosen: FogNode | None,
    eligible_count: int,
    rejected: dict[str, str],
    reason: str,
) -> PlacementDecision:
    if chosen is None:
        return PlacementDecision(
            strategy=strategy,
            stage_id=str(stage["id"]),
            node_id=None,
            tier=None,
            predicted_latency_ms=float("inf"),
            trust_satisfied=False,
            privacy_satisfied=False,
            eligible_candidates=eligible_count,
            rejected_summary=rejected,
            reason=reason,
        )
    rtt, bw = topo.shortest_path(source_node, chosen.node_id)
    tx_ms = (0.05 / max(bw, 1.0)) * 8.0
    lat = rtt + tx_ms + _stage_compute_ms(stage, chosen)
    trust_min = int(stage.get("trust_min", 1))
    zone = str(stage.get("privacy_zone", "edge-local"))
    return PlacementDecision(
        strategy=strategy,
        stage_id=str(stage["id"]),
        node_id=chosen.node_id,
        tier=chosen.tier,
        predicted_latency_ms=round(lat, 3),
        trust_satisfied=chosen.trust_level >= trust_min,
        privacy_satisfied=zone in chosen.privacy_zones,
        eligible_candidates=eligible_count,
        rejected_summary=rejected,
        reason=reason,
    )


class StaticStrategy:
    """Cicconetti static tier-pinned placement without dynamic failover."""

    name = "static"

    def __init__(self) -> None:
        self._pinned: dict[str, str] = {}

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        tier = str(stage.get("target_tier", "edge"))
        if tier not in self._pinned:
            matching = sorted(n.node_id for n in topo.nodes.values() if n.tier == tier)
            if matching:
                self._pinned[tier] = matching[0]
        target_id = self._pinned.get(tier)
        node = topo.nodes.get(target_id) if target_id else None
        if (
            node is None
            or not node.online
            or topo.shortest_path(source_node, node.node_id)[0] == float("inf")
        ):
            return _make_decision(
                strategy=self.name,
                stage=stage,
                source_node=source_node,
                topo=topo,
                chosen=None,
                eligible_count=0,
                rejected={target_id or tier: "static node unreachable or offline"},
                reason="Static target unavailable",
            )
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=node,
            eligible_count=1,
            rejected={},
            reason=f"Pinned static node for tier={tier}",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class LeastImpedanceStrategy:
    """Centralized greedy impedance minimizer (Fog Function / RACE / Cicconetti centralized)."""

    name = "least_impedance"

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        candidates: list[tuple[float, FogNode]] = []
        for n in topo.nodes.values():
            if not n.online or n.free_ram_mb < mem:
                continue
            rtt, bw = topo.shortest_path(source_node, n.node_id)
            if math.isinf(rtt):
                continue
            score = rtt + _stage_compute_ms(stage, n) + (10.0 / max(bw, 1.0))
            candidates.append((score, n))
        candidates.sort(key=lambda item: (item[0], item[1].node_id))
        chosen = candidates[0][1] if candidates else None
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=chosen,
            eligible_count=len(candidates),
            rejected={},
            reason="Lowest network+compute impedance",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class RandomProportionalStrategy:
    """Capacity-weighted random placement across online reachable nodes."""

    name = "random_proportional"

    def __init__(self, seed: int = 42) -> None:
        self._rng = np.random.Generator(np.random.PCG64(seed))

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        reachable = [
            n
            for n in topo.nodes.values()
            if n.online
            and n.free_ram_mb >= mem
            and not math.isinf(topo.shortest_path(source_node, n.node_id)[0])
        ]
        if not reachable:
            return _make_decision(
                strategy=self.name,
                stage=stage,
                source_node=source_node,
                topo=topo,
                chosen=None,
                eligible_count=0,
                rejected={},
                reason="No capacity-fit reachable node",
            )
        weights = np.asarray([max(1.0, float(n.free_ram_mb)) for n in reachable], dtype=np.float64)
        probs = weights / weights.sum()
        idx = int(self._rng.choice(len(reachable), p=probs))
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=reachable[idx],
            eligible_count=len(reachable),
            rejected={},
            reason="Weighted random over free RAM",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class RoundRobinStrategy:
    """Simple round-robin across capacity-fit reachable nodes."""

    name = "round_robin"

    def __init__(self) -> None:
        self._cursor = 0

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        reachable = sorted(
            (
                n
                for n in topo.nodes.values()
                if n.online
                and n.free_ram_mb >= mem
                and not math.isinf(topo.shortest_path(source_node, n.node_id)[0])
            ),
            key=lambda n: n.node_id,
        )
        if not reachable:
            return _make_decision(
                strategy=self.name,
                stage=stage,
                source_node=source_node,
                topo=topo,
                chosen=None,
                eligible_count=0,
                rejected={},
                reason="No reachable node",
            )
        chosen = reachable[self._cursor % len(reachable)]
        self._cursor += 1
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=chosen,
            eligible_count=len(reachable),
            rejected={},
            reason="Round-robin cyclic assignment",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class MultiCriteriaStrategy:
    """Skippy / CloudPath multi-criteria ranking (locality, hardware accelerator, RAM, tier)."""

    name = "multi_criteria"

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        target_tier = str(stage.get("target_tier", "edge"))
        scored: list[tuple[float, FogNode]] = []
        for n in topo.nodes.values():
            if not n.online or n.free_ram_mb < mem:
                continue
            rtt, _bw = topo.shortest_path(source_node, n.node_id)
            if math.isinf(rtt):
                continue
            tier_pen = 0.0 if n.tier == target_tier else 8.0
            acc_bonus = -5.0 if (n.has_onnx_acc and stage.get("function") == "infer") else 0.0
            ram_bonus = -2.0 * min(1.0, n.free_ram_mb / 4096.0)
            score = rtt + _stage_compute_ms(stage, n) + tier_pen + acc_bonus + ram_bonus
            scored.append((score, n))
        scored.sort(key=lambda item: (item[0], item[1].node_id))
        chosen = scored[0][1] if scored else None
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=chosen,
            eligible_count=len(scored),
            rejected={},
            reason="Skippy/CloudPath multi-criteria utility",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class LatencyGreedyUCBStrategy:
    """Pinto et al. UCB1 latency bandit with forced local fallback when cloud disconnected."""

    name = "latency_greedy_ucb"

    def __init__(self, *, exploration_c: float = 1.5) -> None:
        self.exploration_c = exploration_c
        self._counts: dict[str, int] = {}
        self._mean_reward: dict[str, float] = {}
        self._total = 0

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        self._total += 1
        candidates = [
            n
            for n in topo.nodes.values()
            if n.online
            and n.free_ram_mb >= mem
            and not math.isinf(topo.shortest_path(source_node, n.node_id)[0])
        ]
        # Forced local fallback under cloud disconnection (Pinto et al.)
        if not topo.cloud_reachable:
            local = [n for n in candidates if n.tier in {"iot", "edge"}]
            if local:
                candidates = local

        if not candidates:
            return _make_decision(
                strategy=self.name,
                stage=stage,
                source_node=source_node,
                topo=topo,
                chosen=None,
                eligible_count=0,
                rejected={},
                reason="No candidate available for UCB selection",
            )

        best_score = -float("inf")
        best_node = candidates[0]
        for n in sorted(candidates, key=lambda x: x.node_id):
            cnt = self._counts.get(n.node_id, 0)
            if cnt == 0:
                best_node = n
                break
            ucb = self._mean_reward[n.node_id] + self.exploration_c * math.sqrt(
                math.log(max(2, self._total)) / cnt
            )
            if ucb > best_score:
                best_score = ucb
                best_node = n

        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=best_node,
            eligible_count=len(candidates),
            rejected={},
            reason=(
                "UCB1 bandit (cloud-partition local fallback active)"
                if not topo.cloud_reachable
                else "UCB1 online exploration/exploitation"
            ),
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        reward = 100.0 / max(1.0, observed_latency_ms)
        prev_n = self._counts.get(node_id, 0)
        new_n = prev_n + 1
        prev_m = self._mean_reward.get(node_id, 0.0)
        self._counts[node_id] = new_n
        self._mean_reward[node_id] = prev_m + (reward - prev_m) / new_n


class AuctionBasedStrategy:
    """Bermbach et al. decentralized auction where capacity-weighted bids win."""

    name = "auction_based"

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        bids: list[tuple[float, FogNode]] = []
        for n in topo.nodes.values():
            if not n.online or n.free_ram_mb < mem:
                continue
            rtt, _bw = topo.shortest_path(source_node, n.node_id)
            if math.isinf(rtt):
                continue
            util_ratio = 1.0 - (n.free_ram_mb / max(n.ram_mb, 1))
            bid = (n.cost_per_ms * 1000.0) + util_ratio * 20.0 + (rtt * 0.5)
            bids.append((bid, n))
        bids.sort(key=lambda item: (item[0], item[1].node_id))
        chosen = bids[0][1] if bids else None
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=chosen,
            eligible_count=len(bids),
            rejected={},
            reason="Lowest resource+cost decentralized auction bid",
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


class SecurityAwareStrategy:
    """FogGuard two-stage security-first placement (Paper A P2 + P3 intersection)."""

    name = "security_aware"

    def select_node(
        self, stage: dict[str, Any], source_node: str, topo: FogTopology
    ) -> PlacementDecision:
        mem = int(stage.get("memory_mb", 64))
        trust_min = int(stage.get("trust_min", 1))
        zone = str(stage.get("privacy_zone", "edge-local"))
        target_tier = str(stage.get("target_tier", "edge"))

        rejected: dict[str, str] = {}
        eligible: list[tuple[float, FogNode]] = []

        # Stage 1: Hard Trust, Privacy-Zone & Memory Filter
        for n in topo.nodes.values():
            ok, why = n.can_host(memory_mb=mem, trust_min=trust_min, privacy_zone=zone)
            if not ok:
                rejected[n.node_id] = why
                continue
            rtt, bw = topo.shortest_path(source_node, n.node_id)
            if math.isinf(rtt):
                rejected[n.node_id] = "network partition"
                continue
            # Stage 2: Joint Latency + Bandwidth Locality + Reliability + Cost Objective
            compute_ms = _stage_compute_ms(stage, n)
            bw_pen = (50.0 / max(bw, 1.0)) + (
                0.0 if n.tier in {target_tier, "edge", "iot"} else 4.0
            )
            rel_pen = (1.0 - n.reliability) * 500.0
            cost_pen = n.cost_per_ms * 500.0
            total_obj = rtt + compute_ms + bw_pen + rel_pen + cost_pen
            eligible.append((total_obj, n))

        eligible.sort(key=lambda item: (item[0], item[1].node_id))
        if not eligible:
            return _make_decision(
                strategy=self.name,
                stage=stage,
                source_node=source_node,
                topo=topo,
                chosen=None,
                eligible_count=0,
                rejected=rejected,
                reason="Zero nodes satisfy hard trust/privacy_zone/RAM policy",
            )

        best_score, best_node = eligible[0]
        return _make_decision(
            strategy=self.name,
            stage=stage,
            source_node=source_node,
            topo=topo,
            chosen=best_node,
            eligible_count=len(eligible),
            rejected=rejected,
            reason=(
                f"Selected {best_node.node_id} (tier={best_node.tier}, "
                f"trust={best_node.trust_level}>={trust_min}, zone={zone}, "
                f"obj={best_score:.2f}) among {len(eligible)} cleared candidate(s)"
            ),
        )

    def observe_outcome(self, node_id: str, observed_latency_ms: float) -> None:
        return


ALL_STRATEGIES: dict[str, type[Any]] = {
    "static": StaticStrategy,
    "least_impedance": LeastImpedanceStrategy,
    "random_proportional": RandomProportionalStrategy,
    "round_robin": RoundRobinStrategy,
    "multi_criteria": MultiCriteriaStrategy,
    "latency_greedy_ucb": LatencyGreedyUCBStrategy,
    "auction_based": AuctionBasedStrategy,
    "security_aware": SecurityAwareStrategy,
}


def build_strategy(name: str, *, seed: int = 42) -> PlacementStrategy:
    """Instantiate one of the 8 registered Paper A placement strategies."""
    cls = ALL_STRATEGIES.get(name)
    if cls is None:
        raise ValueError(
            f"Unknown placement strategy {name!r}; expected one of {sorted(ALL_STRATEGIES)}"
        )
    if name == "random_proportional":
        return RandomProportionalStrategy(seed=seed)
    inst: PlacementStrategy = cls()
    return inst

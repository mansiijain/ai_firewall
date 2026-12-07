"""FogGuard Paper A P2 Fog placement strategies, simulator, and MAPE self-adaptation."""

from fogguard.placement.mape import (
    AdaptationPlan,
    AdaptationRecord,
    MapeController,
    TelemetrySnapshot,
)
from fogguard.placement.simulator import (
    SimulationSummary,
    compare_all_strategies,
    run_placement_simulation,
)
from fogguard.placement.strategies import (
    ALL_STRATEGIES,
    AuctionBasedStrategy,
    LatencyGreedyUCBStrategy,
    LeastImpedanceStrategy,
    MultiCriteriaStrategy,
    PlacementDecision,
    PlacementStrategy,
    RandomProportionalStrategy,
    RoundRobinStrategy,
    SecurityAwareStrategy,
    StaticStrategy,
    build_strategy,
)
from fogguard.placement.topology import FogNode, FogTopology, NetworkLink, build_synthetic_topology

__all__ = [
    "ALL_STRATEGIES",
    "AdaptationPlan",
    "AdaptationRecord",
    "AuctionBasedStrategy",
    "FogNode",
    "FogTopology",
    "LatencyGreedyUCBStrategy",
    "LeastImpedanceStrategy",
    "MapeController",
    "MultiCriteriaStrategy",
    "NetworkLink",
    "PlacementDecision",
    "PlacementStrategy",
    "RandomProportionalStrategy",
    "RoundRobinStrategy",
    "SecurityAwareStrategy",
    "SimulationSummary",
    "StaticStrategy",
    "TelemetrySnapshot",
    "build_strategy",
    "build_synthetic_topology",
    "compare_all_strategies",
    "run_placement_simulation",
]

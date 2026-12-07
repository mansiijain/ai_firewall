"""Prometheus metrics collector registry for FogGuard API & runtime."""

from __future__ import annotations

from dataclasses import dataclass, field

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest


@dataclass
class FogGuardMetrics:
    """Isolated Prometheus metrics registry per FogGuard application instance."""

    registry: CollectorRegistry = field(default_factory=CollectorRegistry)

    def __post_init__(self) -> None:
        self.flows_scored_total = Counter(
            "fogguard_flows_scored_total",
            "Total network flows scored by FogGuard IDS pipeline.",
            ["predicted_class", "osmotic_variant"],
            registry=self.registry,
        )
        self.enforcement_actions_total = Counter(
            "fogguard_enforcement_actions_total",
            "Total policy/enforcement outcomes partitioned by status and action.",
            ["status", "action"],
            registry=self.registry,
        )
        self.inference_latency_ms = Histogram(
            "fogguard_inference_latency_ms",
            "End-to-end flow scoring latency in milliseconds.",
            buckets=(0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0),
            registry=self.registry,
        )
        self.active_blocks_gauge = Gauge(
            "fogguard_active_blocks",
            "Current number of active TTL-bounded enforcement blocks.",
            registry=self.registry,
        )
        self.kill_switch_gauge = Gauge(
            "fogguard_kill_switch_active",
            "1 if emergency kill switch is active, 0 otherwise.",
            registry=self.registry,
        )
        self.audit_entries_gauge = Gauge(
            "fogguard_audit_entries_total",
            "Verified hash-chained audit log entry count.",
            registry=self.registry,
        )
        self.drift_psi_gauge = Gauge(
            "fogguard_drift_psi",
            "Most recently observed Population Stability Index drift score.",
            registry=self.registry,
        )

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)

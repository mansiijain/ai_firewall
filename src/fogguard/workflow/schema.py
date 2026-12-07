"""Pydantic schemas for security-annotated fogguard-workflow/v1 definitions."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SAFE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _validate_safe_slug(value: str, field_name: str) -> str:
    if not _SAFE_SLUG_RE.fullmatch(value) or ".." in value or "/" in value or "\\" in value:
        raise ValueError(
            f"Invalid {field_name} {value!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ "
            "without '..' or path separators"
        )
    return value


def _validate_finite_positive(value: float, field_name: str) -> float:
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError(f"{field_name} must be a finite number > 0, got {value!r}")
    return float(value)


class SecLevel(IntEnum):
    """Total-order security lattice from Paper A P3 IFC."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def parse(cls, value: str | int | SecLevel) -> SecLevel:
        if isinstance(value, bool):
            raise ValueError(f"Invalid security level {value!r}; boolean is not allowed")
        if isinstance(value, SecLevel):
            return value
        if isinstance(value, int):
            return cls(value)
        norm = str(value).strip().upper()
        if norm not in cls.__members__:
            raise ValueError(
                f"Invalid security level {value!r}; expected one of {list(cls.__members__)}"
            )
        return cls[norm]


class IntegrityLevel(IntEnum):
    """Data integrity lattice for provenance verification."""

    UNTRUSTED = 0
    VALIDATED = 1
    TRUSTED = 2
    ATTESTED = 3

    @classmethod
    def parse(cls, value: str | int | IntegrityLevel) -> IntegrityLevel:
        if isinstance(value, bool):
            raise ValueError(f"Invalid integrity level {value!r}; boolean is not allowed")
        if isinstance(value, IntegrityLevel):
            return value
        if isinstance(value, int):
            return cls(value)
        norm = str(value).strip().upper()
        if norm not in cls.__members__:
            raise ValueError(
                f"Invalid integrity level {value!r}; expected one of {list(cls.__members__)}"
            )
        return cls[norm]


TierName = Literal["iot", "edge", "fog", "cloud"]
SandboxKind = Literal["wasm", "container", "process"]
NodeKind = Literal[
    "task",
    "branch",
    "parallel",
    "for_each",
    "recurse",
    "declassify",
    "coalesce",
    "sink",
]


@dataclass(frozen=True)
class ResolvedEdge:
    """Unified edge representation covering edges, branches, parallel, join, and recursion."""

    source: str
    target: str
    kind: str  # edge | branch | parallel | join | recurse_loop
    mode: str
    guard: str | None = None
    unwraps_maybe: bool = False
    line: int = 1


class TriggerSpec(BaseModel):
    """Triggerflow Event-Condition-Action (ECA) 4-tuple (Paper A P1)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    mode: Literal["direct", "pubsub", "timer", "webhook"] = "pubsub"
    event: str
    context: dict[str, Any] = Field(default_factory=dict)
    condition: str = "true"
    action: str  # target entry node id
    topic: str | None = None
    line: int = 1

    @field_validator("id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        return _validate_safe_slug(v, "trigger id")


class DeclassifySpec(BaseModel):
    """Explicit authorized IFC declassification contract."""

    model_config = ConfigDict(extra="forbid")

    from_level: str
    to_level: str
    fields: list[str] = Field(default_factory=list)
    reason: str = ""
    authorized_by: str = ""
    require_receipt: bool = True

    @field_validator("from_level", "to_level")
    @classmethod
    def _check_sec_level(cls, v: str) -> str:
        return SecLevel.parse(v).name

    @property
    def from_sec(self) -> SecLevel:
        return SecLevel.parse(self.from_level)

    @property
    def to_sec(self) -> SecLevel:
        return SecLevel.parse(self.to_level)


class RecursionSpec(BaseModel):
    """Bounded recursion specification supporting Paper A P1 tail-call optimization."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    max_depth: int | None = Field(default=None, ge=1, le=64)
    tail_call: bool = False
    target_node: str | None = None


class BranchArm(BaseModel):
    """Conditional routing arm inside a branch node."""

    model_config = ConfigDict(extra="forbid")

    condition: str
    target: str
    unwraps_maybe: bool = False


class WorkflowNode(BaseModel):
    """Single function/control node inside a FogGuard workflow."""

    model_config = ConfigDict(extra="forbid")

    id: str
    function: str
    kind: NodeKind = "task"
    input_type: str = "JsonObject"
    output_type: str = "JsonObject"
    confidentiality: str = "INTERNAL"
    max_clearance: str = "SECRET"
    integrity_in: str = "UNTRUSTED"
    integrity_out: str = "UNTRUSTED"
    target_tier: TierName = "edge"
    trust_min: int = Field(default=1, ge=0, le=3)
    privacy_zone: str = "edge-local"
    max_latency_ms: float = Field(default=25.0, gt=0.0)
    memory_mb: int = Field(default=128, gt=0)
    idempotent: bool = True
    awaits_downstream: bool = False
    is_external_sink: bool = False
    declassify: DeclassifySpec | None = None
    recursion: RecursionSpec | None = None
    branches: list[BranchArm] = Field(default_factory=list)
    parallel_targets: list[str] = Field(default_factory=list)
    join_target: str | None = None
    collection_field: str | None = None
    unwrap_default: Any = None
    sandbox: SandboxKind = "container"
    retries: int = Field(default=1, ge=0, le=10)
    timeout_ms: int = Field(default=1000, gt=0)
    line: int = 1

    @field_validator("id")
    @classmethod
    def _check_node_id(cls, v: str) -> str:
        return _validate_safe_slug(v, "node id")

    @field_validator("confidentiality", "max_clearance")
    @classmethod
    def _check_sec(cls, v: str) -> str:
        return SecLevel.parse(v).name

    @field_validator("integrity_in", "integrity_out")
    @classmethod
    def _check_integ(cls, v: str) -> str:
        return IntegrityLevel.parse(v).name

    @field_validator("max_latency_ms")
    @classmethod
    def _check_finite_lat(cls, v: float) -> float:
        return _validate_finite_positive(v, "max_latency_ms")

    @property
    def sec_level(self) -> SecLevel:
        return SecLevel.parse(self.confidentiality)

    @property
    def clearance_level(self) -> SecLevel:
        return SecLevel.parse(self.max_clearance)

    @property
    def min_integrity_in(self) -> IntegrityLevel:
        return IntegrityLevel.parse(self.integrity_in)

    @property
    def out_integrity(self) -> IntegrityLevel:
        return IntegrityLevel.parse(self.integrity_out)


class WorkflowEdge(BaseModel):
    """Directed edge between workflow nodes."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    source: str = Field(alias="from")
    target: str = Field(alias="to")
    mode: Literal["pubsub", "direct_sync", "direct_async", "branch", "parallel", "loop"] = "pubsub"
    guard: str | None = None
    topic: str | None = None
    unwraps_maybe: bool = False
    line: int = 1


def _default_tiers() -> list[TierName]:
    return ["iot", "edge", "fog", "cloud"]


class PlacementConstraints(BaseModel):
    """Workflow-wide Fog continuum placement constraints."""

    model_config = ConfigDict(extra="forbid")

    available_tiers: list[TierName] = Field(default_factory=_default_tiers)
    max_trust_available: int = Field(default=3, ge=0, le=3)
    allowed_privacy_zones: list[str] = Field(
        default_factory=lambda: ["iot-sensor", "edge-local", "fog-dmz", "cloud-audit"]
    )
    end_to_end_latency_budget_ms: float = Field(default=150.0, gt=0.0)

    @field_validator("end_to_end_latency_budget_ms")
    @classmethod
    def _check_budget(cls, v: float) -> float:
        return _validate_finite_positive(v, "end_to_end_latency_budget_ms")


class WorkflowMetadata(BaseModel):
    """Workflow identifying metadata."""

    model_config = ConfigDict(extra="forbid")

    name: str
    version: str = "1.0.0"
    description: str = ""
    owner: str = "secops"
    tenant: str = "default"
    compliance_profile: str = "fog-ids-strict"

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        return _validate_safe_slug(v, "metadata.name")


class WorkflowSpec(BaseModel):
    """Top-level fogguard-workflow/v1 specification."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    api_version: Literal["fogguard-workflow/v1"] = Field(alias="apiVersion")
    kind: Literal["Workflow"]
    metadata: WorkflowMetadata
    triggers: list[TriggerSpec] = Field(min_length=1)
    placement: PlacementConstraints = Field(default_factory=PlacementConstraints)
    nodes: list[WorkflowNode] = Field(min_length=1)
    edges: list[WorkflowEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_node_ids(self) -> WorkflowSpec:
        seen: set[str] = set()
        for n in self.nodes:
            if n.id in seen:
                raise ValueError(f"Duplicate node id: {n.id}")
            seen.add(n.id)
        return self

    def node_map(self) -> dict[str, WorkflowNode]:
        return {n.id: n for n in self.nodes}

    def resolved_edges(self) -> list[ResolvedEdge]:
        """Return canonical edges across edges, branches, parallel, join, and recurse."""
        nodes = self.node_map()
        resolved: list[ResolvedEdge] = []
        explicit_keys: set[tuple[str, str]] = set()

        # Index single-arm branch guards so bare branch edges can inherit arm predicates
        arm_by_pair: dict[tuple[str, str], list[BranchArm]] = {}
        for n in self.nodes:
            for arm in n.branches:
                arm_by_pair.setdefault((n.id, arm.target), []).append(arm)

        for e in self.edges:
            if e.source in nodes and e.target in nodes:
                guard = e.guard
                unwrap = e.unwraps_maybe
                arms = arm_by_pair.get((e.source, e.target), [])
                if len(arms) == 1:
                    guard = guard or arms[0].condition
                    unwrap = unwrap or arms[0].unwraps_maybe
                resolved.append(
                    ResolvedEdge(
                        source=e.source,
                        target=e.target,
                        kind="edge",
                        mode=e.mode,
                        guard=guard,
                        unwraps_maybe=unwrap,
                        line=e.line,
                    )
                )
                explicit_keys.add((e.source, e.target))

        for n in self.nodes:
            for arm in n.branches:
                if arm.target in nodes and (n.id, arm.target) not in explicit_keys:
                    resolved.append(
                        ResolvedEdge(
                            source=n.id,
                            target=arm.target,
                            kind="branch",
                            mode="branch",
                            guard=arm.condition,
                            unwraps_maybe=arm.unwraps_maybe,
                            line=n.line,
                        )
                    )
            for pt in n.parallel_targets:
                if pt in nodes and (n.id, pt) not in explicit_keys:
                    resolved.append(
                        ResolvedEdge(
                            source=n.id,
                            target=pt,
                            kind="parallel",
                            mode="parallel",
                            line=n.line,
                        )
                    )
            if (
                n.join_target
                and n.join_target in nodes
                and (n.id, n.join_target) not in explicit_keys
            ):
                resolved.append(
                    ResolvedEdge(
                        source=n.id,
                        target=n.join_target,
                        kind="join",
                        mode="pubsub",
                        line=n.line,
                    )
                )
            if (
                n.kind == "recurse"
                and n.recursion
                and n.recursion.enabled
                and n.recursion.target_node
                and n.recursion.target_node in nodes
                and (n.id, n.recursion.target_node) not in explicit_keys
            ):
                resolved.append(
                    ResolvedEdge(
                        source=n.id,
                        target=n.recursion.target_node,
                        kind="recurse_loop",
                        mode="loop",
                        line=n.line,
                    )
                )

        return resolved

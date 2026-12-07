"""Full static analyzer for fogguard-workflow/v1 (graph, recursion, placement, trilemma)."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any

from fogguard.workflow.ifc import analyze_ifc
from fogguard.workflow.schema import SecLevel, WorkflowSpec
from fogguard.workflow.typecheck import Diagnostic, check_types


@dataclass(frozen=True)
class AnalysisReport:
    """Consolidated workflow static analysis result."""

    workflow_name: str
    version: str
    passed: bool
    errors_count: int
    warnings_count: int
    notes_count: int
    critical_path_ms: float
    topological_order: list[str]
    effective_labels: dict[str, str]
    diagnostics: list[Diagnostic] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_name": self.workflow_name,
            "version": self.version,
            "passed": self.passed,
            "errors_count": self.errors_count,
            "warnings_count": self.warnings_count,
            "notes_count": self.notes_count,
            "critical_path_ms": round(self.critical_path_ms, 3),
            "topological_order": self.topological_order,
            "effective_labels": self.effective_labels,
            "diagnostics": [asdict(d) for d in self.diagnostics],
        }


def _reaches(adj: dict[str, list[str]], start: str, goal: str) -> bool:
    if start == goal:
        return True
    seen: set[str] = {start}
    q: deque[str] = deque([start])
    while q:
        u = q.popleft()
        for v in adj.get(u, []):
            if v == goal:
                return True
            if v not in seen:
                seen.add(v)
                q.append(v)
    return False


def _check_references_and_reachability(spec: WorkflowSpec) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    nodes = spec.node_map()

    for trig in spec.triggers:
        if trig.action not in nodes:
            diags.append(
                Diagnostic(
                    rule_id="ERR_UNKNOWN_REF",
                    severity="error",
                    message=f"Trigger '{trig.id}' references unknown action node '{trig.action}'.",
                    node_id=trig.action,
                    line=trig.line,
                    fix_hint="Update trigger.action to an existing node id.",
                )
            )
        if trig.mode == "pubsub" and not trig.topic:
            diags.append(
                Diagnostic(
                    rule_id="ERR_MISSING_TOPIC",
                    severity="error",
                    message=f"Pub/sub trigger '{trig.id}' is missing a `topic` name.",
                    line=trig.line,
                    fix_hint="Declare `topic` (e.g. `fogguard.packets`) on pubsub triggers.",
                )
            )

    for e in spec.edges:
        if e.source not in nodes:
            diags.append(
                Diagnostic(
                    rule_id="ERR_UNKNOWN_REF",
                    severity="error",
                    message=f"Edge source '{e.source}' does not exist in nodes.",
                    edge=f"{e.source}->{e.target}",
                    line=e.line,
                    fix_hint="Fix edge `from` field to reference a declared node id.",
                )
            )
        if e.target not in nodes:
            diags.append(
                Diagnostic(
                    rule_id="ERR_UNKNOWN_REF",
                    severity="error",
                    message=f"Edge target '{e.target}' does not exist in nodes.",
                    edge=f"{e.source}->{e.target}",
                    line=e.line,
                    fix_hint="Fix edge `to` field to reference a declared node id.",
                )
            )

    for n in spec.nodes:
        for pt in n.parallel_targets:
            if pt not in nodes:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNKNOWN_REF",
                        severity="error",
                        message=f"Parallel node '{n.id}' references unknown target '{pt}'.",
                        node_id=n.id,
                        line=n.line,
                        fix_hint="Declare missing branch node or fix parallel_targets.",
                    )
                )
        for arm in n.branches:
            if arm.target not in nodes:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNKNOWN_REF",
                        severity="error",
                        message=f"Branch node '{n.id}' references unknown arm '{arm.target}'.",
                        node_id=n.id,
                        line=n.line,
                        fix_hint="Declare missing branch target node.",
                    )
                )
        if n.kind == "branch" and not n.branches:
            diags.append(
                Diagnostic(
                    rule_id="ERR_EMPTY_BRANCH",
                    severity="error",
                    message=f"Branch node '{n.id}' defines zero conditional arms.",
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Add one or more condition/target entries in `branches`.",
                )
            )
        if n.join_target and n.join_target not in nodes:
            diags.append(
                Diagnostic(
                    rule_id="ERR_UNKNOWN_REF",
                    severity="error",
                    message=f"Node '{n.id}' references unknown join_target '{n.join_target}'.",
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Point join_target to a valid aggregator node.",
                )
            )
        if n.kind == "recurse":
            if n.recursion is None or not n.recursion.enabled:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNBOUNDED_CYCLE",
                        severity="error",
                        message=f"Recurse node '{n.id}' must include enabled `recursion` config.",
                        node_id=n.id,
                        line=n.line,
                        fix_hint=(
                            "Set `recursion: {enabled: true, max_depth: ..., tail_call: true}`."
                        ),
                    )
                )
            elif n.recursion.max_depth is None or n.recursion.max_depth < 1:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNBOUNDED_CYCLE",
                        severity="error",
                        message=f"Recurse node '{n.id}' lacks bounded `max_depth >= 1`.",
                        node_id=n.id,
                        line=n.line,
                        fix_hint="Bound recursion depth with `max_depth` (Paper A P1).",
                    )
                )
            elif n.recursion.target_node and n.recursion.target_node not in nodes:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNKNOWN_REF",
                        severity="error",
                        message=(
                            f"Recurse node '{n.id}' target_node "
                            f"'{n.recursion.target_node}' does not exist."
                        ),
                        node_id=n.id,
                        line=n.line,
                        fix_hint="Point target_node to a declared workflow node.",
                    )
                )

    adj: dict[str, list[str]] = {n.id: [] for n in spec.nodes}
    for re_edge in spec.resolved_edges():
        if re_edge.target not in adj[re_edge.source]:
            adj[re_edge.source].append(re_edge.target)

    visited: set[str] = set()
    q: deque[str] = deque()
    for trig in spec.triggers:
        if trig.action in nodes and trig.action not in visited:
            visited.add(trig.action)
            q.append(trig.action)
    while q:
        cur = q.popleft()
        for nxt in adj[cur]:
            if nxt not in visited:
                visited.add(nxt)
                q.append(nxt)
    for n in spec.nodes:
        if n.id not in visited:
            diags.append(
                Diagnostic(
                    rule_id="ERR_UNREACHABLE_NODE",
                    severity="error",
                    message=f"Node '{n.id}' is unreachable from any workflow trigger.",
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Connect node to a trigger or upstream edge, or remove dead node.",
                )
            )
    return diags


def _toposort_and_cycles(spec: WorkflowSpec) -> tuple[list[str], list[Diagnostic]]:
    diags: list[Diagnostic] = []
    nodes = spec.node_map()
    resolved = spec.resolved_edges()

    recurse_nodes = {
        n.id: n
        for n in spec.nodes
        if n.kind == "recurse" and n.recursion and n.recursion.enabled and n.recursion.max_depth
    }

    # Build non-recursion-target graph first to verify back-edge condition strictly
    non_rec_adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    for e in resolved:
        is_target_pair = (
            e.source in recurse_nodes
            and recurse_nodes[e.source].recursion is not None
            and recurse_nodes[e.source].recursion.target_node == e.target  # type: ignore[union-attr]
        )
        if not is_target_pair and e.target not in non_rec_adj[e.source]:
            non_rec_adj[e.source].append(e.target)

    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    indeg: dict[str, int] = {nid: 0 for nid in nodes}
    added: set[tuple[str, str]] = set()

    for e in resolved:
        s, t = e.source, e.target
        if (s, t) in added:
            continue
        is_declared_rec_target = (
            s in recurse_nodes
            and recurse_nodes[s].recursion is not None
            and recurse_nodes[s].recursion.target_node == t  # type: ignore[union-attr]
        )
        # Exempt strictly if self-loop or genuine back-edge (t can reach s without exempted edge)
        is_genuine_back_edge = is_declared_rec_target and (s == t or _reaches(non_rec_adj, t, s))
        if not is_genuine_back_edge:
            added.add((s, t))
            adj[s].append(t)
            indeg[t] += 1

    q: deque[str] = deque(sorted([nid for nid, d in indeg.items() if d == 0]))
    order: list[str] = []
    while q:
        u = q.popleft()
        order.append(u)
        for v in sorted(adj[u]):
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)

    if len(order) < len(nodes):
        cyclic = sorted(set(nodes) - set(order))
        first_node = nodes[cyclic[0]]
        diags.append(
            Diagnostic(
                rule_id="ERR_UNBOUNDED_CYCLE",
                severity="error",
                message=f"Unbounded cycle detected across nodes: {cyclic}",
                node_id=cyclic[0],
                line=first_node.line,
                fix_hint="Break cycle or declare a bounded `recurse` node with `max_depth`.",
            )
        )
        order.extend(cyclic)

    return order, diags


def _node_worst_case_latency_ms(node_id: str, spec: WorkflowSpec) -> float:
    n = spec.node_map()[node_id]
    if n.kind == "recurse" and n.recursion and n.recursion.enabled and n.recursion.max_depth:
        return float(n.max_latency_ms) * float(n.recursion.max_depth)
    return float(n.max_latency_ms)


def _check_placement_and_trilemma(
    spec: WorkflowSpec, order: list[str]
) -> tuple[float, list[Diagnostic]]:
    diags: list[Diagnostic] = []
    pl = spec.placement
    order_pos = {nid: i for i, nid in enumerate(order)}

    for n in spec.nodes:
        if n.target_tier not in pl.available_tiers:
            diags.append(
                Diagnostic(
                    rule_id="ERR_PLACEMENT_UNSATISFIABLE",
                    severity="error",
                    message=(
                        f"Node '{n.id}' requests tier '{n.target_tier}', unavailable in "
                        f"{pl.available_tiers}."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Assign an available tier or expand placement.available_tiers.",
                )
            )
        if n.trust_min > pl.max_trust_available:
            diags.append(
                Diagnostic(
                    rule_id="ERR_PLACEMENT_UNSATISFIABLE",
                    severity="error",
                    message=(
                        f"Node '{n.id}' requires trust_min={n.trust_min} > "
                        f"max_trust_available={pl.max_trust_available}."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Lower trust_min or provision higher-trust attested nodes.",
                )
            )
        if n.privacy_zone not in pl.allowed_privacy_zones:
            diags.append(
                Diagnostic(
                    rule_id="ERR_PLACEMENT_UNSATISFIABLE",
                    severity="error",
                    message=(
                        f"Node '{n.id}' privacy_zone '{n.privacy_zone}' not in "
                        f"{pl.allowed_privacy_zones}."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Update privacy_zone or allow the zone in placement constraints.",
                )
            )
        # Every node (including declassify!) must have clearance >= its own output confidentiality
        if int(n.sec_level) > int(n.clearance_level):
            diags.append(
                Diagnostic(
                    rule_id="ERR_IFC_CLEARANCE_VIOLATION",
                    severity="error",
                    message=(
                        f"Node '{n.id}' confidentiality={n.sec_level.name} exceeds its own "
                        f"max_clearance={n.clearance_level.name}."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint=("Raise node max_clearance or lower node confidentiality level."),
                )
            )
        if n.sandbox == "process" and (
            n.trust_min >= 2 or n.function in {"infer", "decide", "enforce"}
        ):
            diags.append(
                Diagnostic(
                    rule_id="WARN_WEAK_SANDBOX",
                    severity="warning",
                    message=(
                        f"Node '{n.id}' ({n.function}) uses `process` sandbox instead of "
                        "`wasm` or `container`."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint=(
                        "Isolate untrusted/critical stages in `wasm` or `container` sandboxes."
                    ),
                )
            )
        if n.kind == "recurse" and n.recursion and not n.recursion.tail_call:
            diags.append(
                Diagnostic(
                    rule_id="WARN_TRILEMMA_DOUBLE_BILLING",
                    severity="warning",
                    message=(
                        f"Recurse node '{n.id}' has `tail_call: false`, violating Serverless "
                        "Trilemma (double-billing parent while waiting)."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint=(
                        "Enable `tail_call: true` so recursive frames release caller resources."
                    ),
                )
            )
        if n.awaits_downstream:
            diags.append(
                Diagnostic(
                    rule_id="WARN_TRILEMMA_DOUBLE_BILLING",
                    severity="warning",
                    message=(
                        f"Node '{n.id}' sets `awaits_downstream: true`, risking serverless "
                        "double-billing while blocked on downstream execution."
                    ),
                    node_id=n.id,
                    line=n.line,
                    fix_hint="Replace blocking awaits with async pub/sub event triggers.",
                )
            )

    for e in spec.edges:
        if e.mode == "direct_sync":
            diags.append(
                Diagnostic(
                    rule_id="WARN_TRILEMMA_DOUBLE_BILLING",
                    severity="warning",
                    message=(
                        f"Edge {e.source}->{e.target} uses synchronous blocking call "
                        "`direct_sync`, which violates Paper A Serverless Trilemma best practices."
                    ),
                    edge=f"{e.source}->{e.target}",
                    line=e.line,
                    fix_hint="Convert edge `mode` to `pubsub` or `direct_async`.",
                )
            )

    for t in spec.triggers:
        if t.mode == "direct":
            diags.append(
                Diagnostic(
                    rule_id="NOTE_NO_PUBSUB_TRIGGER",
                    severity="note",
                    message=(
                        f"Trigger '{t.id}' uses `direct` invocation; Paper A recommends `pubsub` "
                        "triggers for decoupled Fog orchestration."
                    ),
                    line=t.line,
                    fix_hint="Switch trigger mode to `pubsub` with a topic.",
                )
            )

    adj: dict[str, list[str]] = {n.id: [] for n in spec.nodes}
    for re_edge in spec.resolved_edges():
        if (
            re_edge.source in order_pos
            and re_edge.target in order_pos
            and order_pos[re_edge.source] < order_pos[re_edge.target]
        ):
            if re_edge.target not in adj[re_edge.source]:
                adj[re_edge.source].append(re_edge.target)

    dp_ms: dict[str, float] = {n.id: _node_worst_case_latency_ms(n.id, spec) for n in spec.nodes}
    for u in order:
        for v in adj[u]:
            cand = dp_ms[u] + _node_worst_case_latency_ms(v, spec)
            if cand > dp_ms[v]:
                dp_ms[v] = cand
    crit_ms = max(dp_ms.values(), default=0.0)
    if crit_ms > pl.end_to_end_latency_budget_ms:
        diags.append(
            Diagnostic(
                rule_id="ERR_LATENCY_BUDGET_EXCEEDED",
                severity="error",
                message=(
                    f"Critical-path latency {crit_ms:.1f} ms exceeds workflow budget "
                    f"{pl.end_to_end_latency_budget_ms:.1f} ms."
                ),
                line=1,
                fix_hint="Switch to lite/int8 models or parallelize post-inference stages.",
            )
        )

    return crit_ms, diags


def analyze_workflow(spec: WorkflowSpec) -> AnalysisReport:
    """Execute full static verification: refs, cycles, types, IFC, placement, and trilemma."""
    diags: list[Diagnostic] = []
    diags.extend(_check_references_and_reachability(spec))
    order, cycle_diags = _toposort_and_cycles(spec)
    diags.extend(cycle_diags)
    diags.extend(check_types(spec))

    ifc_diags, eff_labels = analyze_ifc(spec)
    diags.extend(ifc_diags)

    crit_ms, place_diags = _check_placement_and_trilemma(spec, order)
    diags.extend(place_diags)

    nodes = spec.node_map()
    for nid, n in nodes.items():
        eff_labels.setdefault(nid, SecLevel.parse(n.confidentiality).name)

    err_n = sum(1 for d in diags if d.severity == "error")
    warn_n = sum(1 for d in diags if d.severity == "warning")
    note_n = sum(1 for d in diags if d.severity == "note")

    return AnalysisReport(
        workflow_name=spec.metadata.name,
        version=spec.metadata.version,
        passed=(err_n == 0),
        errors_count=err_n,
        warnings_count=warn_n,
        notes_count=note_n,
        critical_path_ms=crit_ms,
        topological_order=order,
        effective_labels=eff_labels,
        diagnostics=diags,
    )

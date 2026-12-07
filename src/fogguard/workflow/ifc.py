"""Lattice Information-Flow Control (IFC) static analyzer (Paper A P3)."""

from __future__ import annotations

from collections import deque

from fogguard.workflow.schema import IntegrityLevel, SecLevel, WorkflowNode, WorkflowSpec
from fogguard.workflow.typecheck import Diagnostic


def _effective_node_output_sec(node: WorkflowNode, combined_in: SecLevel) -> SecLevel:
    """Compute output security level monotonically along the lattice unless validly declassified."""
    return SecLevel(max(int(combined_in), int(node.sec_level)))


def _validate_declassification(
    node: WorkflowNode,
    data_in: SecLevel,
    pc_in: SecLevel,
    spec: WorkflowSpec,
    diags: list[Diagnostic],
) -> SecLevel | None:
    dec = node.declassify
    if dec is None:
        return None
    if node.kind != "declassify" or node.is_external_sink:
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_INVALID_DECLASSIFICATION",
                severity="error",
                message=(
                    f"Node '{node.id}' declares `declassify` on disallowed kind='{node.kind}' "
                    f"(is_external_sink={node.is_external_sink}); only `kind: declassify` "
                    "non-sinks may downgrade labels."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Move declassification into a dedicated `kind: declassify` gate node.",
            )
        )
        return None
    if not dec.authorized_by.strip() or not dec.reason.strip():
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_INVALID_DECLASSIFICATION",
                severity="error",
                message=(
                    f"Node '{node.id}' declassification must declare non-empty "
                    "`authorized_by` and `reason`."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Add `authorized_by` policy owner and explicit `reason`.",
            )
        )
        return None
    if int(dec.to_sec) > int(dec.from_sec):
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_INVALID_DECLASSIFICATION",
                severity="error",
                message=(
                    f"Node '{node.id}' invalid declassification: to_level ({dec.to_level}) "
                    f"> from_level ({dec.from_level})."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Declassification can only lower confidentiality along the lattice.",
            )
        )
        return None

    # Gate must have sufficient clearance to handle ALL inputs & own output before downgrade
    highest_seen = SecLevel(max(int(data_in), int(pc_in), int(node.sec_level)))
    if int(highest_seen) > int(node.clearance_level):
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_CLEARANCE_VIOLATION",
                severity="error",
                message=(
                    f"Declassify node '{node.id}' lacks clearance to handle {highest_seen.name} "
                    f"(max_clearance={node.clearance_level.name})."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Raise declassify node `max_clearance` to cover incoming secrecy level.",
            )
        )
        return None

    if int(highest_seen) > int(dec.from_sec):
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_CLEARANCE_VIOLATION",
                severity="error",
                message=(
                    f"Node '{node.id}' receives {highest_seen.name} flow "
                    "(including pc/self label), "
                    f"exceeding declassify.from_level={dec.from_sec.name}."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Insert an earlier declassification gate or raise from_level.",
            )
        )
        return None

    if (
        spec.metadata.compliance_profile == "fog-ids-strict"
        and dec.to_sec == SecLevel.PUBLIC
        and not dec.require_receipt
    ):
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_INVALID_DECLASSIFICATION",
                severity="error",
                message=(
                    f"Node '{node.id}' declassifies to PUBLIC under strict profile "
                    "without `require_receipt: true`."
                ),
                node_id=node.id,
                line=node.line,
                fix_hint="Set `require_receipt: true` for PUBLIC downgrades.",
            )
        )
        return None

    return dec.to_sec


def _can_propagate_declassify(node: WorkflowNode) -> SecLevel | None:
    """Fast structural pre-check during BFS fixed point (does not trust sink/branch downgrades)."""
    dec = node.declassify
    if dec is None or node.kind != "declassify" or node.is_external_sink:
        return None
    if not dec.authorized_by.strip() or not dec.reason.strip():
        return None
    if int(dec.to_sec) > int(dec.from_sec):
        return None
    return dec.to_sec


def analyze_ifc(spec: WorkflowSpec) -> tuple[list[Diagnostic], dict[str, str]]:
    """Run fixed-point lattice IFC propagation across all resolved workflow edges."""
    diags: list[Diagnostic] = []
    nodes = spec.node_map()

    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    for e in spec.resolved_edges():
        if e.source in adj and e.target in nodes and e.target not in adj[e.source]:
            adj[e.source].append(e.target)

    in_sec: dict[str, SecLevel] = {nid: SecLevel.PUBLIC for nid in nodes}
    in_pc: dict[str, SecLevel] = {nid: SecLevel.PUBLIC for nid in nodes}
    in_integ: dict[str, IntegrityLevel] = {nid: IntegrityLevel.ATTESTED for nid in nodes}

    q: deque[str] = deque()
    in_queue: set[str] = set()
    for trig in spec.triggers:
        if trig.action in nodes:
            start = nodes[trig.action]
            if int(start.sec_level) > int(in_sec[start.id]):
                in_sec[start.id] = start.sec_level
            # External triggers always arrive UNTRUSTED until a validation/attestation stage runs
            in_integ[start.id] = IntegrityLevel.UNTRUSTED
            if start.id not in in_queue:
                in_queue.add(start.id)
                q.append(start.id)

    iters = 0
    max_iters = max(64, len(nodes) * len(nodes) * 8)
    while q and iters < max_iters:
        iters += 1
        cur_id = q.popleft()
        in_queue.discard(cur_id)
        cur = nodes[cur_id]

        eff_in = SecLevel(max(int(in_sec[cur_id]), int(in_pc[cur_id])))
        dec_to = _can_propagate_declassify(cur)
        highest_local = SecLevel(max(int(eff_in), int(cur.sec_level)))
        if (
            dec_to is not None
            and cur.declassify is not None
            and int(highest_local) <= int(cur.clearance_level)
            and int(highest_local) <= int(cur.declassify.from_sec)
        ):
            out_sec = dec_to
        else:
            out_sec = _effective_node_output_sec(cur, eff_in)

        next_pc = (
            SecLevel(max(int(in_pc[cur_id]), int(out_sec)))
            if (cur.kind == "branch" or bool(cur.branches))
            else in_pc[cur_id]
        )
        out_integ = cur.out_integrity

        for nxt_id in adj[cur_id]:
            changed = False
            if int(out_sec) > int(in_sec[nxt_id]):
                in_sec[nxt_id] = out_sec
                changed = True
            if int(next_pc) > int(in_pc[nxt_id]):
                in_pc[nxt_id] = next_pc
                changed = True
            if int(out_integ) < int(in_integ[nxt_id]):
                in_integ[nxt_id] = out_integ
                changed = True
            if changed and nxt_id not in in_queue:
                in_queue.add(nxt_id)
                q.append(nxt_id)

    if q:
        diags.append(
            Diagnostic(
                rule_id="ERR_IFC_NON_CONVERGENT",
                severity="error",
                message=(
                    "IFC fixed-point analysis failed to converge within safety iteration bound."
                ),
                line=1,
                fix_hint="Verify workflow graph structure has bounded recursion cycles.",
            )
        )

    effective_labels: dict[str, str] = {}
    for nid, node in nodes.items():
        data_in = in_sec[nid]
        pc_in = in_pc[nid]
        combined = SecLevel(max(int(data_in), int(pc_in)))
        clearance = node.clearance_level

        declassified_to: SecLevel | None = None
        if node.declassify is not None:
            declassified_to = _validate_declassification(node, data_in, pc_in, spec, diags)

        if declassified_to is None:
            if int(data_in) > int(clearance):
                diags.append(
                    Diagnostic(
                        rule_id="ERR_IFC_CLEARANCE_VIOLATION",
                        severity="error",
                        message=(
                            f"Explicit IFC violation at '{nid}': incoming {data_in.name} data "
                            f"exceeds node max_clearance={clearance.name}."
                        ),
                        node_id=nid,
                        line=node.line,
                        fix_hint=(
                            f"Raise '{nid}.max_clearance' to '{data_in.name}' or insert a "
                            "`declassify` gate upstream."
                        ),
                    )
                )
            elif int(pc_in) > int(clearance):
                diags.append(
                    Diagnostic(
                        rule_id="ERR_IFC_IMPLICIT_FLOW",
                        severity="error",
                        message=(
                            f"Implicit IFC flow violation at '{nid}': control-flow branch taint "
                            f"{pc_in.name} exceeds max_clearance={clearance.name}."
                        ),
                        node_id=nid,
                        line=node.line,
                        fix_hint=(
                            "Declassify branch condition predicate before routing to "
                            "lower-clearance sinks."
                        ),
                    )
                )

        out_lvl = (
            declassified_to
            if declassified_to is not None
            else _effective_node_output_sec(node, combined)
        )

        # Always check external sink secrecy against actual post-node output level
        if node.is_external_sink and int(out_lvl) >= int(SecLevel.CONFIDENTIAL):
            diags.append(
                Diagnostic(
                    rule_id="ERR_IFC_EXTERNAL_SINK_LEAK",
                    severity="error",
                    message=(
                        f"External sink '{nid}' emits/receives {out_lvl.name} data "
                        "without upstream declassification."
                    ),
                    node_id=nid,
                    line=node.line,
                    fix_hint=(
                        "Insert an authorized `declassify` gate stripping raw flow/payload fields."
                    ),
                )
            )

        if int(in_integ[nid]) < int(node.min_integrity_in):
            diags.append(
                Diagnostic(
                    rule_id="ERR_INTEGRITY_VIOLATION",
                    severity="error",
                    message=(
                        f"Integrity violation at '{nid}': incoming provenance "
                        f"{in_integ[nid].name} < required "
                        f"integrity_in={node.min_integrity_in.name}."
                    ),
                    node_id=nid,
                    line=node.line,
                    fix_hint=(
                        "Route traffic through a schema validation or attested verifier node first."
                    ),
                )
            )

        effective_labels[nid] = out_lvl.name

    return diags, effective_labels

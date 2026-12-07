"""Anzer-inspired static type checker with Maybe[T] and structural subtyping."""

from __future__ import annotations

import re
from dataclasses import dataclass

from fogguard.workflow.schema import ResolvedEdge, WorkflowNode, WorkflowSpec


@dataclass(frozen=True)
class Diagnostic:
    """Structured static-analysis finding."""

    rule_id: str
    severity: str  # error | warning | note
    message: str
    node_id: str | None = None
    edge: str | None = None
    line: int = 1
    fix_hint: str = ""


@dataclass(frozen=True)
class ParsedType:
    """Parsed DSL type expression."""

    base: str
    inner: ParsedType | None = None

    def format(self) -> str:
        if self.inner is not None:
            return f"{self.base}[{self.inner.format()}]"
        return self.base


_MAYBE_RE = re.compile(r"^Maybe\[(.+)\]$")
_LIST_RE = re.compile(r"^List\[(.+)\]$")
# Strict anchored positive unwrap guards (rejects negation, comments, arbitrary expressions)
_POSITIVE_UNWRAP_RES = (
    re.compile(r"^is_some\(\s*[A-Za-z0-9_.]+\s*\)$"),
    re.compile(r"^unwrap\(\s*[A-Za-z0-9_.]+\s*\)$"),
    re.compile(r"^[A-Za-z0-9_.]+\s*!=\s*(?:null|None)$"),
    re.compile(r"^[A-Za-z0-9_.]+\s+is\s+not\s+None$"),
)

# Subtype parent pointers implementing domain structural hierarchy
_SUPERTYPES: dict[str, tuple[str, ...]] = {
    "Unit": ("Any",),
    "PacketBytes": ("JsonObject", "Any"),
    "FlowRecord": ("JsonObject", "Any"),
    "FeatureVector76": ("FeatureVectorAny", "TensorBatch", "JsonObject", "Any"),
    "FeatureVector46": ("FeatureVectorAny", "TensorBatch", "JsonObject", "Any"),
    "FeatureVectorAny": ("TensorBatch", "JsonObject", "Any"),
    "TensorBatch": ("JsonObject", "Any"),
    "ScoredFlow": ("JsonObject", "Any"),
    "Explanation": ("JsonObject", "Any"),
    "PolicyDecision": ("JsonObject", "Any"),
    "EnforceAction": ("JsonObject", "Any"),
    "AuditReceipt": ("JsonObject", "Any"),
    "DriftStats": ("JsonObject", "Any"),
    "DeclassifiedSummary": ("JsonObject", "Any"),
    "JsonObject": ("Any",),
    "Any": (),
}

_KNOWN_BASE_TYPES = set(_SUPERTYPES.keys())


def parse_type(expr: str) -> ParsedType:
    """Parse type expression such as Maybe[FeatureVector76] or List[ScoredFlow]."""
    raw = expr.strip()
    m = _MAYBE_RE.match(raw)
    if m:
        return ParsedType(base="Maybe", inner=parse_type(m.group(1)))
    lst = _LIST_RE.match(raw)
    if lst:
        return ParsedType(base="List", inner=parse_type(lst.group(1)))
    return ParsedType(base=raw, inner=None)


def _check_known_types(t: ParsedType) -> str | None:
    if t.inner is not None:
        return _check_known_types(t.inner)
    if t.base not in _KNOWN_BASE_TYPES:
        return t.base
    return None


def _is_base_subtype(sub: str, sup: str) -> bool:
    if sub == sup or sup == "Any":
        return True
    if sub not in _SUPERTYPES or sup not in _SUPERTYPES:
        return False
    visited: set[str] = set()
    stack = list(_SUPERTYPES.get(sub, ()))
    while stack:
        cand = stack.pop()
        if cand == sup:
            return True
        if cand not in visited:
            visited.add(cand)
            stack.extend(_SUPERTYPES.get(cand, ()))
    return False


def _contains_maybe(t: ParsedType) -> bool:
    if t.base == "Maybe":
        return True
    return t.inner is not None and _contains_maybe(t.inner)


def _is_parsed_subtype(
    sub: ParsedType, sup: ParsedType, *, allow_unwrap: bool = False
) -> tuple[bool, str]:
    unk = _check_known_types(sub) or _check_known_types(sup)
    if unk is not None:
        return False, f"Unknown domain type '{unk}'"

    if sub.base == "Maybe" and sup.base == "Maybe":
        assert sub.inner and sup.inner
        return _is_parsed_subtype(sub.inner, sup.inner, allow_unwrap=allow_unwrap)
    if sub.base == "Maybe" and sup.base != "Maybe":
        assert sub.inner
        if not allow_unwrap:
            return (
                False,
                f"Unhandled Maybe type: '{sub.format()}' cannot flow into non-nullable "
                f"'{sup.format()}' without a coalesce node or strict is_some(...) guard",
            )
        return _is_parsed_subtype(sub.inner, sup, allow_unwrap=False)
    if sub.base != "Maybe" and sup.base == "Maybe":
        assert sup.inner
        return _is_parsed_subtype(sub, sup.inner, allow_unwrap=False)

    if sub.base == "List" and sup.base == "List":
        assert sub.inner and sup.inner
        return _is_parsed_subtype(sub.inner, sup.inner, allow_unwrap=allow_unwrap)
    if sub.base == "List" and sup.base in {"JsonObject", "Any"}:
        if sub.inner is not None and _contains_maybe(sub.inner) and not allow_unwrap:
            return (
                False,
                f"Unhandled Maybe element inside '{sub.format()}' flowing into '{sup.format()}'",
            )
        return True, "ok"
    if (sub.base == "List") != (sup.base == "List"):
        return False, f"Collection mismatch: '{sub.format()}' not a subtype of '{sup.format()}'"

    if _is_base_subtype(sub.base, sup.base):
        return True, "ok"
    return False, f"Type mismatch: '{sub.format()}' is not a subtype of '{sup.format()}'"


def is_subtype(sub_expr: str, sup_expr: str, *, allow_unwrap: bool = False) -> tuple[bool, str]:
    """Check whether sub_expr <: sup_expr under Anzer Maybe and domain subtyping rules."""
    return _is_parsed_subtype(parse_type(sub_expr), parse_type(sup_expr), allow_unwrap=allow_unwrap)


def _guard_unwraps_maybe(guard: str | None) -> bool:
    if not guard:
        return False
    stripped = guard.strip()
    if "#" in stripped:
        return False
    return any(pat.match(stripped) is not None for pat in _POSITIVE_UNWRAP_RES)


def check_types(spec: WorkflowSpec) -> list[Diagnostic]:
    """Statically type-check all nodes, edges, loops, branches, and recursions."""
    diags: list[Diagnostic] = []
    nodes = spec.node_map()

    for node in spec.nodes:
        for label, expr in (("input_type", node.input_type), ("output_type", node.output_type)):
            parsed = parse_type(expr)
            unk = _check_known_types(parsed)
            if unk is not None:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_UNKNOWN_TYPE",
                        severity="error",
                        message=f"Node '{node.id}' {label}: Unknown domain type '{unk}'",
                        node_id=node.id,
                        line=node.line,
                        fix_hint=f"Use a valid domain type from {sorted(_KNOWN_BASE_TYPES)}.",
                    )
                )

        if node.kind == "coalesce":
            parsed_in = parse_type(node.input_type)
            if parsed_in.base != "Maybe" or parsed_in.inner is None:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_COALESCE_INPUT",
                        severity="error",
                        message=(
                            f"Coalesce node '{node.id}' should accept Maybe[T], "
                            f"got '{node.input_type}'."
                        ),
                        node_id=node.id,
                        line=node.line,
                        fix_hint="Change input_type to Maybe[<InnerType>].",
                    )
                )
            else:
                ok, reason = _is_parsed_subtype(
                    parsed_in.inner, parse_type(node.output_type), allow_unwrap=False
                )
                if not ok:
                    diags.append(
                        Diagnostic(
                            rule_id="ERR_TYPE_MISMATCH",
                            severity="error",
                            message=f"Coalesce node '{node.id}' unwrap error: {reason}",
                            node_id=node.id,
                            line=node.line,
                            fix_hint=(
                                "Align coalesce output_type with the inner type of input_type."
                            ),
                        )
                    )
            if node.unwrap_default is None:
                diags.append(
                    Diagnostic(
                        rule_id="ERR_COALESCE_DEFAULT",
                        severity="error",
                        message=(
                            f"Coalesce node '{node.id}' lacks a non-null `unwrap_default` value."
                        ),
                        node_id=node.id,
                        line=node.line,
                        fix_hint="Provide an explicit fallback `unwrap_default` on coalesce nodes.",
                    )
                )

        if node.kind == "for_each":
            pin = parse_type(node.input_type)
            pout = parse_type(node.output_type)
            if pin.base != "List":
                diags.append(
                    Diagnostic(
                        rule_id="ERR_TYPE_MISMATCH",
                        severity="error",
                        message=(
                            f"for_each node '{node.id}' requires List[T] input, "
                            f"got '{node.input_type}'."
                        ),
                        node_id=node.id,
                        line=node.line,
                        fix_hint="Provide a List[...] collection type to for_each.",
                    )
                )
            if pout.base != "List":
                diags.append(
                    Diagnostic(
                        rule_id="ERR_TYPE_MISMATCH",
                        severity="error",
                        message=(
                            f"for_each node '{node.id}' must output List[U], "
                            f"got '{node.output_type}'."
                        ),
                        node_id=node.id,
                        line=node.line,
                        fix_hint="Declare a List[...] output_type on for_each nodes.",
                    )
                )

        if node.kind == "recurse" and node.recursion and node.recursion.target_node:
            tgt = nodes.get(node.recursion.target_node)
            if tgt is not None:
                # Never unconditionally unwrap Maybe on recursive calls
                ok, reason = is_subtype(node.output_type, tgt.input_type, allow_unwrap=False)
                if not ok:
                    rule = (
                        "ERR_MAYBE_UNHANDLED"
                        if "Unhandled Maybe" in reason
                        else "ERR_TYPE_MISMATCH"
                    )
                    diags.append(
                        Diagnostic(
                            rule_id=rule,
                            severity="error",
                            message=f"Recursion '{node.id}' -> '{tgt.id}': {reason}",
                            node_id=node.id,
                            line=node.line,
                            fix_hint=(
                                "Ensure recursive step output_type is a non-nullable subtype of "
                                "target input_type."
                            ),
                        )
                    )

    for edge in spec.resolved_edges():
        src = nodes.get(edge.source)
        dst = nodes.get(edge.target)
        if src is not None and dst is not None:
            _check_edge_type(src, dst, edge, diags)

    return diags


def _check_edge_type(
    src: WorkflowNode,
    dst: WorkflowNode,
    edge: ResolvedEdge,
    diags: list[Diagnostic],
) -> None:
    allow_unwrap = edge.unwraps_maybe or _guard_unwraps_maybe(edge.guard)

    src_out = src.output_type
    if src.kind == "for_each":
        p_out = parse_type(src.output_type)
        if p_out.base == "List" and p_out.inner is not None:
            src_out = p_out.inner.format()

    ok, reason = is_subtype(src_out, dst.input_type, allow_unwrap=allow_unwrap)
    if not ok:
        rule = "ERR_MAYBE_UNHANDLED" if "Unhandled Maybe" in reason else "ERR_TYPE_MISMATCH"
        hint = (
            "Insert a coalesce node or add an anchored positive guard "
            "(`is_some(output)` / `output != null` / `unwraps_maybe: true`)."
            if rule == "ERR_MAYBE_UNHANDLED"
            else (
                f"Align '{src.id}.output_type' ({src.output_type}) with "
                f"'{dst.id}.input_type' ({dst.input_type})."
            )
        )
        diags.append(
            Diagnostic(
                rule_id=rule,
                severity="error",
                message=f"Edge {src.id} -> {dst.id}: {reason}",
                node_id=dst.id,
                edge=f"{src.id}->{dst.id}",
                line=edge.line,
                fix_hint=hint,
            )
        )

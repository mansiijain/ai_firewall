"""Safe AST-based predicate evaluator for Triggerflow ECA conditions and branch guards."""

from __future__ import annotations

import ast
import operator
from typing import Any

_BOOL_OPS: dict[type[ast.boolop], Any] = {
    ast.And: all,
    ast.Or: any,
}

_CMP_OPS: dict[type[ast.cmpop], Any] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}

_BIN_OPS: dict[type[ast.operator], Any] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
}

_SAFE_FUNCS: dict[str, Any] = {
    "is_some": lambda x: x is not None and not (isinstance(x, dict) and x.get("_is_none", False)),
    "len": len,
    "abs": abs,
    "min": min,
    "max": max,
}


class UnsafeExpressionError(ValueError):
    """Raised when a workflow predicate contains disallowed AST constructs."""


def _eval_node(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        ident = node.id
        if ident == "true":
            return True
        if ident == "false":
            return False
        if ident == "null":
            return None
        if ident in env:
            return env[ident]
        ev = env.get("event")
        if isinstance(ev, dict) and ident in ev:
            return ev[ident]
        raise UnsafeExpressionError(f"Unknown identifier in predicate: {ident!r}")
    if isinstance(node, ast.Attribute):
        if node.attr.startswith("_"):
            raise UnsafeExpressionError(f"Private attribute access forbidden: {node.attr!r}")
        base = _eval_node(node.value, env)
        if isinstance(base, dict):
            return base.get(node.attr)
        raise UnsafeExpressionError(
            f"Attribute lookup '{node.attr}' requires dict, got {type(base).__name__}"
        )
    if isinstance(node, ast.Subscript):
        base = _eval_node(node.value, env)
        idx = _eval_node(node.slice, env)
        if isinstance(base, (dict, list, tuple)):
            return base[idx] if not isinstance(base, dict) else base.get(idx)
        raise UnsafeExpressionError("Subscript only permitted on dict/list/tuple")
    if isinstance(node, ast.List):
        return [_eval_node(el, env) for el in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(el, env) for el in node.elts)
    if isinstance(node, ast.UnaryOp):
        val = _eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not bool(val)
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.UAdd):
            return +val
        raise UnsafeExpressionError(f"Unsupported unary op: {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        vals = [_eval_node(v, env) for v in node.values]
        if isinstance(node.op, ast.And):
            return all(bool(v) for v in vals)
        if isinstance(node.op, ast.Or):
            return any(bool(v) for v in vals)
        raise UnsafeExpressionError(f"Unsupported bool op: {type(node.op).__name__}")
    if isinstance(node, ast.BinOp):
        op_fn = _BIN_OPS.get(type(node.op))
        if op_fn is None:
            raise UnsafeExpressionError(f"Unsupported binary op: {type(node.op).__name__}")
        return op_fn(_eval_node(node.left, env), _eval_node(node.right, env))
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        for op_node, comp_node in zip(node.ops, node.comparators, strict=True):
            op_fn = _CMP_OPS.get(type(op_node))
            if op_fn is None:
                raise UnsafeExpressionError(f"Unsupported comparison: {type(op_node).__name__}")
            right = _eval_node(comp_node, env)
            if not op_fn(left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS and not node.keywords:
            args = [_eval_node(a, env) for a in node.args]
            return _SAFE_FUNCS[node.func.id](*args)
        raise UnsafeExpressionError("Arbitrary function calls are disallowed in predicates")
    raise UnsafeExpressionError(f"Disallowed AST node: {type(node).__name__}")


def safe_eval_expr(
    expr: str, *, event: dict[str, Any], context: dict[str, Any] | None = None
) -> Any:
    """Safely evaluate an ECA condition or branch guard without Python eval()."""
    if not expr or not expr.strip():
        return True
    if len(expr) > 512:
        raise UnsafeExpressionError("Predicate expression exceeds 512 chars")
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as exc:
        raise UnsafeExpressionError(f"Malformed predicate {expr!r}: {exc}") from exc
    env: dict[str, Any] = {
        "event": event,
        "output": event,
        "context": context or {},
    }
    return _eval_node(tree, env)

"""Line-aware, size-bounded YAML SafeLoader parser for fogguard-workflow/v1."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from fogguard.workflow.schema import WorkflowSpec

MAX_WORKFLOW_YAML_BYTES = 1_048_576  # 1 MiB DoS guard


class _LineSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader preserving source line numbers and rejecting duplicate keys."""


def _construct_mapping_strict(loader: _LineSafeLoader, node: yaml.MappingNode) -> dict[str, Any]:
    seen_keys: set[str] = set()
    result: dict[str, Any] = {"__yaml_line__": node.start_mark.line + 1}
    for key_node, val_node in node.value:
        key = str(loader.construct_object(key_node, deep=True))
        if key == "__yaml_line__":
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "reserved internal key '__yaml_line__' is disallowed",
                key_node.start_mark,
            )
        if key in seen_keys:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate mapping key: {key!r}",
                key_node.start_mark,
            )
        seen_keys.add(key)
        result[key] = loader.construct_object(val_node, deep=True)
    return result


_LineSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_strict
)


def _strip_and_apply_lines(obj: Any, path: tuple[str, ...] = ()) -> Any:
    if isinstance(obj, list):
        return [_strip_and_apply_lines(item, path) for item in obj]
    if isinstance(obj, dict):
        line = obj.get("__yaml_line__")
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "__yaml_line__":
                continue
            cleaned[k] = _strip_and_apply_lines(v, (*path, k))
        # Apply `line` strictly at top-level workflow sequence items (`nodes`, `edges`, `triggers`)
        if line is not None and path in (("nodes",), ("edges",), ("triggers",)):
            cleaned["line"] = line
        return cleaned
    return obj


def parse_workflow_yaml(text: str) -> WorkflowSpec:
    """Parse YAML text into a validated WorkflowSpec with line numbers preserved."""
    if len(text.encode("utf-8")) > MAX_WORKFLOW_YAML_BYTES:
        raise ValueError(
            f"Workflow YAML exceeds maximum allowed size ({MAX_WORKFLOW_YAML_BYTES} bytes)."
        )
    loader = _LineSafeLoader(text)
    try:
        raw = loader.get_single_data()
    finally:
        loader.dispose()
    if not isinstance(raw, dict):
        raise ValueError("Workflow YAML must decode to a top-level mapping.")
    cleaned = _strip_and_apply_lines(raw)
    return WorkflowSpec.model_validate(cleaned)


def load_workflow(path: Path | str) -> WorkflowSpec:
    """Load a fogguard-workflow/v1 YAML file from disk."""
    p = Path(path)
    return parse_workflow_yaml(p.read_text(encoding="utf-8"))

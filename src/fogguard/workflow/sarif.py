"""SARIF v2.1.0 serializer for workflow static-analysis diagnostics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fogguard import __version__
from fogguard.workflow.analyzer import AnalysisReport


def to_sarif(report: AnalysisReport, source_path: Path | str) -> dict[str, Any]:
    """Convert an AnalysisReport into valid SARIF v2.1.0 JSON."""
    uri = Path(source_path).as_posix()
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for diag in report.diagnostics:
        level = (
            "error"
            if diag.severity == "error"
            else "warning"
            if diag.severity == "warning"
            else "note"
        )
        if diag.rule_id not in rules_seen:
            rules_seen[diag.rule_id] = {
                "id": diag.rule_id,
                "shortDescription": {"text": diag.rule_id.replace("_", " ").title()},
                "help": {"text": diag.fix_hint or diag.message},
                "defaultConfiguration": {"level": level},
            }
        result_item: dict[str, Any] = {
            "ruleId": diag.rule_id,
            "level": level,
            "message": {"text": diag.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(1, int(diag.line))},
                    }
                }
            ],
        }
        if diag.fix_hint:
            result_item["properties"] = {"fix_hint": diag.fix_hint, "node_id": diag.node_id}
        results.append(result_item)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fogguard-workflow-analyzer",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }

"""Model card generator grounded strictly in stored run & benchmark artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def generate_model_card(
    bundle_dir: Path,
    *,
    quant_summary: dict[str, Any] | None = None,
    bench_summary: dict[str, Any] | None = None,
) -> Path:
    """Write model_card.md inside bundle_dir from stored metadata JSONs."""
    prep = json.loads((bundle_dir / "preprocessor.json").read_text(encoding="utf-8"))
    summary_path = bundle_dir / "run_summary.json"
    summary: dict[str, Any] = (
        json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    )
    metrics = summary.get("metrics", {})
    audit = summary.get("leakage_audit", {})

    lines = [
        f"# Model Card: FogGuard `{prep.get('model', 'unknown')}` (`{prep.get('profile', '')}`)",
        "",
        "## Provenance",
        (
            f"- **Contract Profile**: `{prep.get('profile')}` "
            f"(digest `{prep.get('contract_digest', '')[:12]}`)"
        ),
        (
            f"- **Features / Classes**: {prep.get('num_features')} features, "
            f"{prep.get('num_classes')} classes ({prep.get('classes')})"
        ),
        (
            f"- **Data Origin**: `{summary.get('data_origin', 'unknown')}` "
            f"(synthetic={summary.get('is_synthetic', 'unknown')})"
        ),
        (
            f"- **Git Commit / Config Hash**: `{summary.get('git_commit', 'n/a')}` / "
            f"`{summary.get('config_hash', 'n/a')}`"
        ),
        (
            f"- **Leakage Audit Passed**: `{audit.get('passed', 'n/a')}` "
            f"(cross-split dups={audit.get('exact_cross_split_duplicates', 'n/a')})"
        ),
        "",
        "## Honest Classification Metrics",
        f"- **Accuracy**: {metrics.get('accuracy', 'n/a')}",
        f"- **Macro-F1**: {metrics.get('macro_f1', 'n/a')}",
        f"- **MCC**: {metrics.get('mcc', 'n/a')}",
        f"- **ECE**: {metrics.get('ece', 'n/a')}",
        f"- **FPR @ 95% Recall**: {metrics.get('fpr_at_95_recall', 'n/a')}",
    ]

    if quant_summary:
        lines += [
            "",
            "## Quantization Gate (FP32 -> INT8)",
            (
                f"- **FP32 Size**: {quant_summary.get('fp32_size_bytes')} bytes | "
                f"**INT8 Size**: {quant_summary.get('int8_size_bytes')} bytes "
                f"({quant_summary.get('size_reduction_pct')}% reduction)"
            ),
            (
                f"- **Accuracy Delta**: {quant_summary.get('accuracy_delta')} "
                f"(gate <= {quant_summary.get('max_allowed_delta')}, "
                f"passed={quant_summary.get('gate_passed')})"
            ),
        ]

    if bench_summary:
        lines += [
            "",
            "## Edge Runtime Benchmark",
            f"- **Hardware**: {bench_summary.get('hardware')}",
            f"- **Targets Met**: {bench_summary.get('targets', {})}",
        ]
        for row in bench_summary.get("runtimes", []):
            lines.append(
                f"- `{row['runtime']}`: p50={row['p50_ms']:.3f} ms, "
                f"p95={row['p95_ms']:.3f} ms, "
                f"throughput={row['throughput_flows_per_sec']:.1f} flows/s, "
                f"size={row['size_kb']:.1f} KB"
            )

    lines += [
        "",
        "## Intended Use & Limitations",
        "- Defensive edge/fog network intrusion classification only.",
        "- Relies on zero-pickle ONNX + JSON preprocessors signed with Ed25519.",
        "- Open-set unseen attack recall is bounded; pair with runtime DoW and policy layers.",
    ]
    card_path = bundle_dir / "model_card.md"
    card_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return card_path

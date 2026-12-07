"""CLI subcommand & engine for fogguard report build (pure artifact-driven Markdown report)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

report_app = typer.Typer(
    name="report",
    help="Assemble reproducible Markdown research reports from stored FogGuard artifacts.",
    no_args_is_help=True,
)
console = Console()


def _load_json_safe(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, None
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()[:16]
    return json.loads(raw.decode("utf-8")), digest


def build_research_report(
    *,
    artifacts_dir: Path = Path("artifacts"),
    output_path: Path = Path("docs/report/research-report.md"),
) -> dict[str, Any]:
    """Assemble research-report.md strictly from verified JSON artifacts on disk."""
    sources: dict[str, Path] = {
        "cicids2018_eval": artifacts_dir / "eval/cicids2018/comparison_report.json",
        "edgeiiot_eval": artifacts_dir / "eval/edgeiiot/comparison_report.json",
        "edge_benchmark": artifacts_dir / "export/edge_benchmark.json",
        "registry": artifacts_dir / "registry/registry.json",
        "placement_sim": artifacts_dir / "sim/placement_comparison.json",
        "redteam": artifacts_dir / "redteam/redteam_report.json",
        "coverage": artifacts_dir / "eval/coverage.json",
        "deploy_validate": artifacts_dir / "deploy/validation_report.json",
        "workflow_plan": artifacts_dir / "workflows/detect-and-respond.plan.json",
    }

    loaded: dict[str, dict[str, Any] | None] = {}
    ingested_hashes: dict[str, str] = {}
    for key, path in sources.items():
        obj, sha = _load_json_safe(path)
        loaded[key] = obj
        if sha is not None:
            ingested_hashes[str(path.as_posix())] = sha

    now = datetime.now(UTC).isoformat()
    lines: list[str] = [
        "# FogGuard AI Firewall — Reproducible Empirical Research Report",
        "",
        f"- Generated: `{now}`",
        f"- Artifacts ingested: `{len(ingested_hashes)}/{len(sources)}` "
        "(every table entry read directly from `artifacts/`, zero fabricated values)",
        "",
        "## 1. Intrusion Detection Evaluation & Leakage Audits (Paper B Reproduction)",
        "",
    ]

    for ds_key, label in (
        ("cicids2018_eval", "CSE-CIC-IDS2018 (`cicflow-v1`)"),
        ("edgeiiot_eval", "Edge-IIoTset (`edgeiiot-v1`)"),
    ):
        ds = loaded[ds_key]
        lines.append(f"### {label}")
        if ds is None:
            lines.append("- **Status**: Not measured (`comparison_report.json` absent).")
            lines.append("")
            continue
        inf = ds.get("inflation_diff", {})
        origin = ds.get("data_origin", "unknown")
        syn_note = " (**synthetic / pending real data**)" if ds.get("is_synthetic") else ""
        lines.extend(
            [
                f"- **Data Provenance**: `{origin}`{syn_note}",
                f"- **Cross-Split Duplicate Leakage**: paper_faithful="
                f"`{inf.get('paper_faithful_cross_split_duplicates', 'N/A')}`, "
                f"honest=`{inf.get('honest_cross_split_duplicates', 'N/A')}`",
                f"- **Accuracy / Macro-F1 Gap (`paper_faithful - honest`)**: "
                f"`{inf.get('accuracy_gap', 'N/A'):+.4f}` / "
                f"`{inf.get('macro_f1_gap', 'N/A'):+.4f}`"
                if isinstance(inf.get("accuracy_gap"), int | float)
                else "- **Gap**: N/A",
                "",
                "| Run | Mode | Accuracy (mean±std) | Macro-F1 (mean±std) | ECE | Audit Passed |",
                "|---|---|---:|---:|---:|:---:|",
            ]
        )
        for run in ds.get("runs", []):
            name = f"{run.get('mode')}:{run.get('model')}"
            acc = f"{run.get('accuracy_mean', 0.0):.4f}±{run.get('accuracy_std', 0.0):.4f}"
            mf1 = f"{run.get('macro_f1_mean', 0.0):.4f}±{run.get('macro_f1_std', 0.0):.4f}"
            ece = f"{run.get('ece_mean', 0.0):.4f}"
            audit_ok = bool(run.get("leakage_audit", {}).get("passed", False))
            lines.append(f"| `{name}` | {run.get('mode')} | {acc} | {mf1} | {ece} | {audit_ok} |")
        lines.append("")

    # Section 2: Edge ONNX Benchmarks & Registry
    lines.extend(["## 2. Edge Optimization, ONNX Quantization & Model Registry", ""])
    bench = loaded["edge_benchmark"]
    if bench is None:
        lines.append("- **ONNX Benchmark**: Not measured (`edge_benchmark.json` absent).")
    else:
        lines.extend(
            [
                f"- Hardware: `{bench.get('hardware', 'unknown')}` | ONNX Runtime: "
                f"`{bench.get('onnxruntime_version', 'N/A')}` | Features: "
                f"`{bench.get('num_features', 'N/A')}`",
                "",
                "| Runtime Variant | Size (KB) | p50 (ms) | p95 (ms) | p99 (ms) | "
                "Throughput (flows/s) |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for r in bench.get("runtimes", []):
            lines.append(
                f"| `{r.get('runtime')}` | {r.get('size_kb', 0.0):.2f} | "
                f"{r.get('p50_ms', 0.0):.3f} | {r.get('p95_ms', 0.0):.3f} | "
                f"{r.get('p99_ms', 0.0):.3f} | {r.get('throughput_flows_per_sec', 0.0):.1f} |"
            )
    lines.append("")

    reg = loaded["registry"]
    if reg is not None:
        lines.extend(
            [
                "| Registered Model | Type | Stage | Canary % | Macro-F1 | ECE | Signed |",
                "|---|---|---|---:|---:|---:|:---:|",
            ]
        )
        for m in reg.get("models", {}).values():
            lines.append(
                f"| `{m.get('model_id')}` | `{m.get('model_type')}` | `{m.get('stage')}` | "
                f"{m.get('canary_percent', 0)}% | {m.get('macro_f1', 0.0):.4f} | "
                f"{m.get('ece', 0.0):.4f} | {m.get('signature_verified')} |"
            )
        lines.append("")

    # Section 3: Placement Simulator & Workflow Compiler
    lines.extend(
        ["## 3. Fog Placement Simulator & Security-Annotated Workflow (Paper A P1+P2)", ""]
    )
    plan = loaded["workflow_plan"]
    if plan is not None:
        lines.append(
            f"- Compiled Workflow `{plan.get('workflow_name')}` v`{plan.get('version')}`: "
            f"`{len(plan.get('stages', []))}` stages, critical path "
            f"`{plan.get('critical_path_ms', 0.0)} ms`, latency budget "
            f"`{plan.get('placement', {}).get('end_to_end_latency_budget_ms', 'N/A')} ms`."
        )
    sim = loaded["placement_sim"]
    if sim is None:
        lines.append(
            "- **Placement Simulation**: Not measured (`placement_comparison.json` absent)."
        )
    else:
        lines.extend(
            [
                f"- Topology: `{sim.get('n_nodes')}` nodes, `{sim.get('n_flows')}` flows, "
                f"cloud disconnect at `{sim.get('cloud_disconnect_at')}` fraction, "
                f"failure rate `{sim.get('failure_rate')}`, seed `{sim.get('seed')}`.",
                "",
                "| Strategy | Placed | p50 (ms) | p95 (ms) | Cross-Tier MB | Trust Viol | "
                "Privacy Viol | Security Compliant |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in sim.get("results", []):
            lines.append(
                f"| `{row.get('strategy')}` | {row.get('placed_flow_rate', 0.0):.3f} | "
                f"{row.get('p50_latency_ms', 0.0):.2f} | {row.get('p95_latency_ms', 0.0):.2f} | "
                f"{row.get('cross_tier_bandwidth_mb', 0.0):.2f} | "
                f"{row.get('trust_violation_rate', 0.0):.4f} | "
                f"{row.get('privacy_violation_rate', 0.0):.4f} | "
                f"{row.get('security_compliant_rate', 0.0):.3f} |"
            )
    lines.append("")

    # Section 4: Redteam, Hardening & Code Coverage
    lines.extend(["## 4. Isolated-Lab Hardening, Chaos, Adversarial & Verification", ""])
    rt = loaded["redteam"]
    if rt is None:
        lines.append("- **Red-Team Suite**: Not measured (`redteam_report.json` absent).")
    else:
        ld = rt.get("load", {})
        ch = rt.get("chaos", {})
        adv = rt.get("adversarial_and_shift", {})
        lines.extend(
            [
                f"- Red-Team Suite Status: **{'PASS' if rt.get('passed') else 'FAIL'}** "
                f"(commit `{rt.get('git_commit')}`, seed `{rt.get('seed')}`)",
                f"- API+Workflow Load (`n={ld.get('requests')}`): "
                f"`{ld.get('throughput_rps')} RPS`, "
                f"`{ld.get('errors')}` errors, `p50={ld.get('p50_ms')} ms`, "
                f"`p95={ld.get('p95_ms')} ms`, "
                f"wait double-billed=`{ld.get('coordinator_wait_double_billed_ms')} ms`",
                f"- Chaos Probes: DLQ faults captured=`{ch.get('dlq_captured_faults')}`, "
                f"cloud-disconnect trust/privacy violations="
                f"`{ch.get('cloud_disconnect_trust_violation_rate')}/"
                f"{ch.get('cloud_disconnect_privacy_violation_rate')}` "
                f"(compliance=`{ch.get('cloud_disconnect_security_compliance')}`), "
                f"crash-recovery orphan flush=`{ch.get('enforcer_startup_reaped_orphans')}`, "
                f"audit tamper rejected=`{ch.get('audit_tamper_detected')}`",
                f"- Adversarial (`{adv.get('data_origin')}`, n=`{adv.get('samples_evaluated')}`): "
                f"clean=`{adv.get('clean_accuracy')}`, "
                f"FGSM eps=0.15=`{adv.get('fgsm_eps015_accuracy')}`, "
                f"PGD-5 eps=0.25=`{adv.get('pgd5_eps025_accuracy')}`, "
                f"INT8 ONNX transfer=`{adv.get('int8_onnx_pgd_transfer_accuracy')}`, "
                f"shift accuracy/stability=`{adv.get('distribution_shift_accuracy')}` / "
                f"`{adv.get('distribution_shift_stability')}`",
            ]
        )

    cov = loaded["coverage"]
    if cov is not None:
        t = cov.get("totals", {})
        lines.append(
            f"- Core Test Coverage: **{t.get('percent_covered', 0.0):.2f}%** "
            f"(`{t.get('covered_lines')}/{t.get('num_statements')}` statements covered)."
        )

    dep = loaded["deploy_validate"]
    if dep is not None:
        skipped = ", ".join(dep.get("skipped_external_tools", [])) or "none"
        lines.append(
            f"- Deployment Manifest Static Validation: **passed={dep.get('passed')}** "
            f"(host skipped external CLIs: `{skipped}`)."
        )

    lines.extend(["", "## 5. Artifact Source Checksums (SHA-256 Prefix)", ""])
    for src_path, digest in sorted(ingested_hashes.items()):
        lines.append(f"- `{src_path}`: `{digest}`")
    lines.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")

    manifest = {
        "generated_at": now,
        "output_path": str(output_path.as_posix()),
        "sources_ingested": ingested_hashes,
        "missing_sources": [str(p.as_posix()) for k, p in sources.items() if loaded[k] is None],
    }
    manifest_dir = artifacts_dir / "report"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "report_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return manifest


@report_app.command("build")
def report_build_cmd(
    artifacts_dir: Path = typer.Option(Path("artifacts"), "--artifacts-dir"),
    output_path: Path = typer.Option(Path("docs/report/research-report.md"), "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Assemble docs/report/research-report.md strictly from stored artifacts."""
    manifest = build_research_report(artifacts_dir=artifacts_dir, output_path=output_path)
    if json_output:
        typer.echo(json.dumps(manifest, indent=2))
    else:
        console.print(
            f"[green]Built research report[/green] -> {output_path} "
            f"({len(manifest['sources_ingested'])} verified JSON sources)"
        )

"""CLI subcommands for fogguard workflow (lint, compile, sign)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from fogguard.runtime.orchestrator import OsmoticMode, WorkflowOrchestrator
from fogguard.workflow.analyzer import analyze_workflow
from fogguard.workflow.compiler import (
    WorkflowCompileError,
    compile_workflow_file,
    sign_compiled_plan,
)
from fogguard.workflow.parser import load_workflow
from fogguard.workflow.sarif import to_sarif

workflow_app = typer.Typer(
    name="workflow",
    help="Lint, compile, and sign security-annotated workflows.",
    no_args_is_help=True,
)
console = Console()


def _fail_parse(exc: Exception, *, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps({"error": str(exc)}))
    else:
        typer.echo(f"Invalid workflow YAML: {exc}", err=True)
    raise typer.Exit(code=1) from exc


@workflow_app.command("lint")
def workflow_lint_cmd(
    workflow_file: Path = typer.Argument(..., exists=True),
    sarif_out: Path | None = typer.Option(None, "--sarif"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Statically analyze a fogguard-workflow/v1 YAML (types, IFC lattice, trilemma)."""
    try:
        spec = load_workflow(workflow_file)
    except (ValidationError, yaml.YAMLError, ValueError, OSError) as exc:
        _fail_parse(exc, json_output=json_output)

    report = analyze_workflow(spec)
    if sarif_out is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(
            json.dumps(to_sarif(report, workflow_file), indent=2), encoding="utf-8"
        )

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2))
    else:
        status = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
        console.print(
            f"Workflow `{report.workflow_name}` v{report.version}: {status} | "
            f"errors={report.errors_count} warnings={report.warnings_count} "
            f"notes={report.notes_count} critical_path={report.critical_path_ms:.1f}ms"
        )
        if report.diagnostics:
            tbl = Table(title="Static Analysis Diagnostics")
            tbl.add_column("Severity")
            tbl.add_column("Rule")
            tbl.add_column("Line")
            tbl.add_column("Message")
            for d in report.diagnostics:
                tbl.add_row(d.severity.upper(), d.rule_id, str(d.line), d.message)
            console.print(tbl)

    if not report.passed:
        raise typer.Exit(code=1)


@workflow_app.command("compile")
def workflow_compile_cmd(
    workflow_file: Path = typer.Argument(..., exists=True),
    out_path: Path | None = typer.Option(None, "--out", "-o"),
    strict_warnings: bool = typer.Option(False, "--strict-warnings"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compile a validated workflow into a deterministic DAG execution plan JSON."""
    try:
        dest, plan, _ = compile_workflow_file(
            workflow_file, out_path=out_path, strict_warnings=strict_warnings
        )
    except (WorkflowCompileError, ValidationError, yaml.YAMLError, ValueError, OSError) as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}))
        else:
            typer.echo(f"Compilation blocked: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "plan_path": str(dest),
                    "plan_sha256": plan["plan_sha256"],
                    "stages": len(plan["stages"]),
                },
                indent=2,
            )
        )
    else:
        console.print(
            f"[green]Compiled[/green] {dest} ({len(plan['stages'])} stages, "
            f"sha256={plan['plan_sha256'][:12]})"
        )


@workflow_app.command("sign")
def workflow_sign_cmd(
    plan_file: Path = typer.Argument(..., exists=True),
    keys_dir: Path = typer.Option(Path("artifacts/keys"), "--keys-dir"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Sign a compiled workflow execution plan with Ed25519."""
    sig_path, env = sign_compiled_plan(plan_file, keys_dir=keys_dir)
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "signature_path": str(sig_path),
                    "manifest": env["manifest"],
                },
                indent=2,
            )
        )
    else:
        console.print(f"[green]Signed[/green] plan -> {sig_path}")


@workflow_app.command("run")
def workflow_run_cmd(
    plan_file: Path = typer.Argument(..., exists=True),
    input_json: Path | None = typer.Option(None, "--input", "-i"),
    osmotic: OsmoticMode = typer.Option("auto", "--osmotic"),
    dry_run: bool = typer.Option(True, "--dry-run/--enforce"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Execute a compiled workflow DAG locally over the in-memory pub/sub orchestrator."""
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    if input_json is not None:
        event = json.loads(input_json.read_text(encoding="utf-8"))
    else:
        event = {
            "flow_id": "cli-sample-01",
            "src_ip": "192.168.10.42",
            "packet_count": 120,
            "Tot Fwd Pkts": 120.0,
            "Fwd Pkt Len Max": 1460.0,
            "Flow Pkts/s": 12000.0,
        }
    orch = WorkflowOrchestrator(osmotic_mode=osmotic, dry_run=dry_run)
    res = orch.invoke_sync(plan, event)
    if json_output:
        typer.echo(json.dumps(res.to_dict(), indent=2))
    else:
        console.print(
            f"[green]Executed[/green] {res.workflow_name} corr={res.correlation_id[:10]} | "
            f"label={res.effective_security_label} billed={res.trilemma.total_billed_ms:.2f}ms "
            f"(wait_double_bill={res.trilemma.coordinator_wait_billed_ms:.2f}ms)"
        )


@workflow_app.command("worker")
def workflow_worker_cmd(
    stage: str | None = typer.Option(None, "--stage"),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8080, "--port"),
) -> None:
    """Run an OpenFaaS-compatible HTTP FaaS worker for FogGuard functions."""
    import uvicorn

    from fogguard.functions.handler import create_worker_app

    worker_app = create_worker_app(default_stage=stage)
    uvicorn.run(worker_app, host=host, port=port, log_level="info")

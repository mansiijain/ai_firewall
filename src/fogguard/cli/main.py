"""FogGuard AI Firewall command-line interface."""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from fogguard import __version__
from fogguard.cli.audit_cmd import audit_app
from fogguard.cli.data_cmd import data_app
from fogguard.cli.deploy_cmd import deploy_app
from fogguard.cli.enforce_cmd import enforcement_app
from fogguard.cli.eval_cmd import eval_app
from fogguard.cli.export_cmd import export_app
from fogguard.cli.model_cmd import model_app
from fogguard.cli.policy_cmd import policy_app
from fogguard.cli.redteam_cmd import redteam_app
from fogguard.cli.sim_cmd import sim_app
from fogguard.cli.train_cmd import train_app
from fogguard.cli.workflow_cmd import workflow_app

app = typer.Typer(
    name="fogguard",
    help="FogGuard AI Firewall — secure, serverless-orchestrated Fog IDS & IPS.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@dataclass(frozen=True)
class CheckItem:
    """Single readiness probe result."""

    name: str
    category: str
    status: str  # ok | warn | fail
    detail: str
    required: bool = True


def _check_module(module_name: str, *, required: bool = True) -> CheckItem:
    spec = importlib.util.find_spec(module_name)
    if spec is not None:
        return CheckItem(
            name=module_name,
            category="python-package",
            status="ok",
            detail="installed",
            required=required,
        )
    return CheckItem(
        name=module_name,
        category="python-package",
        status="fail" if required else "warn",
        detail="missing",
        required=required,
    )


def _check_binary(binary: str, *, required: bool = False) -> CheckItem:
    path = shutil.which(binary)
    if path:
        return CheckItem(
            name=binary,
            category="system-tool",
            status="ok",
            detail=path,
            required=required,
        )
    return CheckItem(
        name=binary,
        category="system-tool",
        status="fail" if required else "warn",
        detail="not on PATH",
        required=required,
    )


def collect_doctor_report(repo_root: Path | None = None) -> dict[str, Any]:
    """Inspect Python runtime, packages, directories, and external tools."""
    root = repo_root or Path.cwd()
    checks: list[CheckItem] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        CheckItem(
            name="python>=3.11",
            category="runtime",
            status="ok" if py_ok else "fail",
            detail=f"{platform.python_version()} ({platform.machine()})",
            required=True,
        )
    )

    for pkg in (
        "typer",
        "pydantic",
        "fastapi",
        "torch",
        "numpy",
        "pandas",
        "sklearn",
        "onnx",
        "onnxruntime",
        "wasmtime",
        "cryptography",
        "prometheus_client",
        "yaml",
    ):
        checks.append(_check_module(pkg, required=True))

    for opt_pkg in ("lightgbm", "imblearn", "mlflow", "optuna", "nats", "mcp"):
        checks.append(_check_module(opt_pkg, required=False))

    for tool in ("git", "uv"):
        checks.append(_check_binary(tool, required=True))

    opt_tools = ("docker", "kubectl", "helm", "k3d", "tshark", "cosign", "trivy", "syft", "node")
    for opt_tool in opt_tools:
        checks.append(_check_binary(opt_tool, required=False))

    for rel in ("src/fogguard", "legacy/artifacts", "docs/adr", "tests"):
        exists = (root / rel).exists()
        checks.append(
            CheckItem(
                name=rel,
                category="workspace",
                status="ok" if exists else "fail",
                detail="present" if exists else "missing",
                required=True,
            )
        )

    required_failures = [c for c in checks if c.required and c.status == "fail"]
    warnings = [c for c in checks if c.status == "warn"]
    return {
        "version": __version__,
        "platform": platform.platform(),
        "cwd": os.fspath(root),
        "healthy": len(required_failures) == 0,
        "required_failures": len(required_failures),
        "warnings": len(warnings),
        "checks": [asdict(c) for c in checks],
    }


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"fogguard {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def root_callback(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show FogGuard version and exit.",
    ),
) -> None:
    """FogGuard AI Firewall CLI."""


@app.command()
def doctor(
    json_output: bool = typer.Option(False, "--json", help="Emit readiness report as JSON."),
    strict: bool = typer.Option(False, "--strict", help="Fail on optional warnings as well."),
) -> None:
    """Check Python runtime, dependencies, repository layout, and external tooling."""
    report = collect_doctor_report()
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        table = Table(title=f"FogGuard Doctor (v{__version__})")
        table.add_column("Category", style="cyan")
        table.add_column("Check", style="bold")
        table.add_column("Status")
        table.add_column("Detail")
        for item in report["checks"]:
            st = item["status"]
            badge = (
                "[green]OK[/green]"
                if st == "ok"
                else "[yellow]WARN[/yellow]"
                if st == "warn"
                else "[red]FAIL[/red]"
            )
            table.add_row(item["category"], item["name"], badge, item["detail"])
        console.print(table)
        console.print(
            f"Summary: healthy={report['healthy']} | "
            f"failures={report['required_failures']} | warnings={report['warnings']}"
        )

    if not report["healthy"] or (strict and report["warnings"] > 0):
        raise typer.Exit(code=1)


# Register Phase 1-11 command groups as scaffolding entrypoints
def _register_group(name: str, help_text: str) -> typer.Typer:
    sub = typer.Typer(name=name, help=help_text, no_args_is_help=True)
    app.add_typer(sub, name=name)
    return sub


app.add_typer(data_app, name="data")
app.add_typer(train_app, name="train")
app.add_typer(eval_app, name="eval")
app.add_typer(export_app, name="export")
app.add_typer(workflow_app, name="workflow")
app.add_typer(sim_app, name="sim")
app.add_typer(policy_app, name="policy")
app.add_typer(enforcement_app, name="enforcement")
app.add_typer(audit_app, name="audit")
app.add_typer(model_app, name="model")
app.add_typer(deploy_app, name="deploy")
app.add_typer(redteam_app, name="redteam")
report_app = _register_group("report", "Assemble research reports from stored artifacts.")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Start the FogGuard FastAPI + WebSocket + Dashboard web server."""
    import uvicorn

    from fogguard.api.app import create_app

    api_app = create_app()
    c = api_app.state.container
    console.print(
        f"[cyan]FogGuard API[/cyan] http://{host}:{port} | "
        f"SecOps Token: [bold]{c.tokens['secops']}[/bold]"
    )
    uvicorn.run(api_app, host=host, port=port, log_level="info")


@app.command()
def mcp(
    transport: str = typer.Option(
        "stdio",
        "--transport",
        help="MCP transport mode: stdio, sse, or streamable-http.",
    ),
) -> None:
    """Start the FogGuard Model Context Protocol (MCP) server."""
    from typing import cast

    from fogguard.mcp.server import build_mcp_server

    allowed = {"stdio", "sse", "streamable-http"}
    if transport not in allowed:
        typer.echo(
            f"Unsupported MCP transport {transport!r}. Choose one of {sorted(allowed)}", err=True
        )
        raise typer.Exit(code=2)

    server, _toolkit = build_mcp_server()
    server.run(transport=cast(Any, transport))


if __name__ == "__main__":
    app()

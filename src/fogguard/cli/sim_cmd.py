"""CLI subcommands for fogguard sim (run, compare)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from fogguard.placement.simulator import compare_all_strategies, run_placement_simulation

sim_app = typer.Typer(
    name="sim",
    help="Simulate Fog placement strategies and MAPE self-adaptation.",
    no_args_is_help=True,
)
console = Console()


@sim_app.command("run")
def sim_run_cmd(
    plan_file: Path = typer.Option(
        Path("artifacts/workflows/detect-and-respond.plan.json"), "--plan", "-p", exists=True
    ),
    strategy: str = typer.Option("security_aware", "--strategy", "-s"),
    nodes: int = typer.Option(30, "--nodes", min=6),
    flows: int = typer.Option(200, "--flows", min=10),
    cloud_disconnect: bool = typer.Option(True, "--cloud-disconnect/--no-cloud-disconnect"),
    seed: int = typer.Option(42, "--seed"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run discrete-event placement simulation for one Paper A strategy."""
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    summary = run_placement_simulation(
        plan,
        strategy_name=strategy,
        n_nodes=nodes,
        n_flows=flows,
        cloud_disconnect_at=0.5 if cloud_disconnect else None,
        seed=seed,
    )
    if json_output:
        typer.echo(json.dumps(summary.to_dict(), indent=2))
    else:
        console.print(
            f"[green]Sim[/green] `{strategy}` | placed={summary.placed_flow_rate:.3f} | "
            f"p95={summary.p95_latency_ms:.2f}ms | "
            f"compliant={summary.security_compliant_rate:.3f}"
        )


@sim_app.command("compare")
def sim_compare_cmd(
    plan_file: Path = typer.Option(
        Path("artifacts/workflows/detect-and-respond.plan.json"), "--plan", "-p", exists=True
    ),
    nodes: int = typer.Option(30, "--nodes", min=6),
    flows: int = typer.Option(200, "--flows", min=10),
    cloud_disconnect: bool = typer.Option(True, "--cloud-disconnect/--no-cloud-disconnect"),
    seed: int = typer.Option(42, "--seed"),
    out_dir: Path = typer.Option(Path("artifacts/sim"), "--out-dir", "-o"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compare all 8 Paper A placement strategies under failure and partition injection."""
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    report = compare_all_strategies(
        plan,
        n_nodes=nodes,
        n_flows=flows,
        cloud_disconnect_at=0.5 if cloud_disconnect else None,
        seed=seed,
        out_dir=out_dir,
    )
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        tbl = Table(title=f"Fog Placement Comparison ({nodes} nodes, {flows} flows)")
        tbl.add_column("Strategy")
        tbl.add_column("Placed")
        tbl.add_column("p50 ms")
        tbl.add_column("p95 ms")
        tbl.add_column("Trust Viol")
        tbl.add_column("Privacy Viol")
        tbl.add_column("Compliant")
        for r in report["results"]:
            tbl.add_row(
                r["strategy"],
                f"{r['placed_flow_rate']:.3f}",
                f"{r['p50_latency_ms']:.2f}",
                f"{r['p95_latency_ms']:.2f}",
                f"{r['trust_violation_rate']:.4f}",
                f"{r['privacy_violation_rate']:.4f}",
                f"{r['security_compliant_rate']:.3f}",
            )
        console.print(tbl)
        console.print(f"Saved -> {out_dir / 'placement_comparison.md'}")

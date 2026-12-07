"""CLI subcommands for fogguard redteam (load, chaos, adversarial, full suite)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from fogguard.redteam.suite import (
    run_adversarial_and_shift_benchmark,
    run_chaos_fault_injection,
    run_full_redteam_suite,
    run_load_benchmark,
)

redteam_app = typer.Typer(
    name="redteam",
    help="Run isolated-lab load, chaos fault-injection, and bounded adversarial evaluations.",
    no_args_is_help=True,
)
console = Console()


@redteam_app.command("run")
def redteam_run_cmd(
    output_dir: Path = typer.Option(Path("artifacts/redteam"), "--output-dir"),
    load_count: int = typer.Option(80, "--load-count", min=5, max=2000),
    adv_samples: int = typer.Option(120, "--adv-samples", min=20, max=2000),
    seed: int = typer.Option(42, "--seed"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Execute complete load + chaos + bounded adversarial red-team suite."""
    report = run_full_redteam_suite(
        output_dir=output_dir,
        load_count=load_count,
        adv_samples=adv_samples,
        seed=seed,
    )
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        console.print(
            f"[green]Redteam suite[/green] passed={report['passed']} | "
            f"rps={report['load']['throughput_rps']} | "
            f"pgd_acc={report['adversarial_and_shift']['pgd5_eps025_accuracy']} -> {output_dir}"
        )
    if not report["passed"]:
        raise typer.Exit(code=1)


@redteam_app.command("load")
def redteam_load_cmd(
    count: int = typer.Option(80, "--count", min=5, max=2000),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run isolated in-process API + ONNX throughput & latency benchmark."""
    res = run_load_benchmark(count=count)
    typer.echo(json.dumps(res, indent=2) if json_output else str(res))


@redteam_app.command("chaos")
def redteam_chaos_cmd(
    seed: int = typer.Option(42, "--seed"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run controlled bus DLQ, cloud disconnect, enforcer crash, and audit tamper probes."""
    res = run_chaos_fault_injection(seed=seed)
    typer.echo(json.dumps(res, indent=2) if json_output else str(res))


@redteam_app.command("adversarial")
def redteam_adversarial_cmd(
    samples: int = typer.Option(120, "--samples", min=20, max=2000),
    seed: int = typer.Option(42, "--seed"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run bounded feature-space FGSM/PGD and distribution shift benchmark against local model."""
    res = run_adversarial_and_shift_benchmark(sample_limit=samples, seed=seed)
    typer.echo(json.dumps(res, indent=2) if json_output else str(res))

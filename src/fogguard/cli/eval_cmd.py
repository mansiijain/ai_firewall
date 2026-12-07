"""CLI subcommands for fogguard eval (run, audit, compare)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from fogguard.evaluation.runner import (
    audit_config_splits,
    run_paper_vs_honest_comparison,
    run_single_eval,
)
from fogguard.training.pipeline import load_experiment_config

eval_app = typer.Typer(
    name="eval",
    help="Run honest evaluation, leakage audits, and comparisons.",
    no_args_is_help=True,
)
console = Console()


@eval_app.command("run")
def eval_run(
    config: Path = typer.Option(..., "--config", "-c", exists=True),
    max_rows: int | None = typer.Option(None, "--max-rows"),
    epochs: int | None = typer.Option(None, "--epochs"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Evaluate a config across its configured random seeds."""
    cfg = load_experiment_config(config)
    updates: dict[str, object] = {}
    if max_rows is not None:
        updates["max_rows"] = max_rows
    if epochs is not None:
        updates["epochs"] = epochs
    if updates:
        cfg = cfg.model_copy(update=updates)
    res = run_single_eval(cfg)
    if json_output:
        typer.echo(json.dumps(res, indent=2))
    else:
        console.print(
            f"Eval {res['experiment']}: acc={res['accuracy_mean']:.4f}±{res['accuracy_std']:.4f} "
            f"macro_f1={res['macro_f1_mean']:.4f}±{res['macro_f1_std']:.4f} "
            f"audit_passed={res['leakage_audit']['passed']}"
        )
    if cfg.mode == "honest" and not res["leakage_audit"]["passed"]:
        raise typer.Exit(code=1)


@eval_app.command("audit")
def eval_audit(
    config: Path = typer.Option(..., "--config", "-c", exists=True),
    max_rows: int | None = typer.Option(None, "--max-rows"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run leakage, duplicate cross-split, decision-stump, and shuffled-label audits."""
    cfg = load_experiment_config(config)
    if max_rows is not None:
        cfg = cfg.model_copy(update={"max_rows": max_rows})
    res = audit_config_splits(cfg)
    if json_output:
        typer.echo(json.dumps(res, indent=2))
    else:
        console.print(
            f"Audit ({res['config']}, mode={res['mode']}): passed={res['passed']} | "
            f"cross_dups={res['exact_cross_split_duplicates']} | "
            f"top_stump={res['top_single_feature']} ({res['max_single_feature_stump_acc']:.3f}) | "
            f"shuffled_acc={res['shuffled_label_acc']:.3f}"
        )
    if cfg.mode == "honest" and not res["passed"]:
        raise typer.Exit(code=1)


@eval_app.command("compare")
def eval_compare(
    dataset: str = typer.Option("cicids2018", "--dataset", "-d", help="cicids2018 or edgeiiot"),
    out_dir: Path = typer.Option(Path("artifacts/eval"), "--out-dir"),
    max_rows: int | None = typer.Option(None, "--max-rows"),
    epochs: int | None = typer.Option(None, "--epochs"),
    single_seed: bool = typer.Option(False, "--single-seed"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compare paper_faithful vs honest and all model/baseline ablations."""
    seeds = [42] if single_seed else None
    report = run_paper_vs_honest_comparison(
        dataset, out_dir=out_dir, max_rows=max_rows, epochs=epochs, seeds=seeds
    )
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        diff = report["inflation_diff"]
        console.print(
            f"[bold]{dataset}[/bold] comparison complete: "
            f"acc_gap={diff['accuracy_gap']:+.4f} f1_gap={diff['macro_f1_gap']:+.4f} "
            f"pf_dups={diff['paper_faithful_cross_split_duplicates']} "
            f"honest_dups={diff['honest_cross_split_duplicates']} -> {out_dir / dataset}"
        )

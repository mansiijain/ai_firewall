"""CLI subcommands for fogguard train (run, sweep)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from fogguard.training.hpo import run_optuna_sweep
from fogguard.training.pipeline import load_experiment_config, run_training

train_app = typer.Typer(
    name="train", help="Train IDS models and run Optuna sweeps.", no_args_is_help=True
)
console = Console()


@train_app.command("run")
def train_run(
    config: Path = typer.Option(..., "--config", "-c", exists=True),
    model: str | None = typer.Option(None, "--model", "-m"),
    seed: int | None = typer.Option(None, "--seed", "-s"),
    epochs: int | None = typer.Option(None, "--epochs", "-e"),
    max_rows: int | None = typer.Option(None, "--max-rows"),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Train a single IDS model from a YAML experiment config."""
    cfg = load_experiment_config(config)
    updates: dict[str, object] = {}
    if model is not None:
        updates["model"] = model
    if seed is not None:
        updates["seed"] = seed
    if epochs is not None:
        updates["epochs"] = epochs
    if max_rows is not None:
        updates["max_rows"] = max_rows
    if output_dir is not None:
        updates["output_dir"] = str(output_dir)
    if updates:
        cfg = cfg.model_copy(update=updates)

    summary = run_training(cfg)
    if json_output:
        typer.echo(json.dumps(summary, indent=2))
    else:
        m = summary["metrics"]
        console.print(
            f"[green]Trained[/green] {summary['model']} "
            f"({summary['mode']}, seed={summary['seed']}): "
            f"acc={m['accuracy']:.4f} macro_f1={m['macro_f1']:.4f} mcc={m['mcc']:.4f} "
            f"audit_passed={summary['leakage_audit']['passed']} -> {summary['artifact_dir']}"
        )


@train_app.command("sweep")
def train_sweep(
    config: Path = typer.Option(..., "--config", "-c", exists=True),
    trials: int = typer.Option(4, "--trials", "-n", min=1),
    epochs: int | None = typer.Option(None, "--epochs"),
    max_rows: int | None = typer.Option(None, "--max-rows"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run Optuna hyperparameter sweep (honest mode only)."""
    cfg = load_experiment_config(config)
    updates: dict[str, object] = {}
    if epochs is not None:
        updates["epochs"] = epochs
    if max_rows is not None:
        updates["max_rows"] = max_rows
    if updates:
        cfg = cfg.model_copy(update=updates)
    result = run_optuna_sweep(cfg, n_trials=trials)
    if json_output:
        typer.echo(json.dumps(result, indent=2))
    else:
        console.print(
            f"Best val macro-F1: {result['best_val_macro_f1']} | params: {result['best_params']}"
        )

"""CLI subcommands for fogguard model (list, register, promote, rollback)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from fogguard.export.registry import ModelRegistry, StageName

model_app = typer.Typer(
    name="model", help="List, register, promote, and roll back models.", no_args_is_help=True
)
console = Console()


@model_app.command("list")
def model_list_cmd(
    registry_path: Path = typer.Option(Path("artifacts/registry/registry.json"), "--registry"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """List all registered models and their lifecycle stages."""
    reg = ModelRegistry(registry_path)
    items = reg.list_models()
    if json_output:
        typer.echo(json.dumps(items, indent=2))
    else:
        for m in items:
            console.print(
                f"{m['model_id']} v{m['version']} [{m['stage']}] "
                f"f1={m['macro_f1']:.4f} signed={m['signature_verified']}"
            )


@model_app.command("register")
def model_register_cmd(
    model_id: str = typer.Option(..., "--id"),
    version: str = typer.Option("1.0.0", "--version"),
    bundle_dir: Path = typer.Option(..., "--bundle-dir", exists=True),
    pub_key: Path | None = typer.Option(None, "--pub-key"),
    registry_path: Path = typer.Option(Path("artifacts/registry/registry.json"), "--registry"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Register a signed model bundle at staging."""
    reg = ModelRegistry(registry_path)
    entry = reg.register(
        model_id=model_id, version=version, bundle_dir=bundle_dir, trusted_pub_key=pub_key
    )
    if json_output:
        typer.echo(json.dumps(entry.to_dict(), indent=2))
    else:
        console.print(f"[green]Registered[/green] {model_id} v{version} at stage={entry.stage}")


@model_app.command("promote")
def model_promote_cmd(
    model_id: str = typer.Option(..., "--id"),
    stage: StageName = typer.Option(..., "--stage"),
    canary_percent: int = typer.Option(10, "--canary-percent"),
    min_f1: float = typer.Option(0.80, "--min-f1"),
    pub_key: Path | None = typer.Option(None, "--pub-key"),
    registry_path: Path = typer.Option(Path("artifacts/registry/registry.json"), "--registry"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Promote a registered model through shadow, canary, or production after passing gates."""
    reg = ModelRegistry(registry_path)
    try:
        entry = reg.promote(
            model_id,
            stage,
            canary_percent=canary_percent,
            min_macro_f1=min_f1,
            trusted_pub_key=pub_key,
        )
    except Exception as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}))
        else:
            typer.echo(f"Promotion rejected: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(entry.to_dict(), indent=2))
    else:
        console.print(f"[green]Promoted[/green] {model_id} -> {entry.stage}")


@model_app.command("rollback")
def model_rollback_cmd(
    reason: str = typer.Option("operator rollback", "--reason"),
    registry_path: Path = typer.Option(Path("artifacts/registry/registry.json"), "--registry"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Roll back production stage to the previous archived production model."""
    reg = ModelRegistry(registry_path)
    restored = reg.rollback(reason=reason)
    if json_output:
        typer.echo(json.dumps(restored.to_dict(), indent=2))
    else:
        console.print(f"[yellow]Rolled back[/yellow] production -> {restored.model_id}")

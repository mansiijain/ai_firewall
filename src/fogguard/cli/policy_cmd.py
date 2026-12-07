"""CLI subcommands for fogguard policy (show, test, apply, rego)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console

from fogguard.enforcement.policy import PolicyBundle, PolicyEngine, export_rego, load_policy_bundle

policy_app = typer.Typer(
    name="policy",
    help="Inspect, test, export Rego, and apply firewall policy bundles.",
    no_args_is_help=True,
)
console = Console()


def _load_or_exit(bundle_file: Path, *, json_output: bool = False) -> PolicyBundle:
    try:
        return load_policy_bundle(bundle_file)
    except (ValidationError, yaml.YAMLError, ValueError, OSError) as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}))
        else:
            typer.echo(f"Invalid policy bundle: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@policy_app.command("show")
def policy_show_cmd(
    bundle_file: Path = typer.Argument(Path("policies/observe-only.yaml"), exists=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Display parsed declarative fogguard-policy/v1 bundle."""
    bundle = _load_or_exit(bundle_file, json_output=json_output)
    if json_output:
        typer.echo(json.dumps(bundle.model_dump(by_alias=True), indent=2))
    else:
        console.print(
            f"Policy `{bundle.metadata.name}` v{bundle.metadata.version} | "
            f"profile={bundle.profile} default_mode={bundle.default_mode} | "
            f"allowlist={len(bundle.allowlist)} CIDRs | "
            f"ttl={bundle.guardrails.default_ttl_seconds}s"
        )


@policy_app.command("test")
def policy_test_cmd(
    bundle_file: Path = typer.Argument(..., exists=True),
    target_ip: str = typer.Option(..., "--ip"),
    attack_prob: float = typer.Option(..., "--attack-prob"),
    confidence: float = typer.Option(0.90, "--confidence"),
    enforce_flag: bool = typer.Option(False, "--enforce/--observe"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Evaluate a scored event against a PolicyBundle without mutating netfilter rules."""
    bundle = _load_or_exit(bundle_file, json_output=json_output)
    engine = PolicyEngine(bundle)
    try:
        outcome = engine.evaluate(
            {"src_ip": target_ip, "attack_prob": attack_prob, "confidence": confidence},
            enforce_flag=enforce_flag,
        )
    except ValueError as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}))
        else:
            typer.echo(f"Policy evaluation error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(outcome.to_dict(), indent=2))
    else:
        console.print(
            f"{outcome.target_ip}: recommended={outcome.recommended_action} | "
            f"effective={outcome.effective_action} | risk={outcome.risk_score:.3f} | "
            f"{outcome.reason}"
        )


@policy_app.command("apply")
def policy_apply_cmd(
    bundle_file: Path = typer.Argument(..., exists=True),
    active_out: Path = typer.Option(Path("artifacts/enforcement/active_policy.json"), "--out"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Validate and stage an active policy bundle for the enforcement agent."""
    bundle = _load_or_exit(bundle_file, json_output=json_output)
    active_out.parent.mkdir(parents=True, exist_ok=True)
    payload = bundle.model_dump(by_alias=True)
    active_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if json_output:
        typer.echo(json.dumps({"applied": str(active_out), "profile": bundle.profile}, indent=2))
    else:
        console.print(f"[green]Applied[/green] policy `{bundle.metadata.name}` -> {active_out}")


@policy_app.command("rego")
def policy_rego_cmd(
    bundle_file: Path = typer.Argument(Path("policies/observe-only.yaml"), exists=True),
    out_file: Path | None = typer.Option(None, "--out", "-o"),
) -> None:
    """Generate matching OPA Rego rules from a PolicyBundle."""
    bundle = _load_or_exit(bundle_file)
    rego_text = export_rego(bundle)
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rego_text, encoding="utf-8")
        console.print(f"Exported Rego -> {out_file}")
    else:
        typer.echo(rego_text)

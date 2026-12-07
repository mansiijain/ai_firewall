"""CLI subcommands for fogguard enforcement (status, disable/kill-switch, dry-run)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console

from fogguard.enforcement.agent import GuardedEnforcer
from fogguard.enforcement.drivers import (
    EnforcementDriver,
    IptablesDriver,
    NftablesDriver,
    NoopVirtualDriver,
)
from fogguard.enforcement.policy import PolicyBundle, PolicyEngine, load_policy_bundle

enforcement_app = typer.Typer(
    name="enforcement",
    help="Manage guarded enforcement agent status, dry-runs, approvals, and kill switch.",
    no_args_is_help=True,
)
console = Console()

DriverName = Literal["virtual", "nftables", "iptables"]


def _build_driver(driver_name: DriverName, *, execute: bool = False) -> EnforcementDriver:
    if driver_name == "nftables":
        return NftablesDriver(execute=execute)
    if driver_name == "iptables":
        return IptablesDriver(execute=execute)
    return NoopVirtualDriver()


def _load_active_policy(bundle_file: Path | None = None) -> PolicyBundle:
    try:
        if bundle_file is not None and bundle_file.exists():
            return load_policy_bundle(bundle_file)
        active_json = Path("artifacts/enforcement/active_policy.json")
        if active_json.exists():
            return PolicyBundle.model_validate(json.loads(active_json.read_text(encoding="utf-8")))
        return load_policy_bundle(Path("policies/observe-only.yaml"))
    except (ValidationError, yaml.YAMLError, json.JSONDecodeError, ValueError, OSError) as exc:
        typer.echo(f"Failed loading policy bundle: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@enforcement_app.command("status")
def enforcement_status_cmd(
    state_file: Path = typer.Option(Path("artifacts/enforcement/state.json"), "--state"),
    bundle_file: Path | None = typer.Option(None, "--policy"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Report current enforcement posture, guardrails, active rules, and pending approvals."""
    bundle = _load_active_policy(bundle_file)
    enforcer = GuardedEnforcer(bundle, enforce_enabled=False, state_path=state_file)
    snap = enforcer.status_snapshot()
    if state_file.exists():
        try:
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            snap["persisted_active_rules"] = len(saved.get("active_rules", {}))
            snap["kill_switch_active"] = bool(
                saved.get("kill_switch_active", snap["kill_switch_active"])
            )
        except (OSError, json.JSONDecodeError):
            snap["kill_switch_active"] = True
            snap["persisted_state_corrupt"] = True
    if json_output:
        typer.echo(json.dumps(snap, indent=2))
    else:
        console.print(
            f"Enforcement status: profile={snap['profile']} default_mode={snap['default_mode']} "
            f"| kill_switch={snap['kill_switch_active']} | "
            f"active_rules={snap['active_rules_count']}"
        )


@enforcement_app.command("disable")
def enforcement_disable_cmd(
    state_file: Path = typer.Option(Path("artifacts/enforcement/state.json"), "--state"),
    driver: DriverName = typer.Option("virtual", "--driver"),
    execute: bool = typer.Option(False, "--execute/--render-only"),
    reason: str = typer.Option("CLI emergency kill switch", "--reason"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Activate emergency kill switch and flush all FogGuard-managed firewall rules."""
    bundle = _load_active_policy()
    drv = _build_driver(driver, execute=execute)
    enforcer = GuardedEnforcer(bundle, driver=drv, enforce_enabled=False, state_path=state_file)
    cmds = enforcer.kill_switch(actor="cli-operator", reason=reason)
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "kill_switch_active": True,
                    "driver": driver,
                    "executed": execute,
                    "flushed_commands": cmds,
                    "state_file": str(state_file),
                },
                indent=2,
            )
        )
    else:
        console.print(
            f"[red]KILL SWITCH ACTIVE[/red] (driver={driver}): flushed FogGuard rules ({reason})"
        )


@enforcement_app.command("dry-run")
def enforcement_dry_run_cmd(
    target_ip: str = typer.Option("203.0.113.50", "--ip"),
    attack_prob: float = typer.Option(0.92, "--attack-prob"),
    bundle_file: Path = typer.Option(Path("policies/strict.yaml"), "--policy", exists=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Simulate guarded enforcement evaluation safely in observe-only dry-run mode."""
    bundle = _load_active_policy(bundle_file)
    enforcer = GuardedEnforcer(bundle, enforce_enabled=False)
    res = enforcer.apply({"src_ip": target_ip, "attack_prob": attack_prob, "confidence": 0.95})
    outcome = PolicyEngine(bundle).evaluate(
        {"src_ip": target_ip, "attack_prob": attack_prob, "confidence": 0.95},
        enforce_flag=False,
    )
    payload = {"result": res.to_dict(), "policy_outcome": outcome.to_dict()}
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        console.print(
            f"[yellow]DRY-RUN[/yellow] {res.target_cidr}: status={res.status} "
            f"(recommended={outcome.recommended_action})"
        )

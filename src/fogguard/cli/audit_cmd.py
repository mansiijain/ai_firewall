"""CLI subcommands for fogguard audit (verify, tail)."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import typer
from rich.console import Console

from fogguard.security.audit_log import verify_audit_log

audit_app = typer.Typer(
    name="audit",
    help="Inspect and cryptographically verify hash-chained audit logs.",
    no_args_is_help=True,
)
console = Console()


@audit_app.command("verify")
def audit_verify_cmd(
    log_file: Path = typer.Argument(..., exists=True),
    pub_key: Path = typer.Option(Path("artifacts/keys/fogguard_ed25519.pub.pem"), "--pub-key"),
    checkpoint: Path | None = typer.Option(None, "--checkpoint"),
    allow_no_checkpoint: bool = typer.Option(False, "--allow-no-checkpoint"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Verify hash-chain links, Ed25519 signatures, and checkpoint sealing of an audit log."""
    res = verify_audit_log(
        log_file,
        trusted_pub_key_path=pub_key,
        checkpoint_path=checkpoint,
        require_checkpoint=not allow_no_checkpoint,
    )
    if json_output:
        typer.echo(json.dumps(asdict(res), indent=2))
    else:
        badge = "[green]VALID[/green]" if res.ok else "[red]TAMPERED/INVALID[/red]"
        console.print(
            f"Audit log `{log_file}`: {badge} | entries={res.entries_checked} | "
            f"checkpoint_ok={res.checkpoint_verified} | {res.reason}"
        )
    if not res.ok:
        raise typer.Exit(code=1)


@audit_app.command("tail")
def audit_tail_cmd(
    log_file: Path = typer.Argument(..., exists=True),
    lines: int = typer.Option(10, "--lines", "-n", min=1),
) -> None:
    """Print the last N JSONL entries of an audit log."""
    all_lines = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for ln in all_lines[-lines:]:
        typer.echo(ln)

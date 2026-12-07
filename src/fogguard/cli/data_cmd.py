"""CLI subcommands for fogguard data (fetch, convert, validate, profile, parity)."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pandas as pd
import typer
from rich.console import Console

from fogguard.data.contracts import load_contract
from fogguard.data.downloaders import download_dataset
from fogguard.data.loaders import convert_csv_to_parquet, profile_dataset
from fogguard.features.parity import run_feature_parity_audit

data_app = typer.Typer(
    name="data", help="Download, validate, and profile IDS datasets.", no_args_is_help=True
)
console = Console()


@data_app.command("fetch")
def data_fetch(
    dataset: str = typer.Option(
        "synthetic-cicids2018",
        "--dataset",
        "-d",
        help=(
            "Dataset key: synthetic-cicids2018, synthetic-edgeiiot, "
            "cicids2018-ddos, cicids2018-web, cicids2018-dos, edgeiiot"
        ),
    ),
    raw_dir: Path = typer.Option(Path("data/raw"), "--raw-dir"),
    processed_dir: Path = typer.Option(Path("data/processed"), "--processed-dir"),
    local_file: Path | None = typer.Option(None, "--local-file"),
    expected_sha256: str | None = typer.Option(None, "--sha256"),
    no_fallback: bool = typer.Option(False, "--no-fallback"),
    synthetic_rows: int = typer.Option(6000, "--synthetic-rows", min=100),
    seed: int = typer.Option(42, "--seed"),
    to_parquet: bool = typer.Option(True, "--parquet/--no-parquet"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Fetch dataset (or deterministic synthetic fallback) and optionally convert to Parquet."""
    try:
        dl = download_dataset(
            dataset,
            raw_dir=raw_dir,
            expected_sha256=expected_sha256,
            local_file=local_file,
            fallback_synthetic=not no_fallback,
            synthetic_rows=synthetic_rows,
            seed=seed,
        )
    except Exception as exc:
        if json_output:
            typer.echo(json.dumps({"error": str(exc)}))
        else:
            typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    payload: dict[str, object] = {"download": asdict(dl)}
    if to_parquet:
        pq_path = processed_dir / dl.profile / f"{dataset}.parquet"
        conv = convert_csv_to_parquet(
            Path(dl.path),
            pq_path,
            profile=dl.profile,
            is_synthetic=dl.is_synthetic,
            data_origin=dl.data_origin,
        )
        payload["parquet"] = asdict(conv)

    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        console.print(f"[green]Fetched[/green] {dataset} -> {dl.path} (origin={dl.data_origin})")
        if to_parquet and "parquet" in payload:
            pq = payload["parquet"]
            assert isinstance(pq, dict)
            console.print(
                f"[green]Parquet[/green] -> {pq['parquet_path']} ({pq['row_count']} rows)"
            )


@data_app.command("validate")
def data_validate(
    input_path: Path = typer.Option(..., "--input", "-i", exists=True),
    profile: str = typer.Option("cicflow-v1", "--profile", "-p"),
    strict_ranges: bool = typer.Option(True, "--strict-ranges/--no-strict-ranges"),
    include_paper_dropped: bool = typer.Option(False, "--include-paper-dropped"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Validate CSV or Parquet data against a versioned feature contract."""
    contract = load_contract(profile)
    df = (
        pd.read_parquet(input_path, engine="pyarrow")
        if input_path.suffix.lower() == ".parquet"
        else pd.read_csv(input_path, low_memory=False, encoding="latin-1")
    )
    report = contract.validate_dataframe(
        df,
        include_paper_dropped=include_paper_dropped,
        strict_ranges=strict_ranges,
    )
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        console.print(
            f"Validation ({profile}): valid={report.valid} rows={report.row_count} "
            f"missing={len(report.missing_columns)} nan_cols={len(report.nan_counts)} "
            f"oob_cols={len(report.out_of_range_counts)}"
        )
    if not report.valid:
        raise typer.Exit(code=1)


@data_app.command("profile")
def data_profile(
    input_path: Path = typer.Option(..., "--input", "-i", exists=True),
    profile: str = typer.Option("cicflow-v1", "--profile", "-p"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Profile row counts, duplicates, and class distribution for a dataset file."""
    summary = profile_dataset(input_path, profile=profile)
    if json_output:
        typer.echo(json.dumps(summary, indent=2))
    else:
        console.print(
            f"Profile {profile}: rows={summary['row_count']}, "
            f"dups={summary['duplicate_feature_rows']}, classes={summary['class_counts']}"
        )


@data_app.command("parity")
def data_parity(
    out_dir: Path = typer.Option(Path("artifacts/parity"), "--out-dir"),
    tolerance: float = typer.Option(1e-3, "--tolerance"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run golden-PCAP live vs reference feature extraction parity audit."""
    report = run_feature_parity_audit(output_dir=out_dir, tolerance=tolerance)
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        console.print(
            f"Parity audit complete: flows={report['flows_extracted']}, "
            f"cicflow_ok={report['cicflow_v1']['all_deployable_matched']}, "
            f"edgeiiot_ok={report['edgeiiot_v1']['all_deployable_matched']} -> {out_dir}"
        )
    if not (
        report["cicflow_v1"]["all_deployable_matched"]
        and report["edgeiiot_v1"]["all_deployable_matched"]
    ):
        raise typer.Exit(code=1)

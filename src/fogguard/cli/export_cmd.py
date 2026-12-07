"""CLI subcommands for fogguard export (onnx, quantize, bench)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from fogguard.export.benchmark import benchmark_edge_models
from fogguard.export.model_card import generate_model_card
from fogguard.export.onnx_export import export_run_to_onnx
from fogguard.export.quantize import quantize_onnx_model
from fogguard.export.signing import ensure_signing_keypair, sign_artifact_bundle

export_app = typer.Typer(
    name="export",
    help="Export ONNX, int8 quantization, signing, and benchmarks.",
    no_args_is_help=True,
)
console = Console()


@export_app.command("onnx")
def export_onnx_cmd(
    run_dir: Path = typer.Option(..., "--run-dir", "-r", exists=True),
    out_path: Path | None = typer.Option(None, "--out", "-o"),
    sign: bool = typer.Option(True, "--sign/--no-sign"),
    keys_dir: Path = typer.Option(Path("artifacts/keys"), "--keys-dir"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Export a trained safetensors run to validated dynamic-batch ONNX (+ optional signing)."""
    res = export_run_to_onnx(run_dir, out_path=out_path)
    bundle_dir = Path(res.onnx_path).parent
    card_path = generate_model_card(bundle_dir)

    payload: dict[str, object] = {"export": res.to_dict(), "model_card": str(card_path)}
    if sign:
        kp = ensure_signing_keypair(keys_dir)
        files = [Path(res.onnx_path), Path(res.preprocessor_path), card_path]
        sig = sign_artifact_bundle(
            files,
            private_key_path=kp.private_key_path,
            public_key_path=kp.public_key_path,
            output_sig_path=bundle_dir / "bundle.sig.json",
        )
        payload["signature"] = str(bundle_dir / "bundle.sig.json")
        payload["signed_files"] = list(sig["manifest"]["files"].keys())

    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        console.print(
            f"[green]Exported[/green] {res.onnx_path} ({res.size_bytes // 1024} KB, "
            f"max_diff={res.max_abs_diff_vs_pytorch})"
        )


@export_app.command("quantize")
def export_quantize_cmd(
    onnx_path: Path = typer.Option(..., "--onnx", "-i", exists=True),
    dataset_parquet: Path | None = typer.Option(None, "--dataset-parquet"),
    max_acc_delta: float = typer.Option(0.02, "--max-acc-delta"),
    sign: bool = typer.Option(True, "--sign/--no-sign"),
    keys_dir: Path = typer.Option(Path("artifacts/keys"), "--keys-dir"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Quantize an ONNX model to int8 and verify the accuracy-delta gate."""
    qres = quantize_onnx_model(
        onnx_path, dataset_parquet=dataset_parquet, max_acc_delta=max_acc_delta
    )
    bundle_dir = onnx_path.parent
    card_path = generate_model_card(bundle_dir, quant_summary=qres.to_dict())
    if sign:
        kp = ensure_signing_keypair(keys_dir)
        files = [onnx_path, Path(qres.int8_path), bundle_dir / "preprocessor.json", card_path]
        sign_artifact_bundle(
            files,
            private_key_path=kp.private_key_path,
            public_key_path=kp.public_key_path,
            output_sig_path=bundle_dir / "bundle.sig.json",
        )

    if json_output:
        typer.echo(json.dumps(qres.to_dict(), indent=2))
    else:
        console.print(
            f"Quantized int8 -> {qres.int8_path} | acc_delta={qres.accuracy_delta} "
            f"(gate_passed={qres.gate_passed})"
        )
    if not qres.gate_passed:
        raise typer.Exit(code=1)


@export_app.command("bench")
def export_bench_cmd(
    bundle_dir: Path = typer.Option(..., "--bundle-dir", "-b", exists=True),
    lite_dir: Path | None = typer.Option(None, "--lite-dir"),
    runs: int = typer.Option(120, "--runs", min=10),
    out_path: Path | None = typer.Option(None, "--out", "-o"),
    sign: bool = typer.Option(True, "--sign/--no-sign"),
    keys_dir: Path = typer.Option(Path("artifacts/keys"), "--keys-dir"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Benchmark PyTorch fp32, ONNX fp32, ONNX int8, and lite variants on CPU."""
    dest = out_path or (bundle_dir / "edge_benchmark.json")
    bench = benchmark_edge_models(bundle_dir, lite_dir=lite_dir, runs=runs, out_path=dest)
    q_file = bundle_dir / "quant_summary.json"
    q_data = json.loads(q_file.read_text(encoding="utf-8")) if q_file.exists() else None
    card_path = generate_model_card(bundle_dir, quant_summary=q_data, bench_summary=bench)
    if sign:
        kp = ensure_signing_keypair(keys_dir)
        candidate_files = [
            bundle_dir / "model.onnx",
            bundle_dir / "model_int8.onnx",
            bundle_dir / "preprocessor.json",
            card_path,
        ]
        sign_artifact_bundle(
            [p for p in candidate_files if p.exists()],
            private_key_path=kp.private_key_path,
            public_key_path=kp.public_key_path,
            output_sig_path=bundle_dir / "bundle.sig.json",
        )
    if json_output:
        typer.echo(json.dumps(bench, indent=2))
    else:
        console.print(
            f"Edge benchmark ({bench['hardware']}): "
            f"best_p95={bench['targets']['best_p95_ms']} ms | "
            f"best_tput={bench['targets']['best_throughput_fps']} flows/s -> {dest}"
        )

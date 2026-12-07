"""Unit tests for Phase 3 ONNX export, int8 quantization, signing, benchmark, and registry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fogguard.data.synthetic import generate_synthetic_cicids2018
from fogguard.export.benchmark import benchmark_edge_models
from fogguard.export.model_card import generate_model_card
from fogguard.export.onnx_export import export_run_to_onnx
from fogguard.export.quantize import quantize_onnx_model
from fogguard.export.registry import ModelRegistry
from fogguard.export.signing import (
    ensure_signing_keypair,
    sign_artifact_bundle,
    verify_artifact_bundle,
)
from fogguard.training.pipeline import ExperimentConfig, run_training


def _train_dummy_run(tmp_path: Path, name: str, model: str = "dnn") -> Path:
    csv_path = tmp_path / f"{name}.csv"
    generate_synthetic_cicids2018(csv_path, n_rows=260, seed=42)
    run_dir = tmp_path / name
    cfg = ExperimentConfig(
        name=name,
        mode="honest",
        dataset_parquet=str(csv_path),
        profile="cicflow-v1",
        model=model,
        epochs=2,
        batch_size=64,
        smote_in_train_only=False,
        output_dir=str(run_dir),
    )
    run_training(cfg, log_mlflow=False)
    return run_dir


def test_onnx_export_quantize_signing_and_tamper_detection(tmp_path: Path):
    run_dir = _train_dummy_run(tmp_path, "run_a", model="dcnn_bilstm_lite")
    exp = export_run_to_onnx(run_dir)
    assert exp.dynamic_shapes_ok is True
    assert exp.max_abs_diff_vs_pytorch < 1e-3

    qres = quantize_onnx_model(Path(exp.onnx_path), max_acc_delta=0.05)
    assert qres.gate_passed is True
    assert Path(qres.int8_path).exists()

    card = generate_model_card(run_dir, quant_summary=qres.to_dict())
    assert card.exists()

    kp = ensure_signing_keypair(tmp_path / "keys")
    sig_path = run_dir / "bundle.sig.json"
    sign_artifact_bundle(
        [Path(exp.onnx_path), Path(qres.int8_path), Path(exp.preprocessor_path), card],
        private_key_path=kp.private_key_path,
        public_key_path=kp.public_key_path,
        output_sig_path=sig_path,
    )
    ok, _ = verify_artifact_bundle(sig_path, trusted_public_key_path=kp.public_key_path)
    assert ok is True

    # Tamper 1 byte in preprocessor.json -> signature verification must fail
    prep_p = Path(exp.preprocessor_path)
    prep_p.write_text(prep_p.read_text(encoding="utf-8") + " ", encoding="utf-8")
    ok_tamper, msg = verify_artifact_bundle(sig_path, trusted_public_key_path=kp.public_key_path)
    assert ok_tamper is False
    assert "Digest mismatch" in msg


def test_registry_gates_promotion_and_rollback(tmp_path: Path):
    run1 = _train_dummy_run(tmp_path, "m1", model="dnn")
    run2 = _train_dummy_run(tmp_path, "m2", model="dnn")

    kp = ensure_signing_keypair(tmp_path / "keys")
    for rdir in (run1, run2):
        exp = export_run_to_onnx(rdir)
        card = generate_model_card(rdir)
        sign_artifact_bundle(
            [Path(exp.onnx_path), Path(exp.preprocessor_path), card],
            private_key_path=kp.private_key_path,
            public_key_path=kp.public_key_path,
            output_sig_path=rdir / "bundle.sig.json",
        )

    reg = ModelRegistry(tmp_path / "registry.json")
    reg.register(
        model_id="fog-v1", version="1.0.0", bundle_dir=run1, trusted_pub_key=kp.public_key_path
    )
    reg.register(
        model_id="fog-v2", version="2.0.0", bundle_dir=run2, trusted_pub_key=kp.public_key_path
    )

    # Gate blocks unreasonable min_macro_f1 threshold
    with pytest.raises(PermissionError, match="macro_f1"):
        reg.promote(
            "fog-v1", "production", min_macro_f1=0.99999, trusted_pub_key=kp.public_key_path
        )

    p1 = reg.promote(
        "fog-v1", "production", min_macro_f1=0.30, max_ece=0.95, trusted_pub_key=kp.public_key_path
    )
    assert p1.stage == "production"

    p2 = reg.promote(
        "fog-v2", "production", min_macro_f1=0.30, max_ece=0.95, trusted_pub_key=kp.public_key_path
    )
    assert p2.stage == "production"
    # Verify fog-v1 became archived
    models = {m["model_id"]: m for m in reg.list_models()}
    assert models["fog-v1"]["stage"] == "archived"

    restored = reg.rollback(reason="latency spike")
    assert restored.model_id == "fog-v1"
    assert restored.stage == "production"


def test_edge_benchmark_outputs_latency_and_throughput(tmp_path: Path):
    run_dir = _train_dummy_run(tmp_path, "bench_m", model="dnn")
    exp = export_run_to_onnx(run_dir)
    quantize_onnx_model(Path(exp.onnx_path))
    bench = benchmark_edge_models(run_dir, runs=15, batch_size=16, out_path=run_dir / "bench.json")
    assert (run_dir / "bench.json").exists()
    assert len(bench["runtimes"]) >= 3
    parsed = json.loads((run_dir / "bench.json").read_text(encoding="utf-8"))
    assert parsed["targets"]["best_p95_ms"] > 0

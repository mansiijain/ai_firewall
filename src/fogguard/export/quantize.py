"""Dynamic int8 quantization and accuracy-delta gating for ONNX models."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
from sklearn.metrics import accuracy_score, precision_recall_fscore_support

from fogguard.data.contracts import load_contract
from fogguard.data.loaders import load_parquet_dataset
from fogguard.training.pipeline import ExperimentConfig, prepare_splits


@dataclass(frozen=True)
class QuantizationResult:
    """Result of ONNX int8 quantization and accuracy-delta validation."""

    fp32_path: str
    int8_path: str
    fp32_size_bytes: int
    int8_size_bytes: int
    size_reduction_pct: float
    fp32_accuracy: float
    int8_accuracy: float
    accuracy_delta: float
    fp32_macro_f1: float
    int8_macro_f1: float
    macro_f1_delta: float
    gate_passed: bool
    max_allowed_delta: float
    eval_samples: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _infer_ort(onnx_path: Path, x: np.ndarray, batch_size: int = 512) -> np.ndarray:
    sess = ort.InferenceSession(os.fspath(onnx_path), providers=["CPUExecutionProvider"])
    preds: list[np.ndarray] = []
    for i in range(0, len(x), batch_size):
        logits = sess.run(["logits"], {"features": x[i : i + batch_size].astype(np.float32)})[0]
        preds.append(np.argmax(np.asarray(logits), axis=1))
    return np.concatenate(preds)


def quantize_onnx_model(
    fp32_path: Path,
    *,
    int8_path: Path | None = None,
    x_eval: np.ndarray | None = None,
    y_eval: np.ndarray | None = None,
    dataset_parquet: Path | None = None,
    max_acc_delta: float = 0.02,
    seed: int = 42,
) -> QuantizationResult:
    """Quantize an ONNX model to int8 and verify accuracy degradation stays within gate."""
    if not fp32_path.exists():
        raise FileNotFoundError(f"FP32 ONNX model not found: {fp32_path}")

    dest = int8_path or fp32_path.with_name(fp32_path.stem + "_int8.onnx")
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Quantize linear/MatMul/LSTM weights safely on CPU without unsupported ConvInteger fusion
    quantize_dynamic(
        model_input=os.fspath(fp32_path),
        model_output=os.fspath(dest),
        weight_type=QuantType.QInt8,
        op_types_to_quantize=["MatMul", "Gemm"],
    )

    prep_path = fp32_path.parent / "preprocessor.json"
    prep = json.loads(prep_path.read_text(encoding="utf-8")) if prep_path.exists() else {}

    if x_eval is None or y_eval is None:
        if dataset_parquet is not None and prep and "feature_names" in prep:
            contract = load_contract(str(prep.get("profile", "cicflow-v1")))
            df, _ = load_parquet_dataset(dataset_parquet)
            df = contract.canonicalize_dataframe(df)
            classes = [str(c) for c in prep["classes"]]
            cls_to_idx = {c: i for i, c in enumerate(classes)}
            df = df[df[contract.label_column].astype(str).isin(cls_to_idx)]
            # Sample deterministically from tail (holdout slice) balanced across classes
            rng = np.random.RandomState(seed)
            parts = []
            for _lbl, grp in df.groupby(contract.label_column):
                take = min(len(grp), max(100, 1000 // max(len(classes), 1)))
                parts.append(grp.tail(min(len(grp), take * 2)).sample(take, random_state=rng))
            import pandas as pd

            sub = pd.concat(parts, ignore_index=True)
            feat_cols = list(prep["feature_names"])
            x_raw = (
                sub[feat_cols]
                .apply(pd.to_numeric, errors="coerce")
                .replace([np.inf, -np.inf], np.nan)
                .fillna(0.0)
                .to_numpy(dtype=np.float32)
            )
            mean = np.asarray(
                prep.get("mean", prep.get("scaler_mean", [0.0] * len(feat_cols))),
                dtype=np.float32,
            )
            scale = np.asarray(
                prep.get("scale", prep.get("scaler_scale", [1.0] * len(feat_cols))),
                dtype=np.float32,
            )
            scale = np.where(scale == 0.0, 1.0, scale)
            x_eval = (x_raw - mean) / scale
            clip_z = prep.get("clip_z")
            if clip_z is not None:
                x_eval = np.clip(x_eval, -float(clip_z), float(clip_z))
            x_eval = x_eval.astype(np.float32)
            y_eval = sub[contract.label_column].astype(str).map(cls_to_idx).to_numpy(dtype=np.int64)
        elif dataset_parquet is not None and prep:
            cfg = ExperimentConfig(
                name="quant_gate",
                mode="honest",
                dataset_parquet=os.fspath(dataset_parquet),
                profile=str(prep.get("profile", "cicflow-v1")),
                max_rows=4000,
                smote_in_train_only=False,
                seed=seed,
            )
            splits = prepare_splits(cfg)
            x_eval = splits.x_test[:1000]
            y_eval = splits.y_test[:1000]
        else:
            # Deterministic synthetic probe when no dataset file is supplied
            n_feat = int(prep.get("num_features", 76))
            n_cls = int(prep.get("num_classes", 3))
            rng = np.random.RandomState(seed)
            x_eval = rng.normal(size=(256, n_feat)).astype(np.float32)
            # Use fp32 predictions as reference pseudo-labels to verify quantization agreement
            y_eval = _infer_ort(fp32_path, x_eval) % n_cls

    fp32_pred = _infer_ort(fp32_path, x_eval)
    int8_pred = _infer_ort(dest, x_eval)

    fp32_acc = float(accuracy_score(y_eval, fp32_pred))
    int8_acc = float(accuracy_score(y_eval, int8_pred))
    _, _, fp32_f1, _ = precision_recall_fscore_support(
        y_eval, fp32_pred, average="macro", zero_division=0
    )
    _, _, int8_f1, _ = precision_recall_fscore_support(
        y_eval, int8_pred, average="macro", zero_division=0
    )
    acc_delta = abs(fp32_acc - int8_acc)
    f1_delta = abs(float(fp32_f1) - float(int8_f1))
    gate_ok = acc_delta <= max_acc_delta

    fp32_sz = fp32_path.stat().st_size
    int8_sz = dest.stat().st_size
    reduction = ((fp32_sz - int8_sz) / max(fp32_sz, 1)) * 100.0

    result = QuantizationResult(
        fp32_path=os.fspath(fp32_path),
        int8_path=os.fspath(dest),
        fp32_size_bytes=fp32_sz,
        int8_size_bytes=int8_sz,
        size_reduction_pct=round(reduction, 2),
        fp32_accuracy=round(fp32_acc, 6),
        int8_accuracy=round(int8_acc, 6),
        accuracy_delta=round(acc_delta, 6),
        fp32_macro_f1=round(float(fp32_f1), 6),
        int8_macro_f1=round(float(int8_f1), 6),
        macro_f1_delta=round(f1_delta, 6),
        gate_passed=gate_ok,
        max_allowed_delta=max_acc_delta,
        eval_samples=int(len(x_eval)),
    )
    (fp32_path.parent / "quant_summary.json").write_text(
        json.dumps(result.to_dict(), indent=2), encoding="utf-8"
    )
    return result

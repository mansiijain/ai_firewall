"""ONNX export and dynamic-shape numerical parity verification (zero pickles)."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import onnx
import onnxruntime as ort
import torch
from safetensors.torch import load_file as load_safetensors

from fogguard.models.neural import build_neural_model


@dataclass(frozen=True)
class OnnxExportResult:
    """Metadata and parity verification summary for an exported ONNX graph."""

    model: str
    onnx_path: str
    preprocessor_path: str
    num_features: int
    num_classes: int
    size_bytes: int
    opset_version: int
    dynamic_shapes_ok: bool
    max_abs_diff_vs_pytorch: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def export_run_to_onnx(
    run_dir: Path,
    *,
    out_path: Path | None = None,
    opset_version: int = 17,
    parity_atol: float = 1e-3,
) -> OnnxExportResult:
    """Export a safetensors checkpoint + preprocessor.json to validated dynamic-batch ONNX."""
    prep_path = run_dir / "preprocessor.json"
    weights_path = run_dir / "model.safetensors"
    if not prep_path.exists() or not weights_path.exists():
        raise FileNotFoundError(
            f"Expected preprocessor.json and model.safetensors inside {run_dir}"
        )

    prep = json.loads(prep_path.read_text(encoding="utf-8"))
    model_name = str(prep["model"])
    num_features = int(prep["num_features"])
    num_classes = int(prep["num_classes"])

    model = build_neural_model(model_name, num_features=num_features, num_classes=num_classes)
    model.load_state_dict(load_safetensors(os.fspath(weights_path)))
    model.eval()

    onnx_dest = out_path or (run_dir / "model.onnx")
    onnx_dest.parent.mkdir(parents=True, exist_ok=True)
    # Copy preprocessor alongside ONNX if exported to a different directory
    if onnx_dest.parent.resolve() != run_dir.resolve():
        (onnx_dest.parent / "preprocessor.json").write_text(
            prep_path.read_text(encoding="utf-8"), encoding="utf-8"
        )
        summary_src = run_dir / "run_summary.json"
        if summary_src.exists():
            (onnx_dest.parent / "run_summary.json").write_text(
                summary_src.read_text(encoding="utf-8"), encoding="utf-8"
            )

    dummy = torch.zeros(2, num_features, dtype=torch.float32)
    torch.onnx.export(
        model,
        (dummy,),
        os.fspath(onnx_dest),
        export_params=True,
        opset_version=opset_version,
        do_constant_folding=True,
        input_names=["features"],
        output_names=["logits"],
        dynamic_axes={"features": {0: "batch_size"}, "logits": {0: "batch_size"}},
        dynamo=False,
    )

    loaded_onnx = onnx.load(os.fspath(onnx_dest))
    onnx.checker.check_model(loaded_onnx)

    sess = ort.InferenceSession(os.fspath(onnx_dest), providers=["CPUExecutionProvider"])
    rng = np.random.RandomState(42)
    max_diff = 0.0
    for bs in (1, 4, 16):
        x_np = rng.normal(size=(bs, num_features)).astype(np.float32)
        with torch.no_grad():
            pt_out = model(torch.from_numpy(x_np)).numpy()
        ort_out = np.asarray(sess.run(["logits"], {"features": x_np})[0], dtype=np.float32)
        if ort_out.shape != (bs, num_classes):
            raise RuntimeError(f"Dynamic shape mismatch for batch={bs}: got {ort_out.shape}")
        max_diff = max(max_diff, float(np.max(np.abs(pt_out - ort_out))))

    if max_diff > parity_atol:
        raise RuntimeError(
            f"ONNX numerical divergence {max_diff:.6f} exceeded tolerance {parity_atol}"
        )

    return OnnxExportResult(
        model=model_name,
        onnx_path=os.fspath(onnx_dest),
        preprocessor_path=os.fspath(onnx_dest.parent / "preprocessor.json"),
        num_features=num_features,
        num_classes=num_classes,
        size_bytes=onnx_dest.stat().st_size,
        opset_version=opset_version,
        dynamic_shapes_ok=True,
        max_abs_diff_vs_pytorch=round(max_diff, 8),
    )

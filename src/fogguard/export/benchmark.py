"""CPU edge inference latency, throughput, and memory footprint benchmarking."""

from __future__ import annotations

import json
import os
import platform
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import torch
from safetensors.torch import load_file as load_safetensors

from fogguard.models.neural import build_neural_model


def _bench_callable(
    fn: Any, x_single: np.ndarray, x_batch: np.ndarray, *, runs: int = 120
) -> dict[str, float]:
    # Warmup
    for _ in range(10):
        fn(x_single)

    lats_ms: list[float] = []
    tracemalloc.start()
    for _ in range(runs):
        t0 = time.perf_counter()
        fn(x_single)
        lats_ms.append((time.perf_counter() - t0) * 1000.0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    lats_sorted = sorted(lats_ms)
    p50 = lats_sorted[len(lats_sorted) // 2]
    p95 = lats_sorted[min(len(lats_sorted) - 1, int(round(0.95 * (len(lats_sorted) - 1))))]
    p99 = lats_sorted[min(len(lats_sorted) - 1, int(round(0.99 * (len(lats_sorted) - 1))))]

    # Batch throughput measurement
    batch_iters = 40
    for _ in range(5):
        fn(x_batch)
    t_b0 = time.perf_counter()
    for _ in range(batch_iters):
        fn(x_batch)
    elapsed_b = max(time.perf_counter() - t_b0, 1e-6)
    throughput = (len(x_batch) * batch_iters) / elapsed_b

    return {
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "p99_ms": round(p99, 3),
        "throughput_flows_per_sec": round(throughput, 1),
        "peak_traced_kb": round(peak_bytes / 1024.0, 2),
    }


def benchmark_edge_models(
    bundle_dir: Path,
    *,
    lite_dir: Path | None = None,
    runs: int = 120,
    batch_size: int = 64,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Benchmark PyTorch fp32, ONNX fp32, ONNX int8, and optional lite model on CPU."""
    prep = json.loads((bundle_dir / "preprocessor.json").read_text(encoding="utf-8"))
    n_feat = int(prep["num_features"])
    n_cls = int(prep["num_classes"])
    model_name = str(prep["model"])

    rng = np.random.RandomState(42)
    x_single = rng.normal(size=(1, n_feat)).astype(np.float32)
    x_batch = rng.normal(size=(batch_size, n_feat)).astype(np.float32)

    runtimes: list[dict[str, Any]] = []

    # 1. PyTorch FP32
    weights_path = bundle_dir / "model.safetensors"
    if weights_path.exists():
        pt_model = build_neural_model(model_name, num_features=n_feat, num_classes=n_cls)
        pt_model.load_state_dict(load_safetensors(os.fspath(weights_path)))
        pt_model.eval()
        with torch.no_grad():
            res_pt = _bench_callable(
                lambda arr: pt_model(torch.from_numpy(arr)).numpy(),
                x_single,
                x_batch,
                runs=runs,
            )
        runtimes.append(
            {
                "runtime": f"pytorch_fp32 ({model_name})",
                "size_kb": round(weights_path.stat().st_size / 1024.0, 2),
                **res_pt,
            }
        )

    # 2. ONNX FP32 and INT8
    for label, fname in (("onnx_fp32", "model.onnx"), ("onnx_int8", "model_int8.onnx")):
        opath = bundle_dir / fname
        if opath.exists():
            sess = ort.InferenceSession(os.fspath(opath), providers=["CPUExecutionProvider"])
            res_ort = _bench_callable(
                lambda arr, s=sess: s.run(["logits"], {"features": arr})[0],
                x_single,
                x_batch,
                runs=runs,
            )
            runtimes.append(
                {
                    "runtime": f"{label} ({model_name})",
                    "size_kb": round(opath.stat().st_size / 1024.0, 2),
                    **res_ort,
                }
            )

    # 3. Optional Osmotic Lite ONNX
    if lite_dir is not None:
        lite_prep = json.loads((lite_dir / "preprocessor.json").read_text(encoding="utf-8"))
        for label, fname in (
            ("onnx_lite_fp32", "model.onnx"),
            ("onnx_lite_int8", "model_int8.onnx"),
        ):
            opath = lite_dir / fname
            if opath.exists():
                sess = ort.InferenceSession(os.fspath(opath), providers=["CPUExecutionProvider"])
                res_lite = _bench_callable(
                    lambda arr, s=sess: s.run(["logits"], {"features": arr})[0],
                    x_single,
                    x_batch,
                    runs=runs,
                )
                runtimes.append(
                    {
                        "runtime": f"{label} ({lite_prep.get('model', 'lite')})",
                        "size_kb": round(opath.stat().st_size / 1024.0, 2),
                        **res_lite,
                    }
                )

    fastest_p95 = min((r["p95_ms"] for r in runtimes), default=999.0)
    max_tput = max((r["throughput_flows_per_sec"] for r in runtimes), default=0.0)
    report: dict[str, Any] = {
        "executed_at": datetime.now(UTC).isoformat(),
        "hardware": (
            f"{platform.processor() or platform.machine()} ({os.cpu_count()} logical cores)"
        ),
        "onnxruntime_version": ort.__version__,
        "torch_version": torch.__version__,
        "num_features": n_feat,
        "batch_size_throughput": batch_size,
        "targets": {
            "p95_under_50ms": fastest_p95 < 50.0,
            "best_p95_ms": fastest_p95,
            "throughput_ge_2000_fps": max_tput >= 2000.0,
            "best_throughput_fps": max_tput,
        },
        "runtimes": runtimes,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report

"""Edge model export, int8 quantization, signing, model cards, registry, and benchmarks."""

from fogguard.export.benchmark import benchmark_edge_models
from fogguard.export.model_card import generate_model_card
from fogguard.export.onnx_export import OnnxExportResult, export_run_to_onnx
from fogguard.export.quantize import QuantizationResult, quantize_onnx_model
from fogguard.export.registry import ModelRegistry, RegisteredModel
from fogguard.export.signing import (
    KeyPairPaths,
    ensure_signing_keypair,
    sign_artifact_bundle,
    verify_artifact_bundle,
)

__all__ = [
    "KeyPairPaths",
    "ModelRegistry",
    "OnnxExportResult",
    "QuantizationResult",
    "RegisteredModel",
    "benchmark_edge_models",
    "ensure_signing_keypair",
    "export_run_to_onnx",
    "generate_model_card",
    "quantize_onnx_model",
    "sign_artifact_bundle",
    "verify_artifact_bundle",
]

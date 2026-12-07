# ADR 0003: Pickle-Free Model & Preprocessor Artifacts

- **Status**: Accepted
- **Date**: 2026-12-07

## Context
Deserializing Python `pickle` / `joblib` files across untrusted or physically exposed Fog nodes introduces arbitrary code execution risks.

## Decision
All new FogGuard model weights and preprocessors export exclusively as:
- `safetensors` (PyTorch weights),
- `ONNX` (`fp32` and quantized `int8` inference graphs), and
- typed `JSON` metadata/scaler/encoder contracts (`mean`, `std`, class labels, feature contract SHA-256).
Every exported artifact is signed with Ed25519 (and `cosign` for OCI artifacts) and verified before load.

## Consequences
- Zero `pickle.load` or unsafe `torch.load(..., weights_only=False)` in `src/fogguard/`.

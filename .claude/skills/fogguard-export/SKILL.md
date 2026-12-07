---
name: fogguard-export
description: Export FogGuard models to dynamic-batch ONNX, quantize to INT8, sign with Ed25519, and benchmark CPU edge speed.
---

# fogguard-export

Produce zero-pickle ONNX FP32 and QInt8 edge models gated by calibration and accuracy-delta checks.

## Commands

```bash
uv run fogguard export onnx --model dcnn_bilstm
uv run fogguard export quantize artifacts/export/dcnn_bilstm.onnx
uv run fogguard export bench
```

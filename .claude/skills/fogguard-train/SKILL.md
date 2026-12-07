---
name: fogguard-train
description: Train seeded deep-learning and baseline IDS models cleanly using safetensors and MLflow.
---

# fogguard-train

Train `DCNNBiLSTM`, `DCNNBiLSTMAttn`, `DCNNBiLSTMLite`, and baseline architectures without pickle checkpoints.

## Commands

```bash
uv run fogguard train run configs/experiments/honest_dcnn_bilstm.yaml
uv run fogguard train sweep --config configs/experiments/honest_dcnn_bilstm.yaml --trials 10
```

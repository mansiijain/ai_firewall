---
name: fogguard-eval
description: Run multi-seed evaluation, calibration, bootstrap CIs, and paper-vs-honest model comparisons.
---

# fogguard-eval

Evaluate trained IDS models on real or synthetic holdouts and compare Paper B vs honest leakage-free pipelines.

## Commands

```bash
uv run fogguard eval run configs/experiments/honest_dcnn_bilstm.yaml
uv run fogguard eval compare --dataset cicids2018
```

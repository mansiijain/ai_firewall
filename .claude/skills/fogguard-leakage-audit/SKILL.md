---
name: fogguard-leakage-audit
description: Audit datasets and splits for duplicates, shortcut features, shuffled-label sanity, and timing leakage.
---

# fogguard-leakage-audit

Verify zero cross-split duplicate leakage and shuffled-label baseline collapse before promoting models.

## Commands

```bash
uv run fogguard eval audit configs/experiments/honest_dcnn_bilstm.yaml
```

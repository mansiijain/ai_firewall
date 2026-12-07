---
name: fogguard-place-sim
description: Simulate Paper A P2 Cloud-IoT placement strategies and MAPE self-adaptation under failures.
---

# fogguard-place-sim

Benchmark all 8 Fog placement strategies under node churn and 24-hour cloud disconnection.

## Commands

```bash
uv run fogguard sim run --strategy security_aware --nodes 30 --flows 300
uv run fogguard sim compare --nodes 30 --flows 300
```

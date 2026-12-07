---
name: fogguard-workflow-run
description: Execute compiled FogGuard FaaS workflows over the Trilemma-compliant pub/sub orchestrator.
---

# fogguard-workflow-run

Invoke a signed workflow execution plan over local async pub/sub or OpenFaaS gateway adapters in safe observe mode.

## Commands

```bash
uv run fogguard workflow run artifacts/workflows/detect-and-respond.plan.json --osmotic auto --dry-run
```

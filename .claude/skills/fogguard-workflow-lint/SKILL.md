---
name: fogguard-workflow-lint
description: Statically type-check, IFC-check, and Trilemma-check FogGuard workflows with optional SARIF/signing.
---

# fogguard-workflow-lint

Run Anzer structural subtyping, Bell-LaPadula/Biba lattice IFC, cycle budgets, and Trilemma rules.

## Commands

```bash
uv run fogguard workflow lint workflows/detect-and-respond.yaml --sarif artifacts/workflows/detect-and-respond.sarif
uv run fogguard workflow compile workflows/detect-and-respond.yaml
uv run fogguard workflow sign artifacts/workflows/detect-and-respond.plan.json
```

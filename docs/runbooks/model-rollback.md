# Runbook: Production Model Rollback

## Trigger Condition
- Sustained drift alert (`fogguard_drift_psi > 0.25`), unexpected false-positive spike, or tampered/failing ONNX signature gate.

## Actions
1. Inspect active production/canary models in the registry:
   ```bash
   uv run fogguard model list
   ```
2. Immediately roll back production stage to the previous archived production model:
   ```bash
   uv run fogguard model rollback --reason "Drift threshold exceeded in production window" --json
   ```
3. Confirm restored model signature and registry audit history:
   ```bash
   uv run fogguard model list --json
   ```
4. Re-run in-process smoke scoring against verified workflow:
   ```bash
   uv run fogguard deploy local --in-process --smoke --count 10
   ```

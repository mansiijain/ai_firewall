# Runbook: Cloud Partition / 24h Disconnect Fallback

## Trigger Condition
- Loss of Cloud link (`cloud-audit` unreachable), OpenFaaS Cloud gateway timeout, or Prometheus `FogGuardLatencyBudgetBreach` alert.

## Actions
1. Activate osmotic lightweight inference (`lite` ONNX INT8 `DCNNBiLSTMLite` at Edge) to keep inference `p95 < 1 ms` while freeing Edge CPU/RAM:
   ```bash
   uv run fogguard workflow run artifacts/workflows/detect-and-respond.plan.json --osmotic lite --dry-run
   ```
2. Verify autonomous Security-Aware Edge/Fog placement behavior under partition:
   ```bash
   uv run fogguard sim run --strategy security_aware --nodes 30 --flows 150
   ```
3. Inspect local runtime ledger (`artifacts/runtime_api/audit.jsonl`) — Edge nodes buffer signed receipts and hash-chained events locally while disconnected, and verify once link restores.

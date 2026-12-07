# Runbook: Audit Log Tamper or Checkpoint Mismatch

## Trigger Condition
- `fogguard audit verify` exits non-zero, `verify_audit_ledger` MCP tool reports `ok: false`, or Prometheus fires a critical tamper alert.

## Immediate Containment Actions
1. Engage the enforcement kill switch immediately so compromised hosts or ledgers cannot issue further active rules:
   ```bash
   uv run fogguard enforcement disable --driver virtual --reason "Audit verification failure"
   ```
2. Capture full diagnostic output (exact breaking `seq`, hash mismatch, or checkpoint truncation):
   ```bash
   uv run fogguard audit verify artifacts/runtime_api/audit.jsonl \
     --pub-key artifacts/runtime_api/keys/fogguard_ed25519.pub.pem \
     --checkpoint artifacts/runtime_api/audit.checkpoint.json --json
   ```
3. Tail preceding uncorrupted entries for incident timeline reconstruction:
   ```bash
   uv run fogguard audit tail artifacts/runtime_api/audit.jsonl --lines 25
   ```
4. Rotate Ed25519 signing keys (`artifacts/runtime_api/keys/`), preserve the tampered log read-only for forensics, and re-seed from last externally archived checkpoint.

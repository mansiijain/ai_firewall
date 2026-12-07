# Runbook: Emergency Kill Switch & Rule Flush

## Trigger Condition
- False-positive blocking in an active enforcement window, runaway rate-limiter firing, or corrupted policy state.

## Immediate Operator Actions (< 30 seconds)
1. Engage the persistent kill switch via CLI (flushes `fogguard_*` / `FOGGUARD_*` tables without altering system firewall chains):
   ```bash
   uv run fogguard enforcement disable --driver nftables --execute --reason "Emergency incident halt"
   ```
   For virtual/non-root inspection or API-driven environments:
   ```bash
   uv run fogguard enforcement disable --driver virtual --reason "Emergency incident halt"
   ```
2. Or via authenticated REST API (`approve:enforce` RBAC role required):
   ```bash
   curl -X POST http://127.0.0.1:8000/api/v1/enforcement/kill-switch \
     -H "Authorization: Bearer $FOGGUARD_ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"reason": "Emergency incident halt"}'
   ```
3. Verify persistent `kill_switch_active: true` and zero active rules:
   - For CLI-managed state (Step 1):
     ```bash
     uv run fogguard enforcement status --json
     ```
   - For API-managed runtime state (Step 2):
     ```bash
     uv run fogguard enforcement status --state artifacts/runtime_api/enforcement_state.json --json
     # Or query http://127.0.0.1:8000/api/v1/enforcement/status
     ```

## Recovery
- Switch back safely to observe-only mode after root cause remediation before clearing `kill_switch_active`.

---
name: fogguard-audit-verify
description: Cryptographically verify tamper-evident SHA-256 hash chains, Ed25519 signatures, and checkpoints.
---

# fogguard-audit-verify

Verify end-to-end cryptographic chain integrity and tail recent security events from the audit ledger.

## Commands

```bash
uv run fogguard audit verify artifacts/runtime_api/audit.jsonl --pub-key artifacts/runtime_api/keys/fogguard_ed25519.pub.pem --checkpoint artifacts/runtime_api/audit.checkpoint.json
uv run fogguard audit tail artifacts/runtime_api/audit.jsonl --lines 10
```

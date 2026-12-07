---
name: fogguard-enforce-status
description: Inspect declarative firewall policy profiles and guarded enforcement agent posture.
---

# fogguard-enforce-status

Verify active enforcement posture, blast-radius limits, CIDR allowlists, active TTL rules, and pending approvals.

## Commands

```bash
uv run fogguard policy show policies/observe-only.yaml
uv run fogguard enforcement status --json
```

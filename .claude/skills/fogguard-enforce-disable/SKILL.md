---
name: fogguard-enforce-disable
description: Engage emergency kill switch and flush all FogGuard-managed firewall rules safely.
---

# fogguard-enforce-disable

Immediately pause active enforcement, flush `FOGGUARD_*`/`fogguard_*` tables or chains, and record an audit entry.

## Commands

```bash
uv run fogguard enforcement disable --driver virtual --reason "Emergency operator halt"
```

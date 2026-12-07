---
name: fogguard-bootstrap
description: Bootstrap the FogGuard workspace and run system readiness verification.
---

# fogguard-bootstrap

Initialize Python 3.11 dependencies, virtual environment, and verify repo health.

## Commands

```bash
make bootstrap
uv run fogguard doctor
```

## Success Criteria
- `uv sync --all-groups` installs all pinned runtime and dev tools.
- `uv run fogguard doctor` reports `healthy=True` with zero required failures.

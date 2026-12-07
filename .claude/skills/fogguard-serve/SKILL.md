---
name: fogguard-serve
description: Start the FogGuard FastAPI control plane, WebSocket telemetry stream, and React SecOps console.
---

# fogguard-serve

Launch FogGuard in default observe-only mode locally via Uvicorn or Docker Compose.

## Commands

```bash
uv run fogguard serve --host 127.0.0.1 --port 8000
uv run fogguard deploy local --in-process --smoke
```

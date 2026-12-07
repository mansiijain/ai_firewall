"""OpenFaaS-compatible and standalone HTTP/ASGI handler for FogGuard FaaS workers."""

from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any

from fastapi import FastAPI, HTTPException

from fogguard.functions.registry import (
    InvocationContext,
    OsmoticVariant,
    build_default_function_registry,
)


def _normalize_fn_name(raw_name: str) -> str:
    clean = raw_name.strip().lower()
    if clean.startswith("fogguard-"):
        clean = clean[len("fogguard-") :]
    return clean


def create_worker_app(default_stage: str | None = None) -> FastAPI:
    """Create HTTP FaaS worker ASGI app exposing /_/health, /healthz, and POST /{stage}."""
    stage = _normalize_fn_name(default_stage or os.environ.get("FOGGUARD_STAGE", "infer"))
    registry = build_default_function_registry()
    shared_cache: dict[str, Any] = {}

    app = FastAPI(title=f"FogGuard FaaS Worker ({stage})")

    @app.get("/healthz")
    @app.get("/_/health")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "stage": stage}

    async def _invoke(fn_name: str, body: dict[str, Any]) -> dict[str, Any]:
        target = _normalize_fn_name(fn_name)
        handler = registry.get(target)
        if handler is None:
            raise HTTPException(status_code=404, detail=f"Unknown function stage: {target}")
        raw_ctx = body.get("context", {}) if isinstance(body, dict) else {}
        payload = body.get("payload", body) if isinstance(body, dict) else {}
        osmotic_raw = str(
            raw_ctx.get("osmotic_variant") or os.environ.get("FOGGUARD_OSMOTIC_VARIANT", "full")
        ).lower()
        osmotic: OsmoticVariant = "lite" if osmotic_raw == "lite" else "full"
        ctx = InvocationContext(
            correlation_id=str(raw_ctx.get("correlation_id") or uuid.uuid4().hex),
            stage_id=str(raw_ctx.get("stage_id") or target),
            security_label=str(raw_ctx.get("security_label") or "INTERNAL"),
            integrity_level=str(raw_ctx.get("integrity_level") or "UNTRUSTED"),
            osmotic_variant=osmotic,
            dry_run=bool(raw_ctx.get("dry_run", True)),
            tenant_id=str(raw_ctx.get("tenant_id") or "default"),
            model_cache=shared_cache,
        )
        output = await handler(dict(payload), ctx)
        return {"stage": target, "correlation_id": ctx.correlation_id, "output": output}

    @app.post("/")
    async def invoke_default(body: dict[str, Any]) -> dict[str, Any]:
        return await _invoke(stage, body)

    @app.post("/function/{fn_name}")
    async def invoke_named(fn_name: str, body: dict[str, Any]) -> dict[str, Any]:
        return await _invoke(fn_name, body)

    return app


def handle(event: Any, _context: Any = None) -> dict[str, Any]:
    """OpenFaaS python3-http style synchronous entrypoint."""
    stage = _normalize_fn_name(os.environ.get("FOGGUARD_STAGE", "infer"))
    registry = build_default_function_registry()
    handler = registry.get(stage)
    if handler is None:
        raise ValueError(f"Unknown FOGGUARD_STAGE: {stage}")
    payload = event if isinstance(event, dict) else {}
    ctx = InvocationContext(correlation_id=uuid.uuid4().hex, stage_id=stage, dry_run=True)

    async def _run() -> dict[str, Any]:
        return await handler(payload, ctx)

    return asyncio.run(_run())

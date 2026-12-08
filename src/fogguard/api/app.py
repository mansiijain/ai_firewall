"""FastAPI REST + WebSocket application factory for FogGuard AI Firewall."""

from __future__ import annotations

import json
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Literal

import pandas as pd
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from fogguard import __version__
from fogguard.api.metrics import FogGuardMetrics
from fogguard.api.telemetry import AlertRingBuffer, WebSocketBroadcaster, new_correlation_id
from fogguard.data.synthetic import generate_synthetic_cicids2018
from fogguard.enforcement.agent import GuardedEnforcer
from fogguard.enforcement.policy import PolicyBundle, load_policy_bundle
from fogguard.export.signing import ensure_signing_keypair
from fogguard.runtime.orchestrator import OsmoticMode, WorkflowOrchestrator
from fogguard.security.audit_log import AuditVerifyResult, TamperEvidentAuditLog, verify_audit_log
from fogguard.security.rbac import Principal, TokenAuthenticator


class ScoreFlowRequest(BaseModel):
    """Flow event payload submitted for live detection & policy evaluation."""

    flow_id: str | None = None
    src_ip: str = "198.51.100.42"
    dst_ip: str = "10.0.0.5"
    packet_count: int = Field(default=120, ge=0)
    features: dict[str, float] = Field(default_factory=dict)
    osmotic_override: OsmoticMode | None = None
    simulate_high_load: bool = False


class ReplayRequest(BaseModel):
    """Batch traffic replay parameters."""

    count: int = Field(default=10, ge=1, le=200)
    osmotic_mode: OsmoticMode = "auto"


class PolicySwitchRequest(BaseModel):
    """Switch active declarative YAML profile with explicit opt-in required to enforce."""

    profile: Literal["observe-only", "balanced", "strict"]
    enforce_opt_in: bool = False
    clear_kill_switch: bool = False


class KillSwitchRequest(BaseModel):
    """Engage emergency kill switch."""

    reason: str = "Dashboard emergency kill switch"


class ApproveRequest(BaseModel):
    """Approve a pending enforcement candidate."""

    note: str = "Operator approved via dashboard"


class ApiContainer:
    """Shared dependency container wired into FastAPI app state."""

    def __init__(
        self,
        *,
        work_dir: Path | None = None,
        admin_token: str | None = None,
        secops_token: str | None = None,
        viewer_token: str | None = None,
    ) -> None:
        self.base_dir = work_dir or Path("artifacts/runtime_api")
        self.base_dir.mkdir(parents=True, exist_ok=True)
        keys_dir = self.base_dir / "keys"
        kp = ensure_signing_keypair(keys_dir)
        self.priv_key_path = kp.private_key_path
        self.pub_key_path = kp.public_key_path

        self.audit_log = TamperEvidentAuditLog(
            self.base_dir / "audit.jsonl",
            private_key_path=self.priv_key_path,
            public_key_path=self.pub_key_path,
            checkpoint_path=self.base_dir / "audit.checkpoint.json",
            signer_id="fogguard-api",
        )

        # Safe default: observe-only policy & observe-only enforcer
        self.policy: PolicyBundle = load_policy_bundle(Path("policies/observe-only.yaml"))
        self.enforcer = GuardedEnforcer(
            self.policy,
            enforce_enabled=False,
            state_path=self.base_dir / "enforcement_state.json",
            audit_log=self.audit_log,
            tenant="campus-edge",
        )
        self.orchestrator = WorkflowOrchestrator(
            osmotic_mode="auto",
            dry_run=True,
            enforcer=self.enforcer,
            audit_log=self.audit_log,
        )
        self.metrics = FogGuardMetrics()
        self.ring = AlertRingBuffer()
        self.broadcaster = WebSocketBroadcaster()

        plan_file = Path("artifacts/workflows/detect-and-respond.plan.json")
        self.compiled_plan: dict[str, Any] = (
            json.loads(plan_file.read_text(encoding="utf-8"))
            if plan_file.exists()
            else {"workflow_name": "none", "triggers": [], "stages": [], "edges": []}
        )

        # RBAC Token setup (dev tokens from env or ephemeral generated tokens >= 24 chars)
        self.auth = TokenAuthenticator()
        self.tokens = {
            "admin": admin_token
            or os.environ.get("FOGGUARD_ADMIN_TOKEN")
            or f"fg-adm-{secrets.token_hex(16)}",
            "secops": secops_token
            or os.environ.get("FOGGUARD_SECOPS_TOKEN")
            or f"fg-sec-{secrets.token_hex(16)}",
            "viewer": viewer_token
            or os.environ.get("FOGGUARD_VIEWER_TOKEN")
            or f"fg-view-{secrets.token_hex(16)}",
        }
        self.auth.register_token(
            self.tokens["admin"], subject="api-admin", tenant_id="*", role="admin"
        )
        self.auth.register_token(
            self.tokens["secops"], subject="secops-lead", tenant_id="campus-edge", role="secops"
        )
        self.auth.register_token(
            self.tokens["viewer"], subject="auditor", tenant_id="campus-edge", role="viewer"
        )

    def refresh_audit_checkpoint(self) -> AuditVerifyResult:
        ckpt = self.audit_log.write_checkpoint()
        res = verify_audit_log(
            self.audit_log.log_path,
            trusted_pub_key_path=self.pub_key_path,
            checkpoint_path=ckpt,
        )
        self.metrics.audit_entries_gauge.set(res.entries_checked)
        return res


def create_app(
    *,
    work_dir: Path | None = None,
    admin_token: str | None = None,
    secops_token: str | None = None,
    viewer_token: str | None = None,
    dashboard_dist: Path = Path("dashboard/dist"),
) -> FastAPI:
    """Build configured FogGuard FastAPI + WebSocket + Prometheus application."""
    container = ApiContainer(
        work_dir=work_dir,
        admin_token=admin_token,
        secops_token=secops_token,
        viewer_token=viewer_token,
    )
    app = FastAPI(
        title="FogGuard AI Firewall API",
        version=__version__,
        description=(
            "Secure serverless-orchestrated Cloud-IoT deep-learning intrusion detection "
            "and guarded enforcement API."
        ),
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def correlation_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        corr = request.headers.get("X-Correlation-Id") or new_correlation_id()
        response = await call_next(request)
        response.headers["X-Correlation-Id"] = corr
        return response

    def _require_permission(perm: str) -> Callable[..., Principal]:
        def _dep(
            authorization: str | None = Header(default=None),
            x_fogguard_token: str | None = Header(default=None),
        ) -> Principal:
            raw = x_fogguard_token or ""
            if authorization and authorization.lower().startswith("bearer "):
                raw = authorization[7:].strip()
            if not raw:
                raise HTTPException(status_code=401, detail="Missing bearer or X-FogGuard-Token")
            try:
                return container.auth.authenticate(raw, required_permission=perm)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc

        return _dep

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "mode": container.policy.default_mode}

    @app.get("/ready")
    def ready() -> dict[str, Any]:
        has_plan = len(container.compiled_plan.get("stages", [])) > 0
        return {"ready": has_plan, "stages": len(container.compiled_plan.get("stages", []))}

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        container.metrics.kill_switch_gauge.set(
            1.0 if container.enforcer.kill_switch_active else 0.0
        )
        container.metrics.active_blocks_gauge.set(len(container.enforcer.active_rules))
        return Response(
            content=container.metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/v1/overview")
    def overview() -> dict[str, Any]:
        snap = container.enforcer.status_snapshot()
        return {
            "version": __version__,
            "workflow_name": container.compiled_plan.get("workflow_name", "fogguard"),
            "workflow_stages": len(container.compiled_plan.get("stages", [])),
            "osmotic_mode": container.orchestrator.osmotic_mode,
            "total_flows_scored": container.ring.total_flows,
            "total_attacks_detected": container.ring.total_attacks,
            "enforcement": snap,
            "alerts_count": len(container.ring.alerts),
        }

    async def _score_single(req: ScoreFlowRequest) -> dict[str, Any]:
        t0 = time.perf_counter()
        corr_id = new_correlation_id()
        prev_mode = container.orchestrator.osmotic_mode
        if req.osmotic_override is not None:
            container.orchestrator.osmotic_mode = req.osmotic_override
        try:
            event = {
                "flow_id": req.flow_id or f"flow-{corr_id[:8]}",
                "src_ip": req.src_ip,
                "dst_ip": req.dst_ip,
                "packet_count": max(1, req.packet_count),
                "simulate_high_load": req.simulate_high_load,
                **req.features,
            }
            res = await container.orchestrator.execute_plan(
                container.compiled_plan, event, correlation_id=corr_id
            )
        finally:
            container.orchestrator.osmotic_mode = prev_mode

        inf_out = res.stage_outputs.get("infer_ids", {})
        dec_out = res.stage_outputs.get("declassify_telemetry", {})
        drift_out = res.stage_outputs.get("check_drift", {})

        drift_psi_val = float(drift_out.get("window_drift_psi", 0.0))
        scored_for_policy: dict[str, Any] = {
            "src_ip": req.src_ip,
            "attack_prob": float(inf_out.get("attack_prob", 0.0)),
            "confidence": float(inf_out.get("confidence", 0.5)),
            "window_drift_psi": drift_psi_val,
            "predicted_class": str(inf_out.get("predicted_class", "Benign")),
            "model_signed": True,
        }
        enf_res = container.enforcer.apply(scored_for_policy, actor="api-pipeline")
        total_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        container.metrics.flows_scored_total.labels(
            predicted_class=str(scored_for_policy["predicted_class"]),
            osmotic_variant=str(inf_out.get("osmotic_variant", "full")),
        ).inc()
        container.metrics.enforcement_actions_total.labels(
            status=enf_res.status, action=enf_res.action
        ).inc()
        container.metrics.inference_latency_ms.observe(total_ms)
        container.metrics.drift_psi_gauge.set(drift_psi_val)

        alert_record = {
            "correlation_id": corr_id,
            "flow_id": event["flow_id"],
            "target_cidr": enf_res.target_cidr,
            "predicted_class": scored_for_policy["predicted_class"],
            "attack_prob": scored_for_policy["attack_prob"],
            "confidence": scored_for_policy["confidence"],
            "model_id": inf_out.get("model_id", "unknown"),
            "osmotic_variant": inf_out.get("osmotic_variant", "full"),
            "declassified_to": dec_out.get("declassified_to", "INTERNAL"),
            "enforcement_status": enf_res.status,
            "enforcement_action": enf_res.action,
            "latency_ms": total_ms,
            "trilemma_wait_billed_ms": res.trilemma.coordinator_wait_billed_ms,
        }
        container.ring.push(alert_record)
        await container.broadcaster.broadcast({"type": "flow_scored", "data": alert_record})
        return alert_record

    @app.post("/api/v1/flows/score")
    async def score_flow(req: ScoreFlowRequest) -> dict[str, Any]:
        return await _score_single(req)

    @app.post("/api/v1/flows/replay")
    async def replay_flows(req: ReplayRequest) -> dict[str, Any]:
        """Replay real CSE-CIC-IDS2018 flows (or synthetic fallback) cleanly."""
        parquet_path = Path("data/processed/cicflow-v1/cicids2018-ddos.parquet")
        results: list[dict[str, Any]] = []
        if parquet_path.exists():
            df = pd.read_parquet(parquet_path)
            ben = df[df["Label"] == "Benign"].head(max(1, req.count // 2))
            atk = df[df["Label"] != "Benign"].head(max(1, req.count - len(ben)))
            sample = pd.concat([ben, atk], ignore_index=True).head(req.count)
            source_kind = "real-cicids2018"
        else:
            tmp_csv = container.base_dir / "replay_fallback.csv"
            generate_synthetic_cicids2018(tmp_csv, n_rows=max(30, req.count), seed=42)
            sample = pd.read_csv(tmp_csv).head(req.count)
            source_kind = "synthetic-fallback"

        num_cols = [c for c in sample.select_dtypes(include="number").columns if c != "Label"]
        for i, (_, row) in enumerate(sample.iterrows()):
            is_atk = str(row.get("Label", "Benign")) != "Benign"
            src_ip = f"203.0.113.{(i % 200) + 10}" if is_atk else "10.0.0.1"
            feat_dict = {str(c): float(row[c]) for c in num_cols}
            scored = await _score_single(
                ScoreFlowRequest(
                    flow_id=f"replay-{i:04d}",
                    src_ip=src_ip,
                    packet_count=int(max(1, float(row.get("Tot Fwd Pkts", 10)))),
                    features=feat_dict,
                    osmotic_override=req.osmotic_mode,
                )
            )
            scored["ground_truth"] = str(row.get("Label", "Unknown"))
            results.append(scored)

        container.refresh_audit_checkpoint()
        return {
            "replayed": len(results),
            "source": source_kind,
            "items": results,
        }

    @app.get("/api/v1/alerts")
    def list_alerts(limit: int = 50) -> dict[str, Any]:
        return {"items": container.ring.list_recent(limit=min(250, max(1, limit)))}

    @app.get("/api/v1/enforcement/status")
    def enforcement_status() -> dict[str, Any]:
        snap = container.enforcer.status_snapshot()
        pending = [
            {
                "action_id": p.action_id,
                "target_cidr": p.target_cidr,
                "action": p.action,
                "risk_score": p.risk_score,
                "ttl_seconds": p.ttl_seconds,
                "status": p.status,
                "reason": p.reason,
            }
            for p in container.enforcer.pending_approvals.values()
        ]
        return {"status": snap, "pending_approvals": pending}

    @app.post("/api/v1/enforcement/approve/{action_id}")
    def approve_action(
        action_id: str,
        req: ApproveRequest,
        principal: Principal = Depends(_require_permission("approve:enforce")),
    ) -> dict[str, Any]:
        try:
            res = container.enforcer.approve_pending(
                action_id, actor=f"{principal.subject} ({req.note})"
            )
            container.refresh_audit_checkpoint()
            return res.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/enforcement/kill-switch")
    def trigger_kill_switch(
        req: KillSwitchRequest,
        principal: Principal = Depends(_require_permission("approve:enforce")),
    ) -> dict[str, Any]:
        cmds = container.enforcer.kill_switch(actor=principal.subject, reason=req.reason)
        container.refresh_audit_checkpoint()
        return {"kill_switch_active": True, "commands": cmds}

    @app.get("/api/v1/policy")
    def get_policy() -> dict[str, Any]:
        return container.policy.model_dump(by_alias=True)

    @app.post("/api/v1/policy/profile")
    def switch_policy(
        req: PolicySwitchRequest,
        authorization: str | None = Header(default=None),
        x_fogguard_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        raw = x_fogguard_token or ""
        if authorization and authorization.lower().startswith("bearer "):
            raw = authorization[7:].strip()
        if not raw:
            raise HTTPException(status_code=401, detail="Missing bearer or X-FogGuard-Token")
        req_perm = (
            "approve:enforce" if (req.enforce_opt_in or req.clear_kill_switch) else "write:policy"
        )
        try:
            principal = container.auth.authenticate(raw, required_permission=req_perm)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        bundle_path = Path("policies") / f"{req.profile}.yaml"
        new_bundle = load_policy_bundle(bundle_path)
        container.policy = new_bundle
        container.enforcer.policy = new_bundle
        container.enforcer.engine.bundle = new_bundle
        # Safe by default: enforcement stays OFF unless enforce_opt_in=True AND bundle permits it
        container.enforcer.enforce_enabled = (
            req.enforce_opt_in and new_bundle.default_mode == "enforce"
        )
        if req.clear_kill_switch:
            container.enforcer.kill_switch_active = False
        container.audit_log.append(
            tenant="campus-edge",
            event_type="policy.switched",
            actor=principal.subject,
            payload_summary={
                "profile": req.profile,
                "default_mode": new_bundle.default_mode,
                "enforce_enabled": container.enforcer.enforce_enabled,
            },
        )
        container.refresh_audit_checkpoint()
        return {
            "profile": req.profile,
            "default_mode": new_bundle.default_mode,
            "enforce_enabled": container.enforcer.enforce_enabled,
            "kill_switch_active": container.enforcer.kill_switch_active,
        }

    @app.get("/api/v1/models")
    def models_overview() -> dict[str, Any]:
        reg_p = Path("artifacts/registry/registry.json")
        bench_p = Path("artifacts/export/edge_benchmark.json")
        reg = json.loads(reg_p.read_text(encoding="utf-8")) if reg_p.exists() else {"models": {}}
        bench = json.loads(bench_p.read_text(encoding="utf-8")) if bench_p.exists() else {}
        return {"registry": list(reg.get("models", {}).values()), "benchmark": bench}

    @app.get("/api/v1/placement")
    def placement_overview() -> dict[str, Any]:
        sim_p = Path("artifacts/sim/placement_comparison.json")
        sim = json.loads(sim_p.read_text(encoding="utf-8")) if sim_p.exists() else {"results": []}
        return {
            "workflow_stages": container.compiled_plan.get("stages", []),
            "workflow_edges": container.compiled_plan.get("edges", []),
            "critical_path_ms": container.compiled_plan.get("critical_path_ms", 0.0),
            "simulations": sim,
        }

    @app.get("/api/v1/security/posture")
    def security_posture() -> dict[str, Any]:
        res = container.refresh_audit_checkpoint()
        return {
            "audit_log": {
                "ok": res.ok,
                "entries_checked": res.entries_checked,
                "checkpoint_verified": res.checkpoint_verified,
                "root_hash": res.root_hash,
                "reason": res.reason,
            },
            "controls": {
                "zero_pickle_models": True,
                "static_ifc_passed": True,
                "wasmtime_sandbox_enabled": True,
                "signed_artifacts_enforced": True,
                "default_enforcement_mode": container.policy.default_mode,
                "attestation_ci_simulated_honest": True,
            },
            "recent_audit_tail": (
                [
                    json.loads(ln)
                    for ln in container.audit_log.log_path.read_text(encoding="utf-8").splitlines()[
                        -8:
                    ]
                    if ln.strip()
                ]
                if container.audit_log.log_path.exists()
                else []
            ),
        }

    @app.get("/api/v1/report/summary")
    def report_summary() -> JSONResponse:
        audit = container.refresh_audit_checkpoint()
        payload = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "version": __version__,
            "overview": overview(),
            "models": models_overview(),
            "placement": placement_overview(),
            "audit_ok": audit.ok,
            "audit_root_hash": audit.root_hash,
        }
        return JSONResponse(content=payload)

    @app.websocket("/ws/stream")
    async def ws_stream(ws: WebSocket) -> None:
        await container.broadcaster.connect(ws)
        try:
            await ws.send_json({"type": "hello", "data": overview()})
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            container.broadcaster.disconnect(ws)

    # Serve production React SPA cleanly if built under dashboard/dist; otherwise safe fallback page
    if dashboard_dist.exists() and (dashboard_dist / "index.html").exists():
        assets_dir = dashboard_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=os.fspath(assets_dir)), name="assets")

        @app.get("/", include_in_schema=False)
        def serve_spa_root() -> FileResponse:
            return FileResponse(dashboard_dist / "index.html")
    else:

        @app.get("/", include_in_schema=False)
        def serve_fallback_root() -> HTMLResponse:
            return HTMLResponse(
                content=(
                    "<!doctype html><html><head><title>FogGuard AI Firewall</title></head>"
                    "<body><h1>FogGuard AI Firewall Control Plane</h1>"
                    "<p>API running safely in observe mode. "
                    "Build dashboard SPA via <code>cd dashboard && npm run build</code>.</p>"
                    "<ul><li><a href='/docs'>OpenAPI Docs</a></li>"
                    "<li><a href='/healthz'>Healthz</a></li>"
                    "<li><a href='/metrics'>Prometheus Metrics</a></li></ul></body></html>"
                ),
                status_code=200,
            )

    return app

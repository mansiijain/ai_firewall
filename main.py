"""
AI Firewall — Fog-Node Inference & Runtime Security Gateway (FastAPI)
Run:  uvicorn main:app --host 127.0.0.1 --port 8000
Docs: http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from firewall import FirewallConfig, FirewallEngine


def _build_config_from_env(artifacts_dir: str) -> FirewallConfig:
    return FirewallConfig(
        confidence_to_block=float(os.getenv("CONFIDENCE_TO_BLOCK", "0.60")),
        rate_capacity=float(os.getenv("RATE_CAPACITY", "20.0")),
        rate_refill_per_sec=float(os.getenv("RATE_REFILL_PER_SEC", "5.0")),
        auto_block_strikes=int(os.getenv("AUTO_BLOCK_STRIKES", "3")),
        block_ttl_seconds=float(os.getenv("BLOCK_TTL_SECONDS", "300.0")),
        db_path=os.getenv("TELEMETRY_DB_PATH", str(Path(artifacts_dir) / "runtime_telemetry.db")),
        jsonl_path=os.getenv("TELEMETRY_JSONL_PATH") or None,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    artifacts_dir = os.getenv("ARTIFACTS_DIR", "artifacts")
    app.state.artifacts_dir = artifacts_dir
    app.state.engine = FirewallEngine.from_artifacts(
        artifacts_dir=artifacts_dir,
        config=_build_config_from_env(artifacts_dir),
    )
    yield


app = FastAPI(
    title="AI Firewall — Serverless & Fog-Node Security Gateway",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_engine(request: Request) -> FirewallEngine:
    return request.app.state.engine


def require_admin_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("ADMIN_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


class FlowRequest(BaseModel):
    features: dict[str, float] | None = None
    values: list[float] | None = None
    src: str | None = None
    auto_block: bool = False


class BatchFlowRequest(BaseModel):
    flows: list[FlowRequest] = Field(..., min_length=1, max_length=256)


class ProtectedMLRequest(BaseModel):
    inputs: list[float] = Field(..., min_length=1, max_length=1024)
    src: str | None = None


class BlockClientRequest(BaseModel):
    client_id: str = Field(..., min_length=1, max_length=128)
    reason: str = "Manual SOC block"
    ttl_seconds: float | None = Field(default=300.0, gt=0)


class UnblockClientRequest(BaseModel):
    client_id: str = Field(..., min_length=1, max_length=128)


class FeedbackRequest(BaseModel):
    client_id: str = "unknown"
    predicted_label: str
    true_label: str
    action: str = "REVIEW"
    notes: str = ""
    features: list[float] | None = None


def _resolve_client_id(src: str | None, request: Request) -> str:
    if src:
        return src.strip()
    if request.client and request.client.host:
        return request.client.host
    return "anonymous"


@app.get("/", response_class=HTMLResponse)
def root():
    index_path = Path("static/index.html")
    if index_path.exists():
        return index_path.read_text(encoding="utf-8")
    return "<h1>AI Firewall Gateway</h1><p>Visit <a href='/docs'>/docs</a></p>"


@app.get("/health")
def health(engine: FirewallEngine = Depends(get_engine)):
    return {
        "status": "ok",
        "features": len(engine.feature_names),
        "classes": list(engine.classes),
        "model_version": engine.config.model_version,
        "active_blocks": len(engine.telemetry.get_active_blocks()),
    }


@app.get("/metrics")
def metrics(engine: FirewallEngine = Depends(get_engine)):
    return {
        "model_version": engine.config.model_version,
        "features": len(engine.feature_names),
        "classes": list(engine.classes),
        "training": engine.training_metrics,
        "runtime": engine.telemetry.get_summary(),
        "active_blocks": len(engine.telemetry.get_active_blocks()),
    }


@app.get("/demo-flows")
def demo_flows(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    engine: FirewallEngine = Depends(get_engine),
):
    art_dir = Path(getattr(request.app.state, "artifacts_dir", "artifacts"))
    csv_path = art_dir / "demo_traffic.csv"
    if csv_path.exists():
        df = pd.read_csv(csv_path).head(limit)
        feat_cols = [c for c in engine.feature_names if c in df.columns]
        flows = []
        for _, row in df.iterrows():
            port = int(float(row["Destination Port"])) if "Destination Port" in row else 80
            flows.append(
                {
                    "label": str(row["Label"]),
                    "port": port,
                    "values": [float(row[c]) for c in feat_cols],
                }
            )
        return {"source": "demo_traffic.csv", "count": len(flows), "flows": flows}

    samples_path = Path("static_samples.json")
    if samples_path.exists():
        samples = json.loads(samples_path.read_text(encoding="utf-8"))[:limit]
        return {"source": "static_samples.json", "count": len(samples), "flows": samples}

    return {"source": "none", "count": 0, "flows": []}


@app.post("/predict")
def predict(
    flow: FlowRequest,
    request: Request,
    engine: FirewallEngine = Depends(get_engine),
):
    try:
        vec = engine.to_vector(features=flow.features, values=flow.values)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    cid = _resolve_client_id(flow.src, request)
    result = engine.evaluate_flow(vec, client_id=cid, auto_block=flow.auto_block)
    if result["http_status"] != 200:
        return JSONResponse(status_code=result["http_status"], content=result)
    return result


@app.post("/predict/batch")
def predict_batch(
    batch: BatchFlowRequest,
    request: Request,
    engine: FirewallEngine = Depends(get_engine),
):
    results = []
    for item in batch.flows:
        try:
            vec = engine.to_vector(features=item.features, values=item.values)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        cid = _resolve_client_id(item.src, request)
        results.append(engine.evaluate_flow(vec, client_id=cid, auto_block=item.auto_block))
    return {"count": len(results), "results": results}


@app.post("/v1/ml/infer")
def protected_ml_infer(
    payload: ProtectedMLRequest,
    request: Request,
    engine: FirewallEngine = Depends(get_engine),
):
    cid = _resolve_client_id(payload.src, request)
    try:
        result = engine.evaluate_protected_ml(inputs=payload.inputs, client_id=cid)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(status_code=result["http_status"], content=result)


@app.get("/alerts")
def alerts(
    limit: int = Query(default=100, ge=1, le=500),
    engine: FirewallEngine = Depends(get_engine),
):
    summary = engine.telemetry.get_summary()
    return {
        "counts": summary["actions"],
        "recent": engine.telemetry.get_recent_alerts(limit=limit),
    }


@app.post("/alerts/clear", dependencies=[Depends(require_admin_key)])
def clear_alerts(engine: FirewallEngine = Depends(get_engine)):
    removed = engine.telemetry.clear_alerts()
    return {"cleared": removed}


@app.get("/blocklist")
def get_blocklist(engine: FirewallEngine = Depends(get_engine)):
    active = engine.telemetry.get_active_blocks()
    return {
        "blocked": list(active.values()),
        "allowlist": engine.telemetry.get_allowlist(),
    }


@app.post("/blocklist/block", dependencies=[Depends(require_admin_key)])
def block_client(body: BlockClientRequest, engine: FirewallEngine = Depends(get_engine)):
    engine.block_client(body.client_id, reason=body.reason, ttl_seconds=body.ttl_seconds)
    return {"status": "blocked", "client_id": body.client_id, "ttl_seconds": body.ttl_seconds}


@app.post("/blocklist/unblock", dependencies=[Depends(require_admin_key)])
def unblock_client(body: UnblockClientRequest, engine: FirewallEngine = Depends(get_engine)):
    removed = engine.unblock_client(body.client_id)
    return {"status": "unblocked" if removed else "not_found", "client_id": body.client_id}


@app.post("/blocklist/allow", dependencies=[Depends(require_admin_key)])
def allow_client(body: UnblockClientRequest, engine: FirewallEngine = Depends(get_engine)):
    engine.allow_client(body.client_id)
    return {"status": "allowlisted", "client_id": body.client_id}


@app.post("/feedback")
def submit_feedback(body: FeedbackRequest, engine: FirewallEngine = Depends(get_engine)):
    row_id = engine.telemetry.record_feedback(
        client_id=body.client_id,
        predicted_label=body.predicted_label,
        true_label=body.true_label,
        action=body.action,
        notes=body.notes,
        features=body.features,
    )
    return {"status": "recorded", "id": row_id}


@app.get("/feedback")
def list_feedback(
    limit: int = Query(default=100, ge=1, le=500),
    engine: FirewallEngine = Depends(get_engine),
):
    items = engine.telemetry.get_feedback(limit=limit)
    return {"count": len(items), "items": items}


@app.post("/explain")
def explain(alert: dict[str, Any]):
    """Generate a SOC analyst explanation (Claude if ANTHROPIC_API_KEY is set, else built-in template)."""
    label = str(alert.get("classification") or alert.get("threat_type") or "unknown")
    conf = alert.get("confidence", alert.get("dow_risk", 0))
    reasons = alert.get("reasons") or []
    key = os.getenv("ANTHROPIC_API_KEY")
    if key:
        try:
            import anthropic

            msg = anthropic.Anthropic(api_key=key).messages.create(
                model=os.getenv("EXPLAIN_MODEL", "claude-3-5-haiku-latest"),
                max_tokens=300,
                messages=[
                    {
                        "role": "user",
                        "content": (
                            f"An AI firewall flagged traffic as '{label}' with confidence/risk {conf} "
                            f"(signals: {reasons}). In under 120 words for a SOC analyst: what this "
                            f"threat is, why it matters, and 2-3 recommended actions."
                        ),
                    }
                ],
            )
            return {"source": "llm", "explanation": msg.content[0].text}
        except Exception as e:
            return {"source": "template", "error": str(e), "explanation": template(label, reasons)}
    return {"source": "template", "explanation": template(label, reasons)}


def template(label: str, reasons: list[str] | None = None) -> str:
    notes = {
        "Denial-of-Wallet": "Burst or compute-heavy flood threatening serverless billing escalation. Token-bucket rate limiting and temporary IP blocking applied.",
        "Model-Extraction-Probe": "High volume of repeated or probing queries indicating potential model inversion/extraction. Reroute client to sandboxed responses and rotate API keys.",
        "Adversarial-Payload": "Out-of-distribution or extreme tensor values detected before model execution. Request isolated to protect inference integrity.",
        "BLOCKED_IP": "Client is currently on the active perimeter blocklist and was rejected before invoking ML compute.",
        "Web Attack": "Suspicious web application attack flow (SQLi/XSS/Brute Force pattern). Inspect WAF logs, block offending source, and sanitize endpoints.",
        "DDoS": "Distributed denial of service: many sources flooding the service. Rate-limit at the gateway and block offending IPs.",
        "DoS": "Denial of service flood against a single service. Throttle the source and check autoscaling cost limits.",
        "PortScan": "Reconnaissance: a host probing many ports. Block the source and review exposed services.",
        "Brute Force": "Repeated login attempts. Lock the account, enforce MFA, and block the source.",
        "XSS": "Cross-site scripting payload. Sanitise inputs and enable WAF XSS rules.",
        "Sql Injection": "SQL injection attempt. Use parameterised queries and enable WAF SQLi rules.",
        "Bot": "Botnet traffic. Isolate the host and check for malware.",
        "Infiltration": "Possible internal compromise. Isolate the host and start incident response.",
    }
    base = f"{label}: anomalous traffic pattern. Review the source and consider blocking it."
    for k, v in notes.items():
        if k.lower() in label.lower():
            base = f"{label}: {v}"
            break
    if reasons:
        return f"{base} Signals: {'; '.join(str(r) for r in reasons[:3])}."
    return base

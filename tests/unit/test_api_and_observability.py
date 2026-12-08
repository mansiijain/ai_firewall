"""Integration tests for Phase 9 FastAPI REST + WebSocket API, RBAC, and Prometheus metrics."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from fogguard.api.app import create_app


def test_api_health_metrics_scoring_rbac_and_websocket(tmp_path: Path) -> None:
    adm_tok = "adm-secret-token-value-123456"
    sec_tok = "sec-secret-token-value-123456"
    view_tok = "view-secret-token-value-123456"

    app = create_app(
        work_dir=tmp_path / "api_state",
        admin_token=adm_tok,
        secops_token=sec_tok,
        viewer_token=view_tok,
    )

    with TestClient(app) as client:
        # 1. Health, Ready, OpenAPI, Overview
        hz = client.get("/healthz")
        assert hz.status_code == 200 and hz.json()["status"] == "ok"
        assert "X-Correlation-Id" in hz.headers

        rdy = client.get("/ready")
        assert rdy.status_code == 200 and rdy.json()["ready"] is True

        ov = client.get("/api/v1/overview")
        assert ov.status_code == 200 and ov.json()["enforcement"]["default_mode"] == "observe"

        # 2. Live flow score runs ONNX pipeline cleanly
        sc = client.post(
            "/api/v1/flows/score",
            json={
                "flow_id": "api-flow-01",
                "src_ip": "198.51.100.77",
                "packet_count": 2000,
                "features": {"Tot Fwd Pkts": 2000.0, "Fwd Pkt Len Max": 1460.0},
            },
        )
        assert sc.status_code == 200, sc.text
        sc_data = sc.json()
        assert sc_data["enforcement_status"] == "observe"
        assert sc_data["trilemma_wait_billed_ms"] == 0.0

        # 3. Replay endpoint runs flows from real CSE-CIC-IDS2018 parquet (or fallback)
        rp = client.post("/api/v1/flows/replay", json={"count": 4, "osmotic_mode": "lite"})
        assert rp.status_code == 200, rp.text
        assert rp.json()["replayed"] == 4

        # 4. Prometheus metrics endpoint renders valid OpenMetrics/Prometheus exposition
        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "fogguard_flows_scored_total" in prom.text
        assert "fogguard_inference_latency_ms_bucket" in prom.text

        # 5. RBAC enforcement on mutating policy & kill switch routes
        unauth = client.post("/api/v1/enforcement/kill-switch", json={"reason": "test"})
        assert unauth.status_code == 401

        viewer_try = client.post(
            "/api/v1/enforcement/kill-switch",
            json={"reason": "test"},
            headers={"Authorization": f"Bearer {view_tok}"},
        )
        assert viewer_try.status_code == 403

        # Switching policy without enforce_opt_in keeps enforce_enabled=False (safe default)
        pol_obs = client.post(
            "/api/v1/policy/profile",
            json={"profile": "strict", "enforce_opt_in": False},
            headers={"Authorization": f"Bearer {sec_tok}"},
        )
        assert pol_obs.status_code == 200
        assert pol_obs.json()["enforce_enabled"] is False

        # SecOps token triggers kill switch cleanly
        ks = client.post(
            "/api/v1/enforcement/kill-switch",
            json={"reason": "operator test drill"},
            headers={"Authorization": f"Bearer {sec_tok}"},
        )
        assert ks.status_code == 200 and ks.json()["kill_switch_active"] is True

        # 6. Models, Placement, Security Posture, & Report read routes
        assert len(client.get("/api/v1/models").json()["registry"]) >= 2
        assert len(client.get("/api/v1/placement").json()["simulations"]["results"]) == 8
        sec_p = client.get("/api/v1/security/posture").json()
        assert sec_p["audit_log"]["ok"] is True
        assert client.get("/api/v1/report/summary").json()["audit_ok"] is True

        # 7. Built React SPA & WebSocket stream serve cleanly
        spa = client.get("/")
        assert spa.status_code == 200 and "FogGuard AI Firewall" in spa.text
        with client.websocket_connect("/ws/stream") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello"

    # Fresh clone without dashboard/dist still serves fallback landing page 200 OK
    no_spa_app = create_app(
        work_dir=tmp_path / "api_no_dist",
        dashboard_dist=tmp_path / "missing_dist",
    )
    with TestClient(no_spa_app) as c2:
        root = c2.get("/")
        assert root.status_code == 200 and "FogGuard AI Firewall" in root.text

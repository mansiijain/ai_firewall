"""Unit and static manifest tests for Phase 10 packaging, Helm, Compose, CI, and demo CLI."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from fogguard.cli.deploy_cmd import run_in_process_demo, validate_deployment_manifests
from fogguard.cli.main import app
from fogguard.functions.handler import create_worker_app


def test_validate_deployment_manifests_passes() -> None:
    report = validate_deployment_manifests(root=Path("."), report_path=None)
    assert report["passed"] is True, f"Manifest errors: {report['errors']}"
    artifacts = {c["artifact"] for c in report["checks"]}
    assert "deploy/docker/Dockerfile.api" in artifacts
    assert "deploy/compose/docker-compose.yml" in artifacts
    assert "deploy/helm/fogguard" in artifacts
    assert "deploy/k3s + terraform + observability + ci" in artifacts


def test_openfaas_worker_and_enforcer_serve_work(tmp_path: Path) -> None:
    worker = create_worker_app(default_stage="capture")
    with TestClient(worker) as client:
        assert client.get("/_/health").status_code == 200
        assert client.get("/healthz").json()["stage"] == "capture"
        cap = client.post(
            "/",
            json={"flow_id": "w1", "src_ip": "198.51.100.2", "packet_count": 42},
        )
        assert cap.status_code == 200
        assert cap.json()["stage"] == "capture"
        assert client.post("/function/fogguard-nonexistent", json={}).status_code == 404

    runner = CliRunner()
    srv = runner.invoke(
        app,
        [
            "enforcement",
            "serve",
            "--state",
            str(tmp_path / "enf.json"),
            "--interval",
            "0.05",
            "--max-cycles",
            "2",
        ],
    )
    assert srv.exit_code == 0, srv.output
    assert "enforce_enabled=False" in srv.output


def test_cli_deploy_validate_and_in_process_smoke(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["deploy", "validate", "--json"])
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.output)
    assert parsed["passed"] is True

    demo = run_in_process_demo(work_dir=tmp_path / "demo_rt", replay_count=4, smoke_only=True)
    assert demo["healthz"]["status"] == "ok"
    assert demo["healthz"]["mode"] == "observe"
    assert demo["ready"]["ready"] is True
    assert demo["replay_status_code"] == 200
    assert demo["replay"]["replayed"] == 4
    assert demo["alerts_count"] == 4
    assert demo["enforcement"]["status"]["enforce_enabled"] is False
    assert demo["security_posture"]["audit_log"]["ok"] is True
    assert demo["metrics_status_code"] == 200
    assert demo["dashboard_root_status_code"] == 200

"""Unit tests for Phase 0 fogguard CLI and doctor readiness checks."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fogguard.cli.main import app, collect_doctor_report

runner = CliRunner()


def test_doctor_report_healthy_in_repo():
    root = Path(__file__).resolve().parents[2]
    report = collect_doctor_report(repo_root=root)
    assert report["healthy"] is True
    assert report["required_failures"] == 0
    assert any(c["name"] == "python>=3.11" and c["status"] == "ok" for c in report["checks"])


def test_cli_doctor_json_and_version():
    res_ver = runner.invoke(app, ["--version"])
    assert res_ver.exit_code == 0
    assert "fogguard" in res_ver.stdout

    res_doc = runner.invoke(app, ["doctor", "--json"])
    assert res_doc.exit_code == 0
    payload = json.loads(res_doc.stdout)
    assert payload["healthy"] is True
    assert isinstance(payload["checks"], list)

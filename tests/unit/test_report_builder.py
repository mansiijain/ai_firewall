"""Unit tests for Phase 13 artifact-grounded research report builder."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.cli.report_cmd import build_research_report


def test_report_build_handles_missing_and_real_artifacts(tmp_path: Path) -> None:
    empty_out = tmp_path / "empty_report.md"
    m_empty = build_research_report(artifacts_dir=tmp_path / "none", output_path=empty_out)
    assert len(m_empty["sources_ingested"]) == 0
    assert len(m_empty["missing_sources"]) == 9
    assert "Not measured" in empty_out.read_text(encoding="utf-8")

    real_out = tmp_path / "real_report.md"
    runner = CliRunner()
    res = runner.invoke(app, ["report", "build", "--output", str(real_out), "--json"])
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.output)
    assert len(parsed["sources_ingested"]) == 9
    text = real_out.read_text(encoding="utf-8")
    assert "CSE-CIC-IDS2018" in text
    assert "security_aware" in text
    assert "82." in text or "83." in text or "80." in text

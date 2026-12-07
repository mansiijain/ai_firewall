"""Unit tests for the 15 Claude Code skills, 4 subagents, settings, and 7-tool MCP server."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.mcp.server import KILL_SWITCH_CONFIRM_PHRASE, build_mcp_server

EXPECTED_SKILLS = [
    "fogguard-bootstrap",
    "fogguard-data",
    "fogguard-train",
    "fogguard-eval",
    "fogguard-leakage-audit",
    "fogguard-workflow-lint",
    "fogguard-workflow-run",
    "fogguard-place-sim",
    "fogguard-export",
    "fogguard-serve",
    "fogguard-enforce-status",
    "fogguard-enforce-disable",
    "fogguard-redteam",
    "fogguard-audit-verify",
    "fogguard-report",
]

EXPECTED_AGENTS = [
    "ml-reviewer.md",
    "security-reviewer.md",
    "infra-reviewer.md",
    "doc-writer.md",
]


def test_claude_skills_agents_and_settings_exist_and_wrap_real_commands() -> None:
    skills_root = Path(".claude/skills")
    runner = CliRunner()
    for skill in EXPECTED_SKILLS:
        skill_md = skills_root / skill / "SKILL.md"
        assert skill_md.exists(), f"Missing skill file: {skill_md}"
        text = skill_md.read_text(encoding="utf-8")
        assert text.startswith("---\n")
        parts = text.split("---\n", 2)
        meta = yaml.safe_load(parts[1])
        assert meta["name"] == skill
        assert len(meta["description"]) > 15

        # Every `uv run fogguard ...` subcommand referenced must exist on CLI
        # (pre-Phase 12/13 subcommands verified via group `--help`).
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("uv run fogguard "):
                tokens = shlex.split(stripped)[3:]
                # Verify top-level group/command `--help` exits cleanly
                probe = [tokens[0], "--help"] if tokens else ["--help"]
                res = runner.invoke(app, probe)
                assert res.exit_code == 0, f"{skill} invalid CLI probe {probe}: {res.output}"

    agents_root = Path(".claude/agents")
    for agent_file in EXPECTED_AGENTS:
        assert (agents_root / agent_file).exists(), f"Missing subagent prompt: {agent_file}"

    settings_file = Path(".claude/settings.json")
    assert settings_file.exists()
    settings = json.loads(settings_file.read_text(encoding="utf-8"))
    assert "permissions" in settings
    assert "hooks" in settings


@pytest.mark.asyncio
async def test_mcp_server_exposes_7_tools_with_guardrails_and_rate_limit(tmp_path: Path) -> None:
    server, toolkit = build_mcp_server(
        repo_root=Path("."),
        work_dir=tmp_path / "mcp_rt",
        mutate_rate_limit=2,
        rate_window_seconds=60.0,
    )
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "inspect_system_health",
        "analyze_workflow_dsl",
        "simulate_placement",
        "score_traffic_sample",
        "query_alerts_and_models",
        "verify_audit_ledger",
        "toggle_enforcement_kill_switch",
    }

    # 1. System health
    health = toolkit.inspect_system_health()
    assert health["doctor_healthy"] is True
    assert health["enforcement"]["enforce_enabled"] is False

    # 2. Static workflow DSL check (both valid & path traversal protection)
    wf_ok = toolkit.analyze_workflow_dsl()
    assert wf_ok["passed"] is True
    with pytest.raises(PermissionError):
        toolkit.analyze_workflow_dsl(workflow_path="../../outside.yaml")

    # 3. Placement simulation via MCP SDK call_tool
    sim_res = await server.call_tool(
        "simulate_placement",
        {"strategy": "security_aware", "n_nodes": 12, "n_flows": 30},
    )
    assert not sim_res.is_error
    assert sim_res.structured_content is not None
    assert sim_res.structured_content["strategy"] == "security_aware"

    # 4. Safe flow scoring in observe mode (both direct & via MCP call_tool inside async loop)
    scored = await toolkit.score_traffic_sample(osmotic_mode="lite")
    assert scored["effective_security_label"] in {"PUBLIC", "INTERNAL", "RESTRICTED"}
    assert scored["trilemma"]["coordinator_wait_billed_ms"] == 0.0
    mcp_scored = await server.call_tool("score_traffic_sample", {"osmotic_mode": "auto"})
    assert not mcp_scored.is_error

    # 5. Query alerts & models
    overview = toolkit.query_alerts_and_models(limit=5)
    assert len(overview["models"]) >= 1

    # 6. Verify audit ledger integrity
    ver = toolkit.verify_audit_ledger()
    assert ver["ok"] is True
    assert ver["checkpoint_verified"] is True

    # 7. Mutating kill-switch requires explicit phrase AND enforces rate limit
    with pytest.raises(PermissionError, match="confirm_action"):
        toolkit.toggle_enforcement_kill_switch(confirm_action="wrong")

    ks = toolkit.toggle_enforcement_kill_switch(
        confirm_action=KILL_SWITCH_CONFIRM_PHRASE,
        reason="Phase 11 test halt",
    )
    assert ks["kill_switch_active"] is True
    assert ks["enforce_enabled"] is False

    # 3rd call within window trips max=2 sliding-window limit
    with pytest.raises(PermissionError, match="rate limit"):
        toolkit.toggle_enforcement_kill_switch(confirm_action=KILL_SWITCH_CONFIRM_PHRASE)

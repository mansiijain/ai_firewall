# CLAUDE.md — FogGuard Agent Operating Manual

## Purpose
FogGuard is an end-to-end, deployable AI Firewall combining:
- **Bocci et al. (2021)**: security-annotated FaaS orchestration (P1), multi-criteria/trust-aware Fog placement (P2), and defense-in-depth without assuming SGX everywhere (P3).
- **Hnamte & Hussain (2023)**: hybrid CNN + BiLSTM multi-class IDS (`DCNNBiLSTM`), reproduced faithfully AND audited honestly against leakage/imbalance pitfalls.

## Repository Map
- `src/fogguard/`: core Python package & `fogguard` CLI (`cli`, `data`, `features`, `models`, `training`, `evaluation`, `export`, `workflow`, `runtime`, `functions`, `placement`, `security`, `policy`, `enforcement`, `api`, `mcp`, `observability`)
- `dashboard/`: React + TypeScript + Vite UI
- `workflows/`, `policies/`, `configs/`: YAML workflows, policies, and experiment/topology configs
- `deploy/`: `docker/`, `compose/`, `helm/fogguard/`, `k3s/`, `terraform/`
- `tests/`: `unit/`, `integration/`, `e2e/`, `load/`, `chaos/`, `adversarial/`, plus legacy checks
- `docs/`: `adr/`, `report/`, `runbooks/`, `threat-model.md`, `paper-traceability.md`, `progress.md`
- `legacy/`: archived Phase 1 MVP scripts and historical baseline artifacts
- `.claude/`: `skills/` (15 skills), `agents/` (4 reviewers), `settings.json`

## Key Commands
- Bootstrap & health: `make bootstrap && make doctor` (or `uv run fogguard doctor`)
- Full gate: `make check` (`ruff check`, `ruff format --check`, `mypy`, `pytest`)
- Demo stack: `make demo` (local Compose stack or native runtime fallback)
- Workflow lint: `uv run fogguard workflow lint workflows/ --sarif artifacts/workflow.sarif`
- Audit verify: `uv run fogguard audit verify`
- MCP server: `uv run fogguard mcp`

## Non-Negotiable Rules
1. **Honesty first**: Every number in docs/reports must originate from an executed run saved in `artifacts/` with config hash, git commit, seed, and timestamp. Mark synthetic runs clearly as `synthetic / pending real data`.
2. **Leakage & evaluation hygiene**: Fit scalers, SMOTE, and thresholds on the **training fold only**. Never evaluate on resampled test folds. Always report macro-F1, MCC, PR-AUC, FPR@recall, ECE, and multi-seed stats alongside accuracy.
3. **Safety-critical enforcement**: Default mode is `observe`. Never block allowlisted management targets. Enforce per-minute and total block caps, TTL expiry, rollback self-tests, and signed command verification.
4. **Artifact security**: Export new models only as ONNX or `safetensors` (never pickles). Never commit datasets, secrets, or binaries >50 MB.
5. **Defensive scope only**: `redteam` tests target only local models and isolated lab networks.
6. **Legacy preservation**: Keep original Phase 1 MVP files intact in `legacy/`.

## Invoking Skills & Subagents
- Skills in `.claude/skills/<name>/SKILL.md` wrap `fogguard` CLI commands (do not duplicate logic).
- Subagent gates in `.claude/agents/`: `ml-reviewer` (Phase 2/3), `security-reviewer` (Phase 4/7/8), `infra-reviewer` (Phase 10), `doc-writer` (Phase 13).

## Definition of Done
All Phases 0–13 complete, `make check` green (>=80% core coverage), `make bootstrap && make demo` working, real/synthetic experiments audited and stored in `artifacts/`, workflow SARIF clean, threat model mapped 1:1 to code and tests, and final report + `v1.0.0` release verified.

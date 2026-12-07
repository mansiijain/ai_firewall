# FogGuard AI Firewall

**A secure, serverless-orchestrated, deep-learning intrusion detection and prevention platform for Cloud-IoT and Fog environments (`v1.0.0`).**

FogGuard unifies deep network intrusion detection (**Paper B**) with statically verified, Fog-placed, defense-in-depth serverless workflow orchestration (**Paper A**). It runs safely by default in **`observe` mode** and exposes an end-to-end ML pipeline, ONNX INT8 edge runtime, workflow compiler & orchestrator, placement simulator, tamper-evident audit ledger, FastAPI + React SecOps console, Docker Compose / Helm / k3s manifests, 15 Claude Code skills, and a guarded 7-tool MCP server.

---

## Foundational Research & Attribution

1. **Bocci, A., Forti, S., Ferrari, G.-L., & Brogi, A. (2021).** *Secure FaaS orchestration in the fog: how far are we?* Computing, 103, 1025–1056. DOI: `10.1007/s00607-021-00924-y` (CC BY 4.0)
2. **Hnamte, V., & Hussain, J. (2023).** *DCNNBiLSTM: An Efficient Hybrid Deep Learning-Based Intrusion Detection System.* Telematics and Informatics Reports, 10, 100053. DOI: `10.1016/j.teler.2023.100053` (CC BY 4.0)

Code in this repository is licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`CITATION.cff`](CITATION.cff)).

---

## Verified Empirical Summary (From Stored Artifacts)

All metrics below are generated from executed runs saved under `artifacts/` and assembled cleanly by `fogguard report build` into [`docs/report/research-report.md`](docs/report/research-report.md):

- **IDS Honest Evaluation (`real CSE-CIC-IDS2018 DDoS`)**:
  - Honest `dcnn_bilstm` achieves `0.9986±0.0007` accuracy / `0.9915±0.0035` Macro-F1 across seeded splits with **0** cross-split duplicate rows (`Audit Passed = True`), whereas the `paper_faithful` split leaks `223` cross-split duplicates (`Audit Passed = False`).
  - Edge-IIoTset runs cleanly on versioned contract `edgeiiot-v1` (flagged as `synthetic / pending real data` pending authenticated IEEE DataPort/Kaggle CSV download).
- **Edge CPU Runtime (`artifacts/export/edge_benchmark.json`)**:
  - Flagship `dcnn_bilstm` ONNX INT8: `1329.64 KB`, `p95 = 1.331 ms`, `3637.5 flows/sec`.
  - Osmotic `dcnn_bilstm_lite` ONNX INT8: `142.61 KB`, `p95 = 0.445 ms`, `16662.6 flows/sec`.
- **Cloud-IoT Security-Aware Placement (`artifacts/sim/placement_comparison.md`, 30 nodes / 300 flows, cloud disconnect & failures)**:
  - Performance-only strategies violate trust/privacy policies (`0.000–0.500` security compliance); `security_aware` achieves `1.000` (`100%`) compliance at `p95 = 125.83 ms` within the `150 ms` workflow SLA.
- **Hardening & Test Coverage (`artifacts/redteam/redteam_report.md`, `artifacts/eval/coverage.json`)**:
  - Load benchmark (`n=80`): `13.9 RPS`, `0` errors, `p95 = 89.811 ms`, `0.0 ms` coordinator wait double-billed.
  - Chaos fault injection: DLQ capture, `0.0` trust/privacy violations on cloud partition, crash-recovery orphan rule flush (`1` flushed), deterministic audit tamper rejection.
  - Bounded feature-space PGD-5 (`eps=0.25`) on `real-cicids2018` (`n=120`): `0.9917` accuracy (matching INT8 ONNX transfer).
  - Test suite: `130` automated tests passing cleanly at **`83.01%`** core statement coverage across `src/fogguard`.

---

## Quickstart

### Local Development & Verification

```bash
make bootstrap
make doctor
make workflow-lint
make check
```

### Run In-Process Demo + Dashboard

```bash
# Run full FastAPI + React SPA + Workflow + Audit verification smoke replay
uv run fogguard deploy local --in-process --smoke --count 10

# Or start interactive Web UI & WebSocket SecOps console at http://127.0.0.1:8000
uv run fogguard serve --host 127.0.0.1 --port 8000
```

### Docker Compose / Helm / k3s Deployment

```bash
# Validate Dockerfiles, Compose, Helm, k3s, Terraform, observability & CI configs
uv run fogguard deploy validate

# Laptop Docker Compose stack (control plane, NATS, OTEL collector, Prometheus, Grafana)
cp deploy/compose/.env.example deploy/compose/.env  # Set GRAFANA_PASSWORD
make demo

# k3s / k3d + OpenFaaS Edge cluster (defaults strictly to observe mode)
uv run fogguard deploy k3s
```

---

## CLI Surface (`fogguard`)

- `fogguard doctor` — Verify Python runtime, packages, and host binaries
- `fogguard data` (`fetch`, `validate`, `profile`, `parity`) — Dataset contracts & PCAP parity
- `fogguard train` (`run`, `sweep`) — Seeded training & Optuna HPO (`safetensors` + MLflow)
- `fogguard eval` (`run`, `audit`, `compare`) — Multi-seed evaluation & leakage/McNemar/LOAO audits
- `fogguard export` (`onnx`, `quantize`, `bench`) — Dynamic ONNX export, INT8 quantization, signing
- `fogguard model` (`list`, `register`, `promote`, `rollback`) — Gated model lifecycle registry
- `fogguard workflow` (`lint`, `compile`, `sign`, `run`, `worker`) — DSL static analyzer, signed DAGs & FaaS worker
- `fogguard sim` (`run`, `compare`) — 8-strategy Cloud-IoT placement & MAPE simulator
- `fogguard policy` (`show`, `test`, `apply`, `rego`) — Declarative YAML policy & Rego export
- `fogguard enforcement` (`status`, `dry-run`, `serve`, `disable`) — Guarded enforcer & kill switch
- `fogguard audit` (`verify`, `tail`) — Hash-chained + Ed25519 checkpoint ledger verification
- `fogguard deploy` (`validate`, `local`, `k3s`, `down`) — Manifest checks & Compose/k3s orchestration
- `fogguard redteam` (`run`, `load`, `chaos`, `adversarial`) — Isolated-lab hardening benchmarks
- `fogguard report` (`build`) — Artifact-grounded Markdown research report compiler
- `fogguard serve` — FastAPI + WebSocket + built React SPA server
- `fogguard mcp` — Guarded 7-tool Model Context Protocol (MCP 2.x) server (`stdio`/`sse`/`streamable-http`)

---

## Claude Code Skills, Subagents & Documentation

- **15 Invocable Skills**: `.claude/skills/fogguard-*/SKILL.md`
- **4 Reviewer Subagents**: `.claude/agents/{ml-reviewer,security-reviewer,infra-reviewer,doc-writer}.md`
- **Architecture & Traceability**: [`docs/architecture.md`](docs/architecture.md), [`docs/paper-traceability.md`](docs/paper-traceability.md), [`docs/report/research-report.md`](docs/report/research-report.md)
- **Threat Model & ADRs**: [`docs/threat-model.md`](docs/threat-model.md), [`docs/adr/`](docs/adr/)
- **Operator Incident Runbooks**: [`docs/runbooks/`](docs/runbooks/)

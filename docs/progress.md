# FogGuard Build Progress Log

## Phase 0 — Audit & Scaffolding
- **Status**: Complete
- **Summary**: Archived legacy Phase 1 MVP (`legacy/`), authored ADRs 0001–0005, scaffolded `src/fogguard/` + tooling (`uv`, `Makefile`, `ruff`, `mypy`, `pytest`).

## Phase 1 — Data Layer & Feature Contracts
- **Status**: Complete
- **Summary**: Contracts (`cicflow-v1`, `edgeiiot-v1`), downloaders, Parquet conversion, pure-Python PCAP/flow/protocol extractors, golden PCAP parity audit (`artifacts/parity/parity_report.md`), and real 1,048,575-row CSE-CIC-IDS2018 validation (uncovering 487,179 duplicate feature rows).

## Phase 2 — Models, Training & Honest Evaluation
- **Status**: Complete (`ML Reviewer` Approved)
- **Actions**:
  - Implemented all Paper B PyTorch models (`DNNIDS`, `CNN1DIDS`, `AutoencoderIDS`, `LSTMIDS`, faithful Algorithm 1 `DCNNBiLSTM`, `DCNNBiLSTMAttn` ablation, `DCNNBiLSTMLite`) and 6 classical/anomaly baselines (`RandomForest`, `LightGBM`, `HistGradientBoosting`, `LogisticRegression`, `DecisionStump`, `IsolationForest` with dynamic `benign_index`).
  - Implemented `paper_faithful` vs `honest` config-driven training (`safetensors` + JSON preprocessors, zero pickles, SMOTE-in-train-fold-only, proportional/temporal/group-dedup splits, MLflow SQLite tracking, Optuna HPO on honest mode only).
  - Implemented leakage & sanity audits (cross-split duplicates, single-feature stumps, 3-seed shuffled-label probe, MI ranking, range shift), multi-seed metrics (Macro-F1, MCC, PR-AUC, ROC-AUC, FPR@95/99% recall, 10-bin ECE, bootstrap CIs, McNemar tests), true Leave-One-Attack-Out open-set evaluation, and Integrated Gradients + local occlusion explainers.
- **Evidence**:
  - `make check` passed (`ruff`, `mypy` across 39 files, 51/51 pytest cases passing).
  - Real CSE-CIC-IDS2018 comparison (`artifacts/eval/cicids2018/comparison_report.md`, `synthetic=False`): `paper_faithful` failed leakage audit (223 cross-split duplicates); all 10 `honest` runs passed (0 cross-split duplicates); `DCNNBiLSTM` reached `0.9986±0.0007` acc / `0.9915±0.0035` macro-F1, `DCNNBiLSTMAttn` reached `0.9938±0.0060` macro-F1 with 3x better calibration (`ECE=0.0371` vs `0.1138`), and linear/tree baselines hit `0.9986–1.0000` (confirming single-day DDoS near-separability).
  - Edge-IIoTset comparison (`artifacts/eval/edgeiiot/comparison_report.md`, `synthetic / pending real data`): demonstrated `+0.0926` macro-F1 / `+0.1106` PR-AUC inflation from SMOTE-before-split (`paper_faithful` `0.7618±0.0453` vs `honest` `0.6693±0.0408`, `Audit Passed=False` vs `True`).
- **Next**: Phase 3 — ONNX export, dynamic-shape validation, int8 quantization with accuracy-delta gate, Ed25519 signing, model cards, stage registry, and edge CPU latency/throughput/RAM benchmarking.

## Phase 3 — Edge Optimization & Export
- **Status**: Complete
- **Actions**:
  - Implemented dynamic-batch ONNX FP32 export + PyTorch parity checks (`src/fogguard/export/onnx_export.py`), dynamic QInt8 quantization with accuracy-delta gating (`src/fogguard/export/quantize.py`), Ed25519 manifest signing & tamper verification (`src/fogguard/export/signing.py`), model cards (`src/fogguard/export/model_card.py`), staged governance registry (`src/fogguard/export/registry.py`), and CPU latency/throughput/RAM benchmarking (`src/fogguard/export/benchmark.py`).
  - Wired `fogguard export onnx|quantize|bench` and `fogguard model list|register|promote|rollback` CLI commands (`src/fogguard/cli/{export_cmd,model_cmd,main}.py`), including automatic Ed25519 re-signing when `bench` updates `model_card.md`.
- **Evidence**:
  - `artifacts/export/edge_benchmark.json`: `dcnn_bilstm` ONNX FP32 `p95=1.474 ms` (`3692.0 flows/s`, `1378.03 KB`), ONNX INT8 `p95=1.423 ms` (`3519.9 flows/s`, `1329.64 KB`); `dcnn_bilstm_lite` ONNX INT8 `p95=0.424 ms` (`15476.8 flows/s`, `142.61 KB`, `-8.0%` size); both `0.0` accuracy delta across 999 real CSE-CIC-IDS2018 holdout flows.
  - `artifacts/export/dnn_benchmark.json`: `dnn` ONNX INT8 `p95=0.067 ms` (`566710.2 flows/s`, `80.84 KB`, `-72.74%` size); registry (`artifacts/registry/registry.json`) promoted `dcnn-bilstm-flagship` -> `production`, `dcnn-bilstm-lite` -> `canary` (20%), and honestly blocked `dnn-fast` at `staging` (`audit_passed=False` due to shuffled-label sanity probe `0.693` vs `0.586`).
- **Next**: Phase 4 — Security-annotated workflow DSL (`fogguard-workflow/v1`), type & lattice IFC static analyzer, DAG compiler, SARIF output, and `security-reviewer` gate.

## Phase 4 — Workflow DSL & Static Analyzer
- **Status**: Complete (`Security Reviewer` Approved)
- **Actions**:
  - Built `fogguard-workflow/v1` Pydantic schema + bounded size/slug/level validators (`src/fogguard/workflow/schema.py`) and line-tracking strict `yaml.SafeLoader` parser rejecting duplicate keys (`src/fogguard/workflow/parser.py`).
  - Implemented Anzer-inspired `Maybe[T]` + structural domain subtyping checker with anchored positive unwrap predicates and strict `coalesce`/`for_each`/`recurse` rules (`src/fogguard/workflow/typecheck.py`).
  - Implemented lattice IFC propagation across unified resolved edges (`spec.resolved_edges()`), catching explicit/implicit branch taint flows, external sink leaks, integrity violations, and isolated `kind: declassify` gates (`src/fogguard/workflow/ifc.py`).
  - Implemented graph reachability, bounded back-edge cycle verification, worst-case loop-weighted latency budget checking, Serverless Trilemma double-billing warnings (`src/fogguard/workflow/analyzer.py`), SARIF v2.1.0 serializer (`src/fogguard/workflow/sarif.py`), DAG compiler & fail-closed Ed25519 plan verification (`src/fogguard/workflow/compiler.py`), and hardened `src/fogguard/export/signing.py` (atomic `0o600` keygen, path-traversal checks, fail-closed verification).
  - Authored `workflows/detect-and-respond.yaml` (flagship zero-error/zero-warning pipeline) plus `workflows/bad-ifc-leak.yaml` & `workflows/bad-trilemma-sync.yaml`, and wired `fogguard workflow lint|compile|sign`.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 55 files + 100/100 `pytest` cases passing (including 45+ valid/invalid/mutation workflows & security regression tests).
  - `make workflow-lint`: `fogguard-detect-and-respond` PASS (`errors=0, warnings=0, notes=0, critical_path=104.0ms`); compiled & signed `artifacts/workflows/detect-and-respond.plan.json` (`plan_sha256=79dab38c...`).
  - `Security Reviewer` subagent sign-off: `APPROVED`.
- **Next**: Phase 5 — Serverless runtime orchestrator (`LocalRuntime` & `OpenFaaSRuntime` adapter), Event-Condition-Action triggers, NATS JetStream / in-memory pubsub bus, tail-call elision, osmotic `lite`/`full` degradation, stateless function handlers, and Hypothesis trilemma property tests.

## Phase 5 — Serverless Runtime Orchestrator & Stateless Pipeline Functions
- **Status**: Complete
- **Actions**:
  - Built safe AST predicate evaluator blocking arbitrary builtins/dunders (`src/fogguard/runtime/expr.py`), async pub/sub message bus (`InMemoryBus` with blake2b-jitter retries, idempotency deduplication & DLQ + `NatsJetStreamBus` adapter in `src/fogguard/runtime/bus.py`), and `WorkflowOrchestrator` supporting `LocalRuntime`, `OpenFaaSRuntime` HTTP adapter, ECA triggers, bounded tail-call trampoline (`max_call_stack_depth == 1`), `parallel`/`branch`/`for_each`, zero wait double-billing accounting, and `auto`/`full`/`lite` osmotic degradation (`src/fogguard/runtime/orchestrator.py`).
  - Implemented all stateless FaaS pipeline handlers (`capture`, `featurize`, `coalesce`, `validate`, `infer` wired to live flagship & lite ONNX Runtime sessions, `declassify` field sanitization, `explain`, `drift`, `decide`, `enforce` observe-default, `audit` in `src/fogguard/functions/registry.py`) plus `fogguard workflow run`.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 59 files + 105/105 `pytest` cases passed (including Hypothesis property tests verifying Serverless Trilemma & substitution principle across arbitrary chains and bounded tail-call recursion depths).
- **Next**: Phase 6 — Cloud-IoT continuum discrete-event placement simulator, all 8 placement strategies (Paper A P2 + Security-Aware two-stage), failure & 24h cloud-disconnect fallback, MAPE self-adaptation loop, and `fogguard sim run|compare`.

## Phase 6 — Fog Placement Simulator & MAPE Self-Adaptation
- **Status**: Complete
- **Actions**:
  - Built continuum graph topology model (`FogNode`, `NetworkLink`, Dijkstra `shortest_path`, failure/partition injectors, `build_synthetic_topology(n_nodes=6..500)` in `src/fogguard/placement/topology.py`).
  - Implemented all 8 Paper A P2 placement strategies (`Static`, `LeastImpedance`, `RandomProportional`, `RoundRobin`, `MultiCriteria`/Skippy, `LatencyGreedyUCB`/Pinto with forced edge fallback, `AuctionBased`/Bermbach, and two-stage `SecurityAware` with per-candidate rejection explanations in `src/fogguard/placement/strategies.py`).
  - Built discrete-event placement simulator (`src/fogguard/placement/simulator.py`), autonomous `MapeController` loop (`src/fogguard/placement/mape.py`), and `fogguard sim run|compare` CLI commands (`src/fogguard/cli/sim_cmd.py`).
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 64 files + 109/109 `pytest` cases passed (including 200-node mesh scale check and MAPE cloud-disconnect/SLA-breach test).
  - `artifacts/sim/placement_comparison.md`: across 30 nodes / 300 flows with node failures and cloud disconnect, `static` hit `p95=172.70 ms`, performance-only strategies suffered `0.000–0.500` security compliance (`auction_based` `0.0`, `least_impedance` `0.317`, `multi_criteria` `0.360`), while `security_aware` achieved `p95=125.83 ms` (`<= 150 ms` SLA) with `1.000` (`100%`) trust & privacy compliance.
- **Next**: Phase 7 — Runtime defense-in-depth security controls (Valve runtime IFC sidecar + post-invocation cleanups, Trapeze faceted store, `wasmtime` WASM sandbox, attestation & Clemmys chain envelopes, S-FaaS signed execution receipts & reconciliation, hash-chained append-only tamper-evident audit log + `fogguard audit verify`, mTLS/SPIFFE & SOPS configs, multi-tenancy/RBAC, STRIDE threat model `docs/threat-model.md`, and `Security Reviewer` sign-off).

## Phase 7 — Defense-in-Depth Runtime Security & Audit Trail
- **Status**: Complete (`Security Reviewer` Approved)
- **Actions**:
  - Built fail-closed `ValveSidecar` (`src/fogguard/security/valve_ifc.py`: learning/enforcing modes, deny-by-default topics/egress/FS writes, symlink-safe post-invoke scratch wipe) and explicit-caller `FacetedStore` (`src/fogguard/security/trapeze.py`).
  - Built isolated `wasmtime` WebAssembly sandbox (`src/fogguard/security/wasm_sandbox.py`: zero host imports, fuel metering, memory/table caps, clean `Trap` handling).
  - Built honest 4-tier `AttestationProvider` abstraction (`src/fogguard/security/attestation.py`: `none`, `signed-digest`, `tpm`, `sgx-gramine` with cryptographically signed `hardware_simulated` + `allow_simulated=False` fail-closed default per ADR 0005).
  - Built Clemmys chained hop envelopes with cross-tenant continuity & bounded FIFO replay protection (`src/fogguard/security/clemmys.py`) and S-FaaS Ed25519 signed execution receipts (`src/fogguard/security/receipts.py`).
  - Built thread-safe `TamperEvidentAuditLog` requiring signed checkpoints by default (`src/fogguard/security/audit_log.py` + `fogguard audit verify|tail`), constant-time SHA-256 RBAC & local SPIFFE X.509 mTLS bundle generator (`src/fogguard/security/rbac.py`), `.sops.yaml`, and 1:1 STRIDE `docs/threat-model.md`.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 73 files + 117/117 `pytest` cases passed.
  - `Security Reviewer` subagent sign-off: `APPROVED`.
- **Next**: Phase 8 — Declarative YAML policy engine (`observe-only`, `balanced`, `strict`, OPA/Rego bridge), guarded enforcement agent (`nftables`/`iptables`/virtual, safe `observe` default, CIDR allowlists, blast-radius caps, TTL expiry, approval queue, kill switch & startup rollback), and `Security Reviewer` safety check.

## Phase 8 — Policy Engine & Guarded Enforcement Agent
- **Status**: Complete (`Security Reviewer` Approved)
- **Actions**:
  - Built declarative `fogguard-policy/v1` schema & strict YAML loader with monotonic threshold checks, `::ffff:0:0/96` IPv4-mapped IPv6 overlap normalization, and `net.cidr_intersects` OPA/Rego export (`src/fogguard/enforcement/policy.py`, `policies/{observe-only,balanced,strict}.yaml`).
  - Built strictly scoped netfilter drivers (`NoopVirtualDriver`, `NftablesDriver` `inet fogguard_guard` with IPv4+IPv6 timeout sets, `IptablesDriver` `FOGGUARD_GUARD` with exact `-D` cleanup and trusted system path resolution in `src/fogguard/enforcement/drivers.py`).
  - Built thread-safe `GuardedEnforcer` (`src/fogguard/enforcement/agent.py`) featuring safe `observe` default, Ed25519 signed enforcement commands with timestamp & persistent anti-replay protection, blast-radius rate/total caps, TTL reaping, persistent operator approval queue, persistent kill switch, startup crash-recovery rollback, fail-closed `fn_enforce` wiring, and `fogguard policy|enforcement` CLIs.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 78 files + 121/121 `pytest` cases passed.
  - `Security Reviewer` subagent sign-off: `APPROVED`.
- **Next**: Phase 9 — FastAPI REST + WebSocket API (`fogguard.api`, RBAC, OpenAPI, `/metrics`, `/healthz`, `/ready`), React+TS+Vite live dashboard (`dashboard/`), and Prometheus/Grafana/OpenTelemetry observability configs.

## Phase 9 — API, React Dashboard & Observability
- **Status**: Complete
- **Actions**:
  - Built FastAPI REST + WebSocket service (`src/fogguard/api/{app,metrics,telemetry}.py`) with Prometheus `/metrics` (`fogguard_flows_scored_total`, `fogguard_inference_latency_ms`, `fogguard_active_blocks`, `fogguard_kill_switch_active`, `fogguard_drift_psi`, `fogguard_audit_entries_total`), `/healthz`, `/ready`, `X-Correlation-Id` middleware, RBAC bearer guards on policy/enforcement mutations (preserving safe-by-default `enforce_opt_in=False`), live flow replay, WebSocket `/ws/stream`, and SPA static serving (`fogguard serve`).
  - Built interactive 6-view dark-mode React 19 + TypeScript SecOps console (`dashboard/` — Live Triage, Policy/Enforcement/Kill-Switch, Cloud-IoT Topology + 8-strategy simulation, Models/ONNX benchmarks, Security/Audit Ledger, Executive Summary Report) and compiled via `tsc && vite build`.
  - Authored Prometheus scrape & alert rules (`deploy/observability/{prometheus.yml,alert_rules.yml}`), OpenTelemetry collector (`deploy/observability/otel-collector.yaml`), and Grafana dashboard JSON (`deploy/observability/grafana-dashboard.json`).
- **Evidence**:
  - `npm run build` (`tsc && vite build`): 29 modules bundled in 873ms (`dist/index.html`, CSS/JS verified).
  - `make check`: `ruff` + `mypy` across 81 files + 122/122 `pytest` cases passing (including `TestClient` API, RBAC, replay, Prometheus exposition, built SPA serving, and WebSocket stream verification).
- **Next**: Phase 10 — Multi-stage non-root Dockerfiles (`deploy/docker/`), full laptop Docker Compose stack (`deploy/compose/`), Helm chart (`deploy/helm/fogguard/`), k3s + OpenFaaS provisioning & failover scripts (`deploy/k3s/`), GitHub Actions CI/CD + nightly workflow, `fogguard deploy local|k3s|down`, and `Infra Reviewer` sign-off.

## Phase 10 — Packaging, Compose, Helm, k3s, Terraform & CI/CD
- **Status**: Complete (`Infra Reviewer` Approved)
- **Actions**:
  - Built hardened multi-stage non-root Dockerfiles (`deploy/docker/{Dockerfile.api,Dockerfile.edge-worker,Dockerfile.enforcer}` UID 10001/10002 with `HEALTHCHECK`, wheel contract bundling via `pyproject.toml`, and `src/fogguard/data/contracts.py` contract-dir fallbacks), plus comprehensive `.dockerignore`.
  - Built long-lived runtime entrypoints: OpenFaaS-compatible HTTP/ASGI FaaS worker (`src/fogguard/functions/handler.py` + `fogguard workflow worker`) and signal-safe TTL-pruning agent daemon (`fogguard enforcement serve`).
  - Built dual-network hardened Compose stack (`deploy/compose/{docker-compose.yml,.env.example}`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, named runtime volume, Grafana auto-provisioning under `deploy/observability/grafana-provisioning/`).
  - Built Helm chart (`deploy/helm/fogguard/` with restricted defaults, opt-in `NET_ADMIN` + `hostNetwork` enforcer gating, split `NetworkPolicy`, liveness/readiness probes), k3s/OpenFaaS scripts (`deploy/k3s/`), Terraform deployment (`deploy/terraform/`), GitHub Actions CI/CD & nightly workflows (`.github/workflows/{ci,nightly}.yml` with Trivy scans, SPDX SBOMs, Cosign OIDC release signing), and `fogguard deploy validate|local|k3s|down`.
- **Evidence**:
  - `fogguard deploy validate`: all 6 manifest/CI validation groups PASS (`artifacts/deploy/validation_report.json`); Docker/Helm/Terraform host CLIs transparently recorded as skipped on Windows host lacking those binaries.
  - `fogguard deploy local --in-process --smoke`: HTTP 200 across `/healthz`, `/ready`, `/metrics`, `/`, live replay, and verified audit ledger (`artifacts/deploy/local_demo_summary.json`).
  - `make check`: `ruff` + `mypy` across 83 source files + 125/125 `pytest` cases passed.
  - `Infra Reviewer` subagent sign-off: `APPROVED`.
- **Next**: Phase 11 — Author 15 project skills in `.claude/skills/`, 4 subagents in `.claude/agents/`, `.claude/settings.json`, and real `fogguard mcp` stdio MCP server (`src/fogguard/mcp/server.py`) with 7 tools.

## Phase 11 — Claude Code Skills, Subagents, & Guarded MCP Server
- **Status**: Complete
- **Actions**:
  - Authored all 15 invocable project skills under `.claude/skills/<name>/SKILL.md`, 4 specialized review/doc subagents under `.claude/agents/`, and allowlist/deny-rule + lint hook configuration in `.claude/settings.json`.
  - Implemented `src/fogguard/mcp/server.py` using `mcp 2.x` `MCPServer` exposing 7 FogGuard tools (`inspect_system_health`, `analyze_workflow_dsl`, `simulate_placement`, async `score_traffic_sample`, `query_alerts_and_models`, `verify_audit_ledger`, and guarded `toggle_enforcement_kill_switch` with explicit phrase confirmation, sliding-window rate limiter, path-containment validation, and signed audit logging) and activated `fogguard mcp` (`stdio`/`sse`/`streamable-http`).
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 84 source files + 127/127 `pytest` cases passed (validating all 15 skills against live CLI probes, all 4 subagent definitions, and all 7 MCP tools including `MCPServer.list_tools()`, async `call_tool()`, confirmation phrase denial, and sliding-window rate limit rejection).
- **Next**: Phase 12 — Isolated-lab red-team hardening (`src/fogguard/redteam/`, `fogguard redteam run|load|chaos|adversarial`) covering API/ONNX load throughput & p50/p95/p99, chaos fault injection, bounded feature-space PGD/FGSM adversarial perturbations & distribution shift, and `>= 80%` code coverage audit.

## Phase 12 — Isolated-Lab Hardening, Chaos, Adversarial, & Code Coverage
- **Status**: Complete
- **Actions**:
  - Built isolated-lab hardening engine (`src/fogguard/redteam/suite.py`) and CLI (`src/fogguard/cli/redteam_cmd.py` -> `fogguard redteam run|load|chaos|adversarial`) wired cleanly into `src/fogguard/cli/main.py` and `.github/workflows/nightly.yml`.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 87 source files + 129/129 `pytest` cases passed (`83%` statement coverage across 7,494 statements in `src/fogguard`, recorded in `artifacts/eval/coverage.json`).
  - `fogguard redteam run --output-dir artifacts/redteam` PASS (`artifacts/redteam/redteam_report.md`):
    - API+Workflow load (`n=80`): `14.57 RPS`, `0` errors, `p50=65.635 ms`, `p95=73.015 ms`, `0.0 ms` coordinator wait double-billed.
    - Chaos fault injection: DLQ captured injected bus failures (`1`), `0.98` cloud-disconnect compliance (`0.0` trust/privacy violations), crash-recovery orphan-rule flush, and deterministic audit tamper rejection.
    - Invariant-bounded adversarial & shift (`real-cicids2018`, `n=120`): clean `1.0`, bounded FGSM `eps=0.15` `1.0`, bounded PGD-5 `eps=0.25` `0.9917` (`0.9917` transfer to `model_int8.onnx`), distribution shift (`sigma=0.25`) `1.0` accuracy & stability.
- **Next**: Phase 13 — Artifact-driven research report builder (`fogguard report build` -> `docs/report/research-report.md`), `docs/paper-traceability.md`, `docs/architecture.md`, operator runbooks under `docs/runbooks/`, final `README.md` & `CHANGELOG.md`, full multi-reviewer verification (`doc-writer`, `ml-reviewer`, `security-reviewer`, `infra-reviewer`), and `v1.0.0` tag.

## Phase 13 — Final Reports, Paper Traceability, Runbooks & `v1.0.0` Release
- **Status**: Complete
- **Actions**:
  - Built pure artifact-driven research report generator (`src/fogguard/cli/report_cmd.py`, `fogguard report build`) compiling 9 verified JSON artifacts into `docs/report/research-report.md` and `artifacts/report/report_manifest.json` (`tests/unit/test_report_builder.py`).
  - Authored `docs/paper-traceability.md` (1:1 Paper A P1/P2/P3 & Paper B matrix), `docs/architecture.md` (Mermaid continuum, sequence, and defense-in-depth diagrams), 4 incident runbooks (`docs/runbooks/{incident-kill-switch,model-rollback,cloud-disconnect,audit-tamper}.md`), updated verbatim Apache-2.0 `LICENSE`, `CITATION.cff` `1.0.0`, `README.md`, and `CHANGELOG.md`.
- **Evidence**:
  - `make check`: `ruff` + `mypy` across 88 source files + `130/130` `pytest` cases passed (`83.01%` statement coverage across `6316/7609` statements in `src/fogguard`).
  - `make doctor` (`healthy=True`, `0` required failures), `make workflow-lint` (`PASS`), `fogguard deploy validate` (`PASS` across all 6 groups), `fogguard redteam run` (`PASS`, `13.9 RPS`, `0.9917` bounded PGD accuracy), and `fogguard report build` (`9/9` JSON sources ingested).
  - Multi-reviewer release gates (`Infra Reviewer`, `ML Reviewer`, `Security Reviewer`, `Doc Writer`): signed off cleanly.

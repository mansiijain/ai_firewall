# Changelog

All notable changes to FogGuard AI Firewall are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-12-08

### Added
- **Phase 0**: Audited legacy MVP under `legacy/`, added ADRs `0001–0005`, `Makefile`, `pyproject.toml`, `LICENSE` (Apache-2.0), `CITATION.cff`, and `fogguard doctor`.
- **Phase 1**: Real `CSE-CIC-IDS2018` DDoS ingestion (`1,048,575` normalized rows in `cicflow-v1`) + deterministic synthetic `Edge-IIoTset` fallback (`edgeiiot-v1`), pure-Python PCAP/flow/protocol extractors, and golden PCAP parity audits.
- **Phase 2**: Hybrid `DCNNBiLSTM`, `DCNNBiLSTMAttn`, `DCNNBiLSTMLite`, neural & ML baselines (`safetensors`, zero pickles), Optuna HPO, MLflow tracking, leakage audits revealing paper cross-split duplicates (`223` vs `0`), McNemar, LOAO open-set, and Integrated Gradients / occlusion explainability.
- **Phase 3**: Dynamic ONNX FP32 + INT8 quantization (`0.0` accuracy loss on 999 real holdouts), Ed25519 bundle signatures, gated model registry, and CPU edge benchmarks (`dcnn_bilstm` INT8 `p95=1.331 ms`, `dcnn_bilstm_lite` INT8 `p95=0.445 ms`).
- **Phase 4–5**: Security-annotated workflow DSL (`fogguard-workflow/v1`), Anzer subtyping, Bell-LaPadula/Biba lattice IFC, Trilemma static analyzer + SARIF v2.1.0, Ed25519-signed compiled DAGs, safe AST evaluator, `InMemoryBus` / `NatsJetStreamBus`, `WorkflowOrchestrator`, and Hypothesis Trilemma proofs.
- **Phase 6**: Cloud-IoT continuum simulator (`FogTopology`), all 8 Paper A P2 strategies (`security_aware`: `100%` compliance, `p95=125.83 ms`), cloud disconnect fallback, and `MapeController`.
- **Phase 7–8**: `ValveSidecar` IFC, `FacetedStore`, `wasmtime` WASM sandbox, 4-tier `AttestationProvider`, Clemmys chained envelopes, S-FaaS receipts, `TamperEvidentAuditLog`, RBAC & SPIFFE mTLS bundle, `.sops.yaml`, STRIDE threat model, declarative YAML + Rego policy engine, IPv4/IPv6 allowlists, `GuardedEnforcer` (`observe` default), and persistent kill switch / crash recovery.
- **Phase 9–10**: FastAPI REST + WebSocket API (`/metrics`, `/healthz`, `/ready`), 6-view React 19 SecOps dashboard, Prometheus/Grafana/OTEL stack, multi-stage non-root Dockerfiles, hardened Compose, Helm chart, k3s/OpenFaaS scripts, Terraform, and CI/CD (Trivy, SPDX SBOM, Cosign, Nightly).
- **Phase 11–13**: 15 Claude Code skills, 4 reviewer subagents, 7-tool rate-limited MCP 2.x server (`fogguard mcp`), isolated-lab red-team hardening (`83.01%` test coverage across `src/fogguard`), `fogguard report build`, architecture diagrams, paper traceability matrix, and operator incident runbooks.

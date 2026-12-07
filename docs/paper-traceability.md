# Research Paper Traceability Matrix

FogGuard's implementation is licensed under **Apache-2.0** (`LICENSE`, `CITATION.cff`) and demonstrates every core concept from its two foundational **CC BY 4.0** research papers as working, tested modules and measured artifacts.

---

## Paper A: Bocci, Forti, Ferrari, & Brogi (2021) — **CC BY 4.0**
*"Secure FaaS orchestration in the fog: how far are we?"*, Computing 103:1025–1056 (`10.1007/s00607-021-00924-y`, **CC BY 4.0**).

### Perspective P1 — Defining FaaS Orchestrations

| Paper Concept / Reference | FogGuard Implementation | Verification & Artifacts |
|---|---|---|
| Serverless Trilemma (Baldini et al.: black-box functions, substitution principle, no double-billing waits) | `src/fogguard/workflow/analyzer.py`, `src/fogguard/runtime/orchestrator.py` | Hypothesis property tests in `tests/unit/test_runtime_orchestrator.py`; `artifacts/workflows/detect-and-respond.plan.json` |
| Anzer Type-Checked DSL (`Maybe[T]` & structural subtyping) | `src/fogguard/workflow/typecheck.py`, `src/fogguard/workflow/schema.py` | `tests/unit/test_workflow_analyzer.py` |
| Triggerflow 4-tuple ECA triggers (`event, context, condition, action`) & safe AST predicates | `src/fogguard/workflow/schema.py`, `src/fogguard/runtime/expr.py` | `tests/unit/test_runtime_orchestrator.py` |
| SKC / SPL composition (`sequence`, `parallel`, `branch`, `for_each`, bounded `tail_call` recursion) | `src/fogguard/workflow/schema.py`, `src/fogguard/runtime/orchestrator.py` | `workflows/detect-and-respond.yaml`, `workflows/bad-trilemma-sync.yaml` |
| EdgeBench tier annotations (`iot`, `edge`, `fog`, `cloud`) & static SARIF export | `src/fogguard/workflow/sarif.py`, `src/fogguard/workflow/compiler.py` | `artifacts/workflows/detect-and-respond.sarif`, `make workflow-lint` |

### Perspective P2 — Executing Orchestrations in the Fog

| Paper Concept / Reference | FogGuard Implementation | Verification & Artifacts |
|---|---|---|
| Cloud-IoT continuum graph & link impedance / failure / partition mutators | `src/fogguard/placement/topology.py` | `tests/unit/test_placement_and_mape.py` (up to 200-node meshes in tests; topology supports up to 500 nodes) |
| Surveyed strategies (`Static`, `LeastImpedance`, `RandomProportional`, `RoundRobin`, `MultiCriteria`/Skippy, `LatencyGreedyUCB`/Pinto forced local fallback, `AuctionBased`/Bermbach, two-stage `SecurityAware`) | `src/fogguard/placement/strategies.py`, `src/fogguard/placement/simulator.py` | `artifacts/sim/placement_comparison.{md,json}` (`security_aware`: `p95=125.83 ms`, `1.000` compliance vs `0.000–0.500` for unguarded strategies) |
| Osmotic / MAPE-K self-adaptation loop under SLA breach & cloud disconnect | `src/fogguard/placement/mape.py`, `src/fogguard/functions/registry.py` (`osmotic_variant`) | `tests/unit/test_placement_and_mape.py` |
| Real Kubernetes/OpenFaaS Edge worker & failover stack | `src/fogguard/functions/handler.py`, `deploy/k3s/{setup-k3s-openfaas.sh,openfaas-stack.yaml,failover-smoke.sh}`, `deploy/helm/fogguard/` | `fogguard deploy validate`, `tests/unit/test_deploy_and_manifests.py` |

### Perspective P3 — Securing FaaS Orchestrations

| Paper Concept / Reference | FogGuard Implementation | Verification & Artifacts |
|---|---|---|
| Static & runtime Information-Flow Control (Valve sidecar, Bell-LaPadula confidentiality & Biba integrity lattice, isolated `declassify`) | `src/fogguard/workflow/ifc.py`, `src/fogguard/security/valve_ifc.py` | `workflows/bad-ifc-leak.yaml`, `tests/unit/test_security_controls.py` |
| Faceted multi-principal store (Trapeze explicit caller labels) | `src/fogguard/security/trapeze.py` | `tests/unit/test_security_controls.py` |
| Lightweight WASM isolation (`wasmtime` zero host imports, fuel & memory limits) | `src/fogguard/security/wasm_sandbox.py` | `tests/unit/test_security_controls.py` |
| Signed-quote 4-tier Attestation abstraction (fail-closed `allow_simulated=False`) | `src/fogguard/security/attestation.py`, `docs/adr/0005-attestation-honesty.md` | `tests/unit/test_security_controls.py` |
| Clemmys chained hop envelopes & bounded replay protection | `src/fogguard/security/clemmys.py` | `tests/unit/test_security_controls.py` |
| S-FaaS signed execution receipts & tamper-evident hash-chained audit ledger | `src/fogguard/security/receipts.py`, `src/fogguard/security/audit_log.py` | `fogguard audit verify`, `tests/unit/test_security_controls.py` |
| Constant-time RBAC, SPIFFE mTLS bundle, SOPS config, & 1:1 STRIDE Threat Model | `src/fogguard/security/rbac.py`, `.sops.yaml`, `docs/threat-model.md` | `tests/unit/test_api_and_observability.py` |

---

## Paper B: Hnamte & Hussain (2023) — **CC BY 4.0**
*"DCNNBiLSTM: An Efficient Hybrid Deep Learning-Based Intrusion Detection System"*, Telematics and Informatics Reports 10:100053 (`10.1016/j.teler.2023.100053`, **CC BY 4.0**).

| Paper B Concept | FogGuard Implementation | Honest Critical Findings & Artifacts |
|---|---|---|
| Hybrid Conv1D + BiLSTM deep IDS architecture + lite/attention ablations & 4 sklearn/LightGBM baselines | `src/fogguard/models/neural.py`, `src/fogguard/models/baselines.py` | `tests/unit/test_models_and_training.py` |
| Versioned CSE-CIC-IDS2018 (`cicflow-v1`) & Edge-IIoTset (`edgeiiot-v1`) feature contracts + PCAP parity | `configs/contracts/{cicflow-v1,edgeiiot-v1}.yaml`, `src/fogguard/features/{pcap,flow,protocol,parity}.py` | `artifacts/parity/parity_report.md` (`cicflow-v1`: 70 deployable, 6 dead counters flagged; `edgeiiot-v1`: 45 deployable, 1 stateful excluded) |
| Leakage audit contrasting Paper-Faithful naive split vs Honest group-dedup + train-only SMOTE pipeline | `src/fogguard/evaluation/audits.py`, `src/fogguard/evaluation/runner.py`, `configs/experiments/*.yaml` | `artifacts/eval/cicids2018/comparison_report.md` (`223` cross-split duplicates in `paper_faithful` -> `Audit Passed = False`; `0` duplicates in `honest` -> `Audit Passed = True`) & `artifacts/eval/edgeiiot/comparison_report.md` (marked `synthetic / pending real data`) |
| Statistical significance (McNemar), Calibration (ECE), Open-Set LOAO, & IG Explanations | `src/fogguard/evaluation/{metrics,openset,explain}.py` | `tests/unit/test_evaluation_and_audits.py`, `artifacts/eval/*/comparison_report.json` |
| Zero-pickle Safetensors + dynamic ONNX FP32/INT8 quantization + Ed25519 signing & model registry gates | `src/fogguard/export/{onnx_export,quantize,signing,registry,benchmark,model_card}.py` | `artifacts/export/edge_benchmark.json` (`dcnn_bilstm` INT8 `p95=1.331 ms`, `3637.5 fps`; `dcnn_bilstm_lite` INT8 `p95=0.445 ms`, `16662.6 fps`), `artifacts/registry/registry.json` (`dnn-fast` gated at `staging`) |
| Bounded feature-space PGD/FGSM adversarial & distribution-shift robustness | `src/fogguard/redteam/suite.py` | `artifacts/redteam/redteam_report.md` |

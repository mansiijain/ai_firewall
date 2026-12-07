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

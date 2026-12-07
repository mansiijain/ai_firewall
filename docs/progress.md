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

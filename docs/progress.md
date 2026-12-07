# FogGuard Build Progress Log

## Phase 0 — Audit & Scaffolding
- **Status**: Complete
- **Actions**:
  - Archived original MVP files under `legacy/phase1_mvp/`, baseline artifacts under `legacy/artifacts/`, and legacy tests under `tests/legacy/`.
  - Authored `docs/adr/0001`–`0005`, `LICENSE`, `CITATION.cff`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CLAUDE.md`, `pyproject.toml`, `Makefile`, CI workflow skeleton, and `fogguard doctor`.
- **Evidence**: `make doctor` healthy; `make check` passed (25/25 tests).

## Phase 1 — Data Layer & Feature Contracts
- **Status**: Complete
- **Actions**:
  - Authored versioned YAML feature contracts (`configs/contracts/cicflow-v1.yaml` and `edgeiiot-v1.yaml`) and Pydantic contract validator (`fogguard.data.contracts`).
  - Implemented resumable SHA-256 downloader (`fogguard.data.downloaders`), streaming Parquet converter/profiler (`fogguard.data.loaders`), deterministic synthetic CSV & pure-Python golden PCAP generator (`fogguard.data.synthetic`).
  - Implemented pure-Python libpcap reader, `CICFlowExtractor`, `EdgeIIoTProtocolExtractor`, and feature parity auditor (`fogguard.features`).
  - Wired `fogguard data fetch|validate|profile|parity` CLI commands.
  - Downloaded and validated real CSE-CIC-IDS2018 DDoS (`Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`, 1,048,575 rows) plus deterministic synthetic Edge-IIoTset (15,000 rows, tagged `synthetic / pending real data`).
- **Evidence**:
  - `make check` passed (`ruff`, `mypy`, 32/32 pytest cases passing).
  - `cicflow-v1` validated all 1,048,575 real CSE-CIC-IDS2018 rows (`valid=True`, 0 missing/oob columns) and uncovered **487,179 exact duplicate feature rows (46.5%)** — direct empirical evidence explaining Paper B's 100% random-split accuracy.
  - Golden PCAP parity audit (`artifacts/parity/parity_report.md`) confirmed exact match across all 70 deployable `cicflow-v1` features and 45 deployable `edgeiiot-v1` features while flagging 6 legacy bulk counters and 1 dissector-only field as non-deployable.
- **Next**: Phase 2 — PyTorch models (`DNN`, `CNN1D`, `AE`, `LSTM`, `DCNNBiLSTM` Algorithm 1, `DCNNBiLSTM-Attn`), classical baselines, training pipeline (`paper_faithful` vs `honest`), leakage & sanity audits, Optuna, explainability, and MLflow tracking.

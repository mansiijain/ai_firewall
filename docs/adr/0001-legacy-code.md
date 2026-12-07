# ADR 0001: Preservation and Disposition of Legacy Phase 1 Repository Code

- **Status**: Accepted
- **Date**: 2026-12-07

## Context
Cloning `https://github.com/mansiijain/ai_firewall.git` revealed an existing Phase 1 local MVP (`SPEC.md`, `model.py`, `preprocess.py`, `train.py`, `eval_2018.py`, `evaluate_2018.py`, `experiments_2018.py`, `telemetry.py`, `anomaly.py`, `firewall.py`, `main.py`, `live_capture.py`, `attack_simulator.py`, `static/index.html`, `static_samples.json`, `tasks/`, `tests/`, and `artifacts/`).

Important empirical assets already in the repository:
1. Pre-trained 68-feature CIC-IDS-2017 checkpoint (`artifacts/sf_ids_model.pth`, 369 KB, `accuracy=0.9955`, `macro_f1=0.9257`).
2. Cross-dataset evaluation (`artifacts/eval_2018/metrics.json`) proving 0.0% Web Attack detection when transferring CIC-IDS-2017 to CSE-CIC-IDS2018 directly.
3. Shortcut-feature ablation (`artifacts/experiments_2018/results.md`) demonstrating that dropping 5 shortcut columns (`Init_Win_bytes_forward`, `Init_Win_bytes_backward`, `min_seg_size_forward`, `act_data_pkt_fwd`, `Destination Port`) raised cross-network attack detection from 0.0% to 52.8%.
4. Working runtime telemetry (`sqlite3`), `IsolationForest` + Denial-of-Wallet rules, token-bucket rate limiter, allowlist/blocklist, and FastAPI gateway.

## Decision
1. **Never delete prior work**: All superseded root scripts, Phase 1 docs, and static HTML dashboard are moved via `git mv` into `legacy/phase1_mvp/`, and original baseline artifacts (including historical `.pkl` scalers/encoders) are moved into `legacy/artifacts/`.
2. **Keep legacy regression tests alive**: Original tests are moved to `tests/legacy/` with `tests/legacy/conftest.py` binding `sys.path` and working directory so the legacy baseline remains verifiable while the new `src/fogguard/` architecture evolves.
3. **Separate legacy model vs Paper B Algorithm 1**: The original `model.py` (`Conv1d(1->32)->MaxPool->Conv1d(32->64)->MaxPool->BiLSTM(64)->Dense(128)`) differs from Hnamte & Hussain (2023) Algorithm 1. FogGuard implements exact Algorithm 1 + attention ablation in `src/fogguard/models/` while preserving `legacy/phase1_mvp/model.py` untouched.
4. **No pickles in FogGuard**: While `legacy/artifacts/` retains `.pkl` files strictly for legacy regression tests, all new FogGuard artifacts export exclusively as ONNX / `safetensors` + JSON contracts.

## Consequences
- Clean `src/fogguard/` package boundary from Phase 0 onward.
- Historical empirical results remain reproducible and auditable without polluting production security invariants.

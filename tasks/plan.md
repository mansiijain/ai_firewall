# Implementation Plan: AI Firewall — Phase 1 (Research-Paper Baseline, Local)

Source spec: [SPEC.md](../SPEC.md)

## Overview
Complete the research-paper baseline locally across detection (`Hnamte & Hussain 2023`), Fog/MAPE execution (`Bocci et al. 2021`), runtime serverless AI security & DoW defense (`Pathade et al. 2601.11664`), and MLOps foundations (`Kreuzberger et al. 2205.02302`), verified end-to-end with `pytest` and a live local dashboard.

## Architecture Decisions
- Separate runtime telemetry/cost persistence (`telemetry.py`), ML runtime anomaly detection (`anomaly.py`), and active enforcement (`firewall.py`) from HTTP routing (`main.py`) so all components can be unit-tested independently and reused later in AWS Lambda (`mangum`) during Phase 2.
- Use stdlib `sqlite3` + structured JSONL for local runtime logging, blocklist persistence, and MLOps feedback storage (zero extra DB infrastructure needed locally).
- Preserve backward-compatible `/predict` response keys while introducing active enforcement (`403` on active IP block, `429` on token-bucket exhaustion, `ISOLATE`/`THROTTLE` on `/v1/ml/infer` and repeated abusive traffic).

## Task List

### Slice 1: Environment & Test Baseline
- [x] Task 1: Set up `venv/`, update `requirements.txt` (`httpx`, `pytest`), and add `tests/test_model.py` + `model.py` bounds validation.

### Slice 2: Runtime Telemetry, Anomaly Detection & Active Firewall Engine
- [x] Task 2: Implement `telemetry.py` (sliding-window RPS, burstiness, DoW billing cost estimation, drift stats, SQLite/JSONL store) with `tests/test_telemetry_and_anomaly.py`.
- [x] Task 3: Implement `anomaly.py` (`IsolationForest` + statistical DoW/payload rules) and `firewall.py` (allowlist, TTL blocklist, token-bucket rate limiter, adaptive throttling, traffic isolation, feedback loop) with `tests/test_firewall.py`.

### Slice 3: Hardened FastAPI Gateway & ML Pipeline Fixes
- [x] Task 4: Refactor `main.py` with `lifespan`, strict `NaN`/`Inf` validation, `/metrics`, `/demo-flows`, `/predict/batch`, `/v1/ml/infer`, `/blocklist/*`, `/alerts/clear`, `/feedback`, fixed CORS & `/explain`, and full `tests/test_api.py`.
- [x] Task 5: Harden `preprocess.py`, `train.py`, `attack_simulator.py`, `live_capture.py`, and `evaluate_2018.py` (port `8000`, safe p95, validation split + best checkpointing, `--drop-shortcut` / `--clip`) with `tests/test_pipeline.py`.

### Slice 4: Interactive Dashboard, Docker & Documentation
- [x] Task 6: Upgrade `static/index.html` (same-origin URL, `/demo-flows`, DoW stress test, live `/alerts` + `/explain` + `/blocklist` + `/feedback`, dynamic `/metrics`, XSS-safe DOM rendering).
- [x] Task 7: Update `.gitignore`, `Dockerfile`, and `README.md`, run full `pytest -v`, live server + simulator verification, and code review.

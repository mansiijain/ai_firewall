# Spec: AI Firewall (Serverless AI Security + MLOps) — Phase 1 (Local Baseline)

## Objective
Complete the **research-paper baseline** locally in `ai-firewall` by integrating:
1. **Hnamte & Hussain (2023)** — Hardened `DCNNBiLSTM` preprocessing, validation-split training, best-checkpoint saving, and cross-dataset evaluation (`eval_2018.py`).
2. **Bocci et al. (2021)** — Containerized Fog-node execution with a closed-loop **Monitor–Analyse–Plan–Execute (MAPE)** cycle and billing/cost tracking.
3. **Pathade et al. (`arXiv:2601.11664`)** — Runtime monitoring (RPS, burstiness, payload/tensor validation, latency, memory/cost footprint), separate ML-based runtime anomaly detection (Isolation Forest + DoW rules), a protected target ML endpoint (`/v1/ml/infer`), and active mitigation (`ALLOW`, `REVIEW`, `THROTTLE`, `ISOLATE`, `BLOCK` with TTL IP blocklist & token-bucket rate limiting).
4. **Kreuzberger et al. (`arXiv:2205.02302`)** — MLOps foundations: structured persistent telemetry/alert storage (SQLite + JSONL), model registry/version metadata, drift & latency monitoring, operator feedback loop (`/feedback`), and automated `pytest` suite.

## Tech Stack
- **Language:** Python 3.11+ (local venv on Python 3.13, Docker `python:3.11-slim`)
- **ML / Data:** PyTorch, `scikit-learn` (`StandardScaler`, `IsolationForest`), `pandas`, `numpy`, `joblib`, `matplotlib`
- **API / UI:** FastAPI, Uvicorn, Pydantic v2, SQLite (`sqlite3` stdlib), vanilla HTML/CSS/JS (`static/index.html`)
- **Testing:** `pytest`, `httpx`

## Commands
```bash
# Setup local venv
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Run tests
pytest -v

# Run local Fog-Node AI Firewall server
uvicorn main:app --host 127.0.0.1 --port 8000

# Replay held-out flows
python attack_simulator.py --url http://127.0.0.1:8000 --n 100 --delay 0.05

# Build & run container
docker build -t ai-firewall .
docker run -p 8000:8000 ai-firewall
```

## Project Structure
- `model.py` — `DCNNBiLSTM` neural network with feature/class bounds validation
- `preprocess.py` — Leakage-free CSV preprocessing, optional `--drop-shortcut` and `--val-size`
- `train.py` — Validation-split training, best macro-F1 checkpointing, outlier clipping option
- `telemetry.py` — Sliding-window client metrics, serverless cost/DoW metering, drift tracking, SQLite/JSONL persistence
- `anomaly.py` — Runtime API & Denial-of-Wallet anomaly detector (`IsolationForest` + statistical rules)
- `firewall.py` — Active MAPE policy engine (allowlist, TTL blocklist, token-bucket rate limiter, adaptive throttling, isolation, feedback)
- `main.py` — FastAPI gateway (`/`, `/health`, `/metrics`, `/demo-flows`, `/predict`, `/predict/batch`, `/v1/ml/infer`, `/alerts`, `/blocklist`, `/explain`, `/feedback`)
- `static/index.html` — Live dashboard wired to all backend endpoints
- `attack_simulator.py`, `live_capture.py`, `eval_2018.py`, `experiments_2018.py` — CLI replay, capture, and cross-dataset scripts
- `tests/` — Automated unit, API, and pipeline smoke tests

## Testing Strategy
- TDD / Red-Green-Refactor for every new module and bug fix.
- `pytest -v` must pass 100% of unit, API, and synthetic CSV pipeline tests using the existing `artifacts/` checkpoint untouched.

## Boundaries
- **Always:** Keep `artifacts/sf_ids_model.pth`, `scaler.pkl`, `encoder.pkl`, and `meta.json` backward-compatible; validate all numeric inputs; escape dynamic strings in HTML.
- **Never:** Commit `venv/`, `data/`, `.env`, or runtime `.db`/`.jsonl` telemetry artifacts.

## Success Criteria
1. `pytest -v` passes all tests cleanly.
2. `uvicorn main:app --port 8000` serves the dashboard at `/` with zero manual port edits, replays real flows from `/demo-flows`, detects and actively throttles/isolates/blocks simulated DoW floods on `/v1/ml/infer`, and persists alerts/blocklist/feedback.
3. `attack_simulator.py` and `live_capture.py` default to port `8000` and compute percentiles accurately.
4. `Dockerfile` and `README.md` reflect the completed Phase 1 system.

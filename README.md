# AI Firewall — Serverless & Fog-Node Runtime Security Gateway

Hybrid **DCNN-BiLSTM** network intrusion detection paired with **runtime API/Denial-of-Wallet (DoW) anomaly detection**, **active automated mitigation**, and **MLOps telemetry** in a FastAPI security gateway.

```text
API Request ─► Perimeter Blocklist & Token-Bucket Rate Limiter
                   │
                   ├─► /predict      ─► DCNN-BiLSTM Flow IDS ─► ALLOW / REVIEW / BLOCK
                   │
                   └─► /v1/ml/infer  ─► Runtime DoW & Payload Guard (IsolationForest + Rules)
                                           └─► ALLOW / THROTTLE (429) / ISOLATE / BLOCK (403)
                   │
                   ▼
          SQLite/JSONL Telemetry · Cost Saved Meter · SOC /explain · Operator /feedback
```

## Key Components

| File | Role |
|---|---|
| `main.py` | FastAPI gateway (`/`, `/health`, `/metrics`, `/demo-flows`, `/predict`, `/predict/batch`, `/v1/ml/infer`, `/alerts`, `/blocklist/*`, `/explain`, `/feedback`) |
| `firewall.py` | Active MAPE policy engine: TTL blocklist, allowlist, token-bucket rate limiter, traffic isolation, and DCNN-BiLSTM scoring |
| `telemetry.py` | Sliding-window per-client RPS/burst metrics, serverless GB-s billing & DoW cost-saved meter, drift stats, and SQLite/JSONL persistence |
| `anomaly.py` | `IsolationForest` + statistical Denial-of-Wallet, model-extraction probing, and extreme-tensor detector |
| `model.py` | `DCNNBiLSTM` hybrid architecture (after Hnamte & Hussain, 2023) |
| `preprocess.py` | Leakage-free CSV cleaner with train/val/test split, `--merge-web`, and `--drop-shortcut` |
| `train.py` | Validation macro-F1 checkpointing, early stopping, outlier clipping, and held-out test reporting |
| `static/index.html` | Interactive dashboard for live flow replay, DoW flood simulation, alerts, blocklist management, and SOC explanations |
| `attack_simulator.py` | CLI simulator (`--mode ids` for flow replay, `--mode dow` for Denial-of-Wallet burst testing) |
| `live_capture.py` | Optional `cicflowmeter` live Wi-Fi / offline PCAP evaluator |
| `eval_2018.py` & `experiments_2018.py` | Cross-dataset generalization evaluation (`CIC-IDS-2017` → `CSE-CIC-IDS2018`) |

## Local Setup & Quickstart

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### 1. Run Automated Tests
```bash
pytest -v
```

### 2. Start the Local AI Firewall Gateway + Dashboard
```bash
uvicorn main:app --host 127.0.0.1 --port 8000
```
- Dashboard: `http://127.0.0.1:8000/`
- OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Run Live Traffic & Denial-of-Wallet Simulations
```bash
# Replay held-out CIC-IDS-2017 flows against /predict
python attack_simulator.py --mode ids --url http://127.0.0.1:8000 --n 50 --delay 0.05

# Simulate a Denial-of-Wallet burst against /v1/ml/infer (triggers 429 THROTTLE -> 403 BLOCK)
python attack_simulator.py --mode dow --url http://127.0.0.1:8000 --n 30 --delay 0.01
```

### 4. Optional LLM Analyst Notes (`/explain`)
```bash
export ANTHROPIC_API_KEY=...        # without a key, /explain uses the built-in SOC template
pip install anthropic
```

### 5. Retrain on Raw CIC-IDS CSVs (Optional)
```bash
mkdir -p data/raw
python preprocess.py "data/raw/*.csv" --merge-web --drop-shortcut
python train.py --epochs 15 --clip 10.0
```

### 6. Run with Docker
```bash
docker build -t ai-firewall .
docker run -p 8000:8000 ai-firewall
```

## Configuration (Environment Variables)
- `ARTIFACTS_DIR` (default `artifacts`)
- `TELEMETRY_DB_PATH` (default `artifacts/runtime_telemetry.db`)
- `TELEMETRY_JSONL_PATH` (optional path for structured JSONL event logs)
- `RATE_CAPACITY` / `RATE_REFILL_PER_SEC` (token-bucket defaults: `20.0` / `5.0`)
- `AUTO_BLOCK_STRIKES` / `BLOCK_TTL_SECONDS` (auto-ban defaults: `3` strikes / `300s`)
- `ADMIN_API_KEY` (optional `X-API-Key` protection for mutating `/blocklist/*` and `/alerts/clear` routes)

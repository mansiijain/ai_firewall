# Phase 1 Task Checklist

- [x] Task 1: Environment setup, `requirements.txt`, and `model.py` validation + `tests/test_model.py`
- [x] Task 2: `telemetry.py` + `anomaly.py` + `tests/test_telemetry_and_anomaly.py`
- [x] Task 3: `firewall.py` (active MAPE enforcement) + `tests/test_firewall.py`
- [x] **Checkpoint 1:** Core engine tests (`test_model.py`, `test_telemetry_and_anomaly.py`, `test_firewall.py`) pass
- [x] Task 4: `main.py` gateway endpoints + `tests/test_api.py`
- [x] Task 5: `preprocess.py`, `train.py`, `attack_simulator.py`, `live_capture.py`, `evaluate_2018.py` + `tests/test_pipeline.py`
- [x] **Checkpoint 2:** Full `pytest -v` passes across API & pipeline
- [x] Task 6: Upgrade `static/index.html` dashboard and verify live against `uvicorn main:app --port 8000`
- [x] Task 7: Update `.gitignore`, `Dockerfile`, `README.md`, run final verification & code review

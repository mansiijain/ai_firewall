---
name: fogguard-data
description: Fetch, convert, validate, profile, and parity-audit Cloud-IoT IDS datasets.
---

# fogguard-data

Manage CSE-CIC-IDS2018 and Edge-IIoTset datasets against versioned feature contracts (`cicflow-v1`, `edgeiiot-v1`).

## Commands

```bash
uv run fogguard data fetch --dataset synthetic-cicids2018 --convert-parquet
uv run fogguard data validate data/processed/cicflow-v1/cicids2018-ddos.parquet --profile cicflow-v1
uv run fogguard data profile data/processed/cicflow-v1/cicids2018-ddos.parquet
uv run fogguard data parity
```

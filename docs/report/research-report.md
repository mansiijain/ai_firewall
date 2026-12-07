# FogGuard AI Firewall — Reproducible Empirical Research Report

- Generated: `2026-12-07T23:33:10.426651+00:00`
- Artifacts ingested: `9/9` (every table entry read directly from `artifacts/`, zero fabricated values)

## 1. Intrusion Detection Evaluation & Leakage Audits (Paper B Reproduction)

### CSE-CIC-IDS2018 (`cicflow-v1`)
- **Data Provenance**: `real download (https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv)`
- **Cross-Split Duplicate Leakage**: paper_faithful=`223`, honest=`0`
- **Accuracy / Macro-F1 Gap (`paper_faithful - honest`)**: `+0.0003` / `-0.0008`

| Run | Mode | Accuracy (mean±std) | Macro-F1 (mean±std) | ECE | Audit Passed |
|---|---|---:|---:|---:|:---:|
| `paper_faithful:dcnn_bilstm` | paper_faithful | 0.9988±0.0011 | 0.9907±0.0087 | 0.0377 | False |
| `honest:dcnn_bilstm` | honest | 0.9986±0.0007 | 0.9915±0.0035 | 0.1138 | True |
| `honest:dcnn_bilstm_attn` | honest | 0.9982±0.0008 | 0.9938±0.0060 | 0.0371 | True |
| `honest:dnn` | honest | 0.9992±0.0004 | 0.9964±0.0035 | 0.0779 | True |
| `honest:cnn` | honest | 0.9978±0.0008 | 0.9947±0.0030 | 0.0159 | True |
| `honest:ae` | honest | 0.9991±0.0004 | 0.9980±0.0013 | 0.0429 | True |
| `honest:lstm` | honest | 0.6084±0.1450 | 0.6008±0.1458 | 0.1644 | True |
| `honest:random_forest` | honest | 1.0000±0.0000 | 1.0000±0.0000 | 0.0006 | True |
| `honest:lightgbm` | honest | 0.9991±0.0000 | 0.9993±0.0000 | 0.0009 | True |
| `honest:logistic_regression` | honest | 0.9986±0.0000 | 0.9990±0.0000 | 0.0011 | True |
| `honest:isolation_forest` | honest | 0.9337±0.0000 | 0.6295±0.0000 | 0.1972 | True |

### Edge-IIoTset (`edgeiiot-v1`)
- **Data Provenance**: `synthetic / pending real data` (**synthetic / pending real data**)
- **Cross-Split Duplicate Leakage**: paper_faithful=`0`, honest=`0`
- **Accuracy / Macro-F1 Gap (`paper_faithful - honest`)**: `+0.0084` / `+0.0926`

| Run | Mode | Accuracy (mean±std) | Macro-F1 (mean±std) | ECE | Audit Passed |
|---|---|---:|---:|---:|:---:|
| `paper_faithful:dcnn_bilstm` | paper_faithful | 0.7928±0.0292 | 0.7618±0.0453 | 0.0610 | False |
| `honest:dcnn_bilstm` | honest | 0.7844±0.0463 | 0.6693±0.0408 | 0.0619 | True |
| `honest:dcnn_bilstm_attn` | honest | 0.7675±0.0411 | 0.6896±0.0209 | 0.0443 | True |
| `honest:dnn` | honest | 0.7771±0.0175 | 0.6673±0.0295 | 0.0420 | True |
| `honest:cnn` | honest | 0.7874±0.0297 | 0.6940±0.0152 | 0.0367 | True |
| `honest:ae` | honest | 0.7730±0.0158 | 0.6774±0.0308 | 0.0846 | True |
| `honest:lstm` | honest | 0.8028±0.0136 | 0.6096±0.0373 | 0.3916 | True |
| `honest:random_forest` | honest | 0.7820±0.0000 | 0.5582±0.0000 | 0.1759 | True |
| `honest:lightgbm` | honest | 0.7685±0.0000 | 0.5584±0.0000 | 0.1316 | True |
| `honest:logistic_regression` | honest | 0.7558±0.0000 | 0.6260±0.0000 | 0.0693 | True |
| `honest:isolation_forest` | honest | 0.5813±0.0000 | 0.0711±0.0000 | 0.3290 | True |

## 2. Edge Optimization, ONNX Quantization & Model Registry

- Hardware: `Intel64 Family 6 Model 165 Stepping 2, GenuineIntel (8 logical cores)` | ONNX Runtime: `1.32.0` | Features: `72`

| Runtime Variant | Size (KB) | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (flows/s) |
|---|---:|---:|---:|---:|---:|
| `pytorch_fp32 (dcnn_bilstm)` | 1373.55 | 2.867 | 3.327 | 3.549 | 2517.8 |
| `onnx_fp32 (dcnn_bilstm)` | 1378.03 | 1.172 | 1.329 | 1.418 | 3373.0 |
| `onnx_int8 (dcnn_bilstm)` | 1329.64 | 1.072 | 1.331 | 1.415 | 3637.5 |
| `onnx_lite_fp32 (dcnn_bilstm_lite)` | 155.01 | 0.282 | 0.458 | 0.605 | 15717.7 |
| `onnx_lite_int8 (dcnn_bilstm_lite)` | 142.61 | 0.368 | 0.445 | 0.561 | 16662.6 |

| Registered Model | Type | Stage | Canary % | Macro-F1 | ECE | Signed |
|---|---|---|---:|---:|---:|:---:|
| `dcnn-bilstm-flagship` | `dcnn_bilstm` | `production` | 100% | 0.9965 | 0.0018 | True |
| `dcnn-bilstm-lite` | `dcnn_bilstm_lite` | `canary` | 20% | 0.9982 | 0.0049 | True |
| `dnn-fast` | `dnn` | `staging` | 0% | 0.9965 | 0.0005 | True |

## 3. Fog Placement Simulator & Security-Annotated Workflow (Paper A P1+P2)

- Compiled Workflow `fogguard-detect-and-respond` v`1.0.0`: `13` stages, critical path `104.0 ms`, latency budget `150.0 ms`.
- Topology: `30` nodes, `300` flows, cloud disconnect at `0.5` fraction, failure rate `0.05`, seed `42`.

| Strategy | Placed | p50 (ms) | p95 (ms) | Cross-Tier MB | Trust Viol | Privacy Viol | Security Compliant |
|---|---:|---:|---:|---:|---:|---:|---:|
| `static` | 1.000 | 133.82 | 172.70 | 34.08 | 0.0000 | 0.0000 | 1.000 |
| `least_impedance` | 1.000 | 69.37 | 77.69 | 13.50 | 0.0291 | 0.0400 | 0.317 |
| `random_proportional` | 1.000 | 329.86 | 707.09 | 81.64 | 0.1421 | 0.4333 | 0.003 |
| `round_robin` | 1.000 | 244.88 | 416.53 | 62.82 | 0.1563 | 0.2344 | 0.063 |
| `multi_criteria` | 1.000 | 62.17 | 69.12 | 13.50 | 0.0000 | 0.0837 | 0.360 |
| `latency_greedy_ucb` | 1.000 | 109.57 | 127.38 | 7.59 | 0.0011 | 0.0424 | 0.500 |
| `auction_based` | 1.000 | 99.16 | 110.46 | 46.02 | 0.1384 | 0.1269 | 0.000 |
| `security_aware` | 1.000 | 93.19 | 125.83 | 20.55 | 0.0000 | 0.0000 | 1.000 |

## 4. Isolated-Lab Hardening, Chaos, Adversarial & Verification

- Red-Team Suite Status: **PASS** (commit `bfd0e27`, seed `42`)
- API+Workflow Load (`n=80`): `13.9 RPS`, `0` errors, `p50=65.517 ms`, `p95=89.811 ms`, wait double-billed=`0.0 ms`
- Chaos Probes: DLQ faults captured=`1`, cloud-disconnect trust/privacy violations=`0.0/0.0` (compliance=`0.98`), crash-recovery orphan flush=`True`, audit tamper rejected=`True`
- Adversarial (`real-cicids2018`, n=`120`): clean=`1.0`, FGSM eps=0.15=`1.0`, PGD-5 eps=0.25=`0.9917`, INT8 ONNX transfer=`0.9917`, shift accuracy/stability=`1.0` / `1.0`
- Core Test Coverage: **83.01%** (`6316/7609` statements covered).
- Deployment Manifest Static Validation: **passed=True** (host skipped external CLIs: `docker (not on PATH), helm (not on PATH), terraform (not on PATH)`).

## 5. Artifact Source Checksums (SHA-256 Prefix)

- `artifacts/deploy/validation_report.json`: `46295eecbbdaced5`
- `artifacts/eval/cicids2018/comparison_report.json`: `4fafde56645cfe45`
- `artifacts/eval/coverage.json`: `1c7c3adc606bb9a7`
- `artifacts/eval/edgeiiot/comparison_report.json`: `a74b838ad396c4e0`
- `artifacts/export/edge_benchmark.json`: `54aaa01b37643e18`
- `artifacts/redteam/redteam_report.json`: `f020b486427ade88`
- `artifacts/registry/registry.json`: `60373ec3c0943709`
- `artifacts/sim/placement_comparison.json`: `ea521fe9124640a3`
- `artifacts/workflows/detect-and-respond.plan.json`: `3a440dcdf419564f`

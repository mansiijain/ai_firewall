# Model Card: FogGuard `dcnn_bilstm` (`cicflow-v1`)

## Provenance
- **Contract Profile**: `cicflow-v1` (digest `d535e36b32f6`)
- **Features / Classes**: 72 features, 3 classes (['Benign', 'DDOS attack-HOIC', 'DDOS attack-LOIC-UDP'])
- **Data Origin**: `real download (https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv)` (synthetic=False)
- **Git Commit / Config Hash**: `366f336` / `52a352601df8dad8`
- **Leakage Audit Passed**: `True` (cross-split dups=0)

## Honest Classification Metrics
- **Accuracy**: 0.99954
- **Macro-F1**: 0.996473
- **MCC**: 0.999065
- **ECE**: 0.001778
- **FPR @ 95% Recall**: 0.0

## Quantization Gate (FP32 -> INT8)
- **FP32 Size**: 1411098 bytes | **INT8 Size**: 1361556 bytes (3.51% reduction)
- **Accuracy Delta**: 0.0 (gate <= 0.02, passed=True)

## Edge Runtime Benchmark
- **Hardware**: Intel64 Family 6 Model 165 Stepping 2, GenuineIntel (8 logical cores)
- **Targets Met**: {'p95_under_50ms': True, 'best_p95_ms': 0.445, 'throughput_ge_2000_fps': True, 'best_throughput_fps': 16662.6}
- `pytorch_fp32 (dcnn_bilstm)`: p50=2.867 ms, p95=3.327 ms, throughput=2517.8 flows/s, size=1373.5 KB
- `onnx_fp32 (dcnn_bilstm)`: p50=1.172 ms, p95=1.329 ms, throughput=3373.0 flows/s, size=1378.0 KB
- `onnx_int8 (dcnn_bilstm)`: p50=1.072 ms, p95=1.331 ms, throughput=3637.5 flows/s, size=1329.6 KB
- `onnx_lite_fp32 (dcnn_bilstm_lite)`: p50=0.282 ms, p95=0.458 ms, throughput=15717.7 flows/s, size=155.0 KB
- `onnx_lite_int8 (dcnn_bilstm_lite)`: p50=0.368 ms, p95=0.445 ms, throughput=16662.6 flows/s, size=142.6 KB

## Intended Use & Limitations
- Defensive edge/fog network intrusion classification only.
- Relies on zero-pickle ONNX + JSON preprocessors signed with Ed25519.
- Open-set unseen attack recall is bounded; pair with runtime DoW and policy layers.

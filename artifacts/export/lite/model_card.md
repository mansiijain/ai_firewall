# Model Card: FogGuard `dcnn_bilstm_lite` (`cicflow-v1`)

## Provenance
- **Contract Profile**: `cicflow-v1` (digest `d535e36b32f6`)
- **Features / Classes**: 72 features, 3 classes (['Benign', 'DDOS attack-HOIC', 'DDOS attack-LOIC-UDP'])
- **Data Origin**: `real download (https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv)` (synthetic=False)
- **Git Commit / Config Hash**: `366f336` / `c218fbcc0b2a5d2d`
- **Leakage Audit Passed**: `True` (cross-split dups=0)

## Honest Classification Metrics
- **Accuracy**: 0.997471
- **Macro-F1**: 0.998222
- **MCC**: 0.994866
- **ECE**: 0.004894
- **FPR @ 95% Recall**: 0.0

## Quantization Gate (FP32 -> INT8)
- **FP32 Size**: 158726 bytes | **INT8 Size**: 146030 bytes (8.0% reduction)
- **Accuracy Delta**: 0.0 (gate <= 0.02, passed=True)

## Edge Runtime Benchmark
- **Hardware**: Intel64 Family 6 Model 165 Stepping 2, GenuineIntel (8 logical cores)
- **Targets Met**: {'p95_under_50ms': True, 'best_p95_ms': 0.465, 'throughput_ge_2000_fps': True, 'best_throughput_fps': 13682.2}
- `pytorch_fp32 (dcnn_bilstm_lite)`: p50=2.171 ms, p95=2.633 ms, throughput=8878.3 flows/s, size=150.5 KB
- `onnx_fp32 (dcnn_bilstm_lite)`: p50=0.376 ms, p95=0.504 ms, throughput=13682.2 flows/s, size=155.0 KB
- `onnx_int8 (dcnn_bilstm_lite)`: p50=0.377 ms, p95=0.465 ms, throughput=9882.5 flows/s, size=142.6 KB

## Intended Use & Limitations
- Defensive edge/fog network intrusion classification only.
- Relies on zero-pickle ONNX + JSON preprocessors signed with Ed25519.
- Open-set unseen attack recall is bounded; pair with runtime DoW and policy layers.

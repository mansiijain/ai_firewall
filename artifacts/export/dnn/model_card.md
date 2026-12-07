# Model Card: FogGuard `dnn` (`cicflow-v1`)

## Provenance
- **Contract Profile**: `cicflow-v1` (digest `d535e36b32f6`)
- **Features / Classes**: 72 features, 3 classes (['Benign', 'DDOS attack-HOIC', 'DDOS attack-LOIC-UDP'])
- **Data Origin**: `real download (https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv)` (synthetic=False)
- **Git Commit / Config Hash**: `70d70e6` / `2031f64873120fd5`
- **Leakage Audit Passed**: `False` (cross-split dups=0)

## Honest Classification Metrics
- **Accuracy**: 0.999608
- **Macro-F1**: 0.996507
- **MCC**: 0.999206
- **ECE**: 0.000531
- **FPR @ 95% Recall**: 0.000484

## Quantization Gate (FP32 -> INT8)
- **FP32 Size**: 303727 bytes | **INT8 Size**: 82785 bytes (72.74% reduction)
- **Accuracy Delta**: 0.0 (gate <= 0.02, passed=True)

## Edge Runtime Benchmark
- **Hardware**: Intel64 Family 6 Model 165 Stepping 2, GenuineIntel (8 logical cores)
- **Targets Met**: {'p95_under_50ms': True, 'best_p95_ms': 0.059, 'throughput_ge_2000_fps': True, 'best_throughput_fps': 525581.0}
- `pytorch_fp32 (dnn)`: p50=0.285 ms, p95=0.368 ms, throughput=340833.4 flows/s, size=296.1 KB
- `onnx_fp32 (dnn)`: p50=0.053 ms, p95=0.059 ms, throughput=518733.2 flows/s, size=296.6 KB
- `onnx_int8 (dnn)`: p50=0.057 ms, p95=0.074 ms, throughput=525581.0 flows/s, size=80.8 KB

## Intended Use & Limitations
- Defensive edge/fog network intrusion classification only.
- Relies on zero-pickle ONNX + JSON preprocessors signed with Ed25519.
- Open-set unseen attack recall is bounded; pair with runtime DoW and policy layers.

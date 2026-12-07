# FogGuard Isolated-Lab Red-Team & Hardening Report

- Executed: `2026-12-07T23:28:54.178509+00:00` | Commit: `bfd0e27` | Config hash: `65a2a616a429184a` | Seed: `42`
- Overall Status: **PASS**
- Data Provenance: `real-cicids2018` (`n=120`)

## 1. Load & Trilemma Accounting Benchmark
- Requests: `80` | Errors: `0`
- Throughput: `13.9 RPS`
- Latency: `p50=65.517 ms`, `p95=89.811 ms`, `p99=167.453 ms`
- Coordinator Wait Double-Billed: `0.0 ms`

## 2. Chaos Fault Injection
- Bus DLQ Faults Captured: `1`
- Cloud Disconnect Security Compliance: `0.98` (p95=`121.38 ms`)
- Startup Crash-Recovery Reaped Orphan Rules: `True`
- Audit Tamper Detected Deterministically: `True`

## 3. Invariant-Bounded Adversarial & Distribution Shift
- Clean Holdout Accuracy: `1.0`
- Bounded FGSM (`eps=0.15`) Accuracy: `1.0`
- Bounded 5-step PGD (`eps=0.25`) Accuracy: `0.9917`
- INT8 ONNX Transfer PGD Accuracy: `0.9917`
- Distribution Shift (`sigma=0.25`) Accuracy / Stability: `1.0` / `1.0`

# Fog Placement Strategy Comparison (Paper A P2 + P3)

Topology: 30 nodes | Flows: 300 | Cloud disconnect: 0.5 | Seed: 42

| Strategy | Placed Rate | p50 (ms) | p95 (ms) | Cross-Tier MB | Trust Viol | Privacy Viol | Compliant Rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| `static` | 1.000 | 133.82 | 172.70 | 34.080 | 0.0000 | 0.0000 | 1.000 |
| `least_impedance` | 1.000 | 69.37 | 77.69 | 13.500 | 0.0291 | 0.0400 | 0.317 |
| `random_proportional` | 1.000 | 329.86 | 707.09 | 81.640 | 0.1421 | 0.4333 | 0.003 |
| `round_robin` | 1.000 | 244.88 | 416.53 | 62.820 | 0.1563 | 0.2344 | 0.063 |
| `multi_criteria` | 1.000 | 62.17 | 69.12 | 13.500 | 0.0000 | 0.0837 | 0.360 |
| `latency_greedy_ucb` | 1.000 | 109.57 | 127.38 | 7.590 | 0.0011 | 0.0424 | 0.500 |
| `auction_based` | 1.000 | 99.16 | 110.46 | 46.020 | 0.1384 | 0.1269 | 0.000 |
| `security_aware` | 1.000 | 93.19 | 125.83 | 20.550 | 0.0000 | 0.0000 | 1.000 |
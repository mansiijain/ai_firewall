# Feature Extraction Parity Report

- **Golden PCAP**: `artifacts\parity\golden.pcap`
- **Flows extracted (`cicflow-v1`)**: 6
- **Packets extracted (`edgeiiot-v1`)**: 65
- **`cicflow-v1` deployable parity**: True (70 deployable, 6 excluded)
- **`edgeiiot-v1` deployable parity**: True (45 deployable, 1 excluded)

## Excluded / Non-Deployable Features Flagged
| Profile | Feature | Reason |
|---|---|---|
| cicflow-v1 | `Fwd Byts/b Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| cicflow-v1 | `Fwd Pkts/b Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| cicflow-v1 | `Fwd Blk Rate Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| cicflow-v1 | `Bwd Byts/b Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| cicflow-v1 | `Bwd Pkts/b Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| cicflow-v1 | `Bwd Blk Rate Avg` | Excluded in contract: CICFlowMeter legacy bulk counters always 0 |
| edgeiiot-v1 | `dns.retransmit_request_in` | Excluded in contract: requires full stateful Wireshark dissector |

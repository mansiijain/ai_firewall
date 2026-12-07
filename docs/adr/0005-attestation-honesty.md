# ADR 0005: Hardware-Enclave Honesty & Layered Attestation Abstraction

- **Status**: Accepted
- **Date**: 2026-12-07

## Context
Paper A (Bocci et al., 2021) notes that most FaaS security systems rely on Intel SGX enclaves, which resource-constrained and physically exposed Fog/IoT devices typically lack.

## Decision
Implement an explicit `AttestationProvider` abstraction (`none`, `signed-digest`, `tpm`, `sgx/gramine` mock-tested in CI) whose verified strength sets each node's effective `trust_level` (`0..3`). Layer software controls—dynamic information-flow control (IFC), `wasmtime` WASM sandboxing, artifact signatures, chain envelopes, signed execution receipts, and hash-chained audit logs—so Fog security does not depend exclusively on enclaves.

## Consequences
- Documentation and scheduler trust decisions remain strictly honest: no enclave guarantees are claimed where hardware attestation is absent.

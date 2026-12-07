# ADR 0002: Dual Runtime Backend (LocalRuntime + OpenFaaSRuntime)

- **Status**: Accepted
- **Date**: 2026-12-07

## Context
Paper A (Bocci et al., 2021) requires executing FaaS orchestrations across Cloud-IoT topologies while Section 0 requires `make bootstrap && make demo` to run cleanly on a laptop as well as deploying to `k3s` + OpenFaaS.

## Decision
Implement one `RuntimeBackend` protocol behind `fogguard.runtime`:
1. `LocalRuntime`: async in-process and subprocess/WASM function runner with an optional NATS JetStream or in-process event bus, used for tests, discrete-event simulation, and single-host environments.
2. `OpenFaaSRuntime`: HTTP/async gateway adapter targeting OpenFaaS on `k3s`, translating placement plans into Kubernetes node labels, taints/tolerations, and Pod affinity.

## Consequences
- Identical workflow plans, trilemma invariants (opaque functions, substitution equivalence, no double-billing), and signed execution receipts operate identically in tests, Compose, and `k3s`.

# Security Policy

## Scope & Defensive Commitment

FogGuard AI Firewall is strictly a **defensive** network intrusion detection, serverless workflow security, and guarded packet-filter enforcement platform.
All adversarial robustness and fault-injection suites (`fogguard redteam run`) are restricted to FogGuard's own models and isolated lab networks.

## Security Defaults

1. **Observe-First Enforcement**: Enforcement defaults to `observe` mode. Active blocking requires explicit configuration, immutable management allowlists, per-minute and total block caps, TTL expiry, and rollback verification.
2. **No Pickle Loading**: New FogGuard models and preprocessors export exclusively as ONNX, `safetensors`, and typed JSON contracts with Ed25519/`cosign` signatures. Legacy `.pkl` artifacts in `legacy/` are excluded from production runtime loading.
3. **Hardware Attestation Honesty**: Fog nodes often lack Intel SGX/TPM hardware enclaves. FogGuard layers information-flow control, WASM sandboxing, artifact signing, signed execution receipts, and hash-chained audit logs, and explicitly reports attestation capability level (`none`, `signed-digest`, `tpm`, or mock `sgx`).

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers via GitHub Security Advisories before opening a public issue. Do not commit secrets, tokens, private keys, or raw datasets to git.

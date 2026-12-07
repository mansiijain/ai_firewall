# FogGuard AI Firewall

**A secure, serverless-orchestrated, deep-learning intrusion detection and prevention platform for Cloud-IoT / Fog environments.**

> Phase 0 Scaffolding Active — tracking implementation phases in [docs/progress.md](docs/progress.md).

## Research Foundation & Attribution

FogGuard builds directly on and critically reproduces/implements:

1. **Bocci, A., Forti, S., Ferrari, G.-L., & Brogi, A. (2021).** *Secure FaaS orchestration in the fog: how far are we?* Computing, 103, 1025–1056. https://doi.org/10.1007/s00607-021-00924-y (CC BY 4.0)
2. **Hnamte, V., & Hussain, J. (2023).** *DCNNBiLSTM: An Efficient Hybrid Deep Learning-Based Intrusion Detection System.* Telematics and Informatics Reports, 10, 100053. https://doi.org/10.1016/j.teler.2023.100053 (CC BY 4.0)

Code in this repository is licensed under **Apache-2.0** (see [LICENSE](LICENSE)).

## Quickstart (Phase 0)

```bash
make bootstrap
make doctor
make check
```

See [CLAUDE.md](CLAUDE.md) for agent operating rules and [docs/adr/](docs/adr/) for Architecture Decision Records.

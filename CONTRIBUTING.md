# Contributing to FogGuard AI Firewall

Thank you for contributing to FogGuard AI Firewall.

## Development Workflow

1. Bootstrap your local environment:
   ```bash
   make bootstrap
   make doctor
   ```
2. Follow contract-first development (`spec-driven-dev`) and add unit + boundary tests alongside any changes.
3. Keep legacy code untouched inside `legacy/` unless documenting compatibility notes in `docs/adr/`.
4. Run quality gates before committing:
   ```bash
   make check
   ```
5. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).

## Reproducibility & Honesty Rules

- Never fabricate or manually edit benchmark metrics in documentation or reports.
- Every reported metric must trace to a generated file under `artifacts/` recording config hash, git commit, seed, and timestamp.
- Never commit datasets (`data/`), secrets (`.env`, private keys), or binaries >50 MB to git.

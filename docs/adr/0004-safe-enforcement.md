# ADR 0004: Safe-by-Default Cross-Platform Enforcement Architecture

- **Status**: Accepted
- **Date**: 2026-12-07

## Context
Automated intrusion prevention can lock out management access or cause self-inflicted outages if misconfigured. Additionally, development/CI environments may lack Linux `nftables` kernel privileges.

## Decision
1. Default enforcement mode is `observe` (never `enforce`).
2. Enforcement drivers support `nftables` (dedicated table/set only), `iptables` fallback, and a `noop` / virtual-table driver for tests, laptops, and non-Linux hosts.
3. Active enforcement strictly enforces: immutable management allowlists, per-minute and total active block caps, mandatory TTLs, high-impact approval queues, signed command verification, startup rollback self-test, and `fogguard enforcement disable`.

## Consequences
- Enforcement logic and safety invariants are 100% testable cross-platform and safe by default in production.

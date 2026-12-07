# FogGuard AI Firewall — Architecture Overview

FogGuard sits directly at the three-way research gap identified in Bocci et al. (2021, **CC BY 4.0**): **defining FaaS orchestrations (P1)**, **placing/executing them across Cloud-IoT continuums (P2)**, and **securing the pipeline end to end (P3)** — applied concretely to deep-learning intrusion detection and guarded packet enforcement (Hnamte & Hussain, 2023, **CC BY 4.0**). Code in this repository is licensed under **Apache-2.0** (`LICENSE`, `CITATION.cff`).

## 1. End-to-End Continuum Architecture

```mermaid
flowchart LR
    IoT["IoT Sensor / Gateway Capture (PCAP / Flow)"] --> Capture["fn_capture + fn_featurize"]
    Capture --> Validate["fn_validate (FeatureContract)"]
    Validate --> Infer["fn_infer (ONNX INT8 DCNNBiLSTM / Lite)"]
    Infer --> Declassify["fn_declassify (IFC Label Downgrade)"]
    Declassify --> Decide["fn_decide (PolicyEngine)"]
    Decide --> Enforce["fn_enforce (GuardedEnforcer — Observe Default)"]
    Decide --> Audit["fn_audit (TamperEvidentAuditLog)"]
    Declassify --> Drift["fn_drift / fn_explain"]
    Drift --> MAPE["MapeController Self-Adaptation"]
    MAPE --> Infer
```

## 2. Compilation, Scheduling, & Runtime Orchestration Sequence

```mermaid
sequenceDiagram
    participant Op as Operator / CI
    participant DSL as Workflow Analyzer (Anzer + IFC)
    participant Plan as Signed Plan (Ed25519)
    participant Sched as SecurityAware Placer
    participant Bus as NATS / InMemory PubSub
    participant Enforcer as GuardedEnforcer
    Op->>DSL: Submit workflows/detect-and-respond.yaml
    DSL->>DSL: Typecheck + Lattice IFC + Trilemma Checks
    DSL->>Plan: Compile DAG & Sign Manifest
    Sched->>Plan: Map Stages to Trusted IoT/Edge/Fog/Cloud Nodes
    Bus->>Enforcer: Async Trigger Event (No Wait Double-Billing)
    Enforcer->>Enforcer: Verify Command Signature, Allowlist & Kill Switch
    Enforcer-->>Op: Emit Observe Verdict & Chained Audit Receipt
```

## 3. Defense-in-Depth Security Boundaries

```mermaid
flowchart TD
    Plan["Compiled Plan (Ed25519 Signed)"] --> Orch["WorkflowOrchestrator (Trilemma Safe)"]
    Orch --> Valve["ValveSidecar (Topic/Egress/FS IFC)"]
    Orch --> Trapeze["FacetedStore (Explicit Caller Labels)"]
    Orch --> Wasm["WasmtimeSandbox (Zero Host Imports + Fuel Caps)"]
    Orch --> Attest["AttestationProvider (none / signed-digest / tpm / sgx-gramine)"]
    Orch --> Clemmys["Clemmys Chained Envelopes + Anti-Replay"]
    Clemmys --> Receipts["S-FaaS Signed Execution Receipts"]
    Receipts --> AuditLog["TamperEvidentAuditLog (SHA-256 Chain + Signed Checkpoint)"]
```

## 4. Packaging & Control Plane Surfaces

- **Control Plane API & UI**: `src/fogguard/api/app.py` (FastAPI + RBAC + WebSocket `/ws/stream` + Prometheus `/metrics`) serving built React 19 SPA (`dashboard/dist/`) via `fogguard serve`.
- **Serverless Workers**: OpenFaaS-compatible ASGI worker (`src/fogguard/functions/handler.py`, `fogguard workflow worker`, port `8080`).
- **Guarded Enforcer**: Isolated agent (`src/fogguard/enforcement/agent.py`, `fogguard enforcement serve`) defaulting strictly to `observe` mode (`policies/observe-only.yaml`), separated into UID `10002` with `CAP_NET_ADMIN` strictly gated behind explicit opt-in (`helm` `enforcement.activeMode=false`).
- **Agent Automation**: 15 Claude Code skills (`.claude/skills/`), 4 review/doc subagents (`.claude/agents/`), and a 7-tool guarded MCP 2.x server (`fogguard mcp`).

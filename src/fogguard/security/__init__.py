"""FogGuard defense-in-depth runtime security controls (Paper A P3 + ADR 0005)."""

from fogguard.security.attestation import (
    AttestationEvidence,
    AttestationProvider,
    AttestationResult,
    NoneAttestationProvider,
    SgxGramineAttestationProvider,
    SignedDigestAttestationProvider,
    TpmAttestationProvider,
    compute_artifact_measurement,
    issue_signed_quote,
    verify_node_attestation,
)
from fogguard.security.audit_log import (
    AuditVerifyResult,
    TamperEvidentAuditLog,
    verify_audit_log,
)
from fogguard.security.clemmys import (
    ClemmysChainVerifier,
    ClemmysEnvelope,
    canonical_payload_sha256,
    mint_clemmys_envelope,
)
from fogguard.security.rbac import (
    ROLE_PERMISSIONS,
    Principal,
    TokenAuthenticator,
    issue_local_mtls_bundle,
    spiffe_uri,
)
from fogguard.security.receipts import (
    ExecutionReceipt,
    issue_execution_receipt,
    verify_receipt_chain,
)
from fogguard.security.trapeze import FacetedStore
from fogguard.security.valve_ifc import CapabilityProfile, ValveSidecar, ValveViolationError
from fogguard.security.wasm_sandbox import (
    WasmExecResult,
    WasmSandboxTrapError,
    run_wasm_module_bytes,
    run_wasm_policy_kernel,
)

__all__ = [
    "AttestationEvidence",
    "AttestationProvider",
    "AttestationResult",
    "AuditVerifyResult",
    "CapabilityProfile",
    "ClemmysChainVerifier",
    "ClemmysEnvelope",
    "ExecutionReceipt",
    "FacetedStore",
    "NoneAttestationProvider",
    "Principal",
    "ROLE_PERMISSIONS",
    "SgxGramineAttestationProvider",
    "SignedDigestAttestationProvider",
    "TamperEvidentAuditLog",
    "TokenAuthenticator",
    "TpmAttestationProvider",
    "ValveSidecar",
    "ValveViolationError",
    "WasmExecResult",
    "WasmSandboxTrapError",
    "canonical_payload_sha256",
    "compute_artifact_measurement",
    "issue_execution_receipt",
    "issue_local_mtls_bundle",
    "issue_signed_quote",
    "mint_clemmys_envelope",
    "run_wasm_module_bytes",
    "run_wasm_policy_kernel",
    "spiffe_uri",
    "verify_audit_log",
    "verify_node_attestation",
    "verify_receipt_chain",
]

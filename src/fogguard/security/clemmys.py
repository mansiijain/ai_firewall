"""Clemmys-inspired chained envelope verification & cross-tenant anti-replay protection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical_payload_sha256(payload: Any) -> str:
    """Compute canonical SHA-256 hash over JSON-serializable stage payload."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def _compute_chain_digest(
    *,
    prev_chain_digest: str,
    correlation_id: str,
    workflow_plan_sha256: str,
    stage_id: str,
    hop_index: int,
    nonce: str,
    tenant_id: str,
    security_label: str,
    payload_sha256: str,
) -> str:
    chain_material = (
        f"{prev_chain_digest}|{correlation_id}|{workflow_plan_sha256}|"
        f"{stage_id}|{hop_index}|{nonce}|{tenant_id}|{security_label}|{payload_sha256}"
    ).encode()
    return hashlib.sha256(chain_material).hexdigest()


@dataclass(frozen=True)
class ClemmysEnvelope:
    """Cryptographically chained inter-function hop envelope (Trach et al.)."""

    correlation_id: str
    workflow_plan_sha256: str
    stage_id: str
    hop_index: int
    nonce: str
    tenant_id: str
    security_label: str
    payload_sha256: str
    prev_chain_digest: str
    chain_digest: str
    signature_b64: str

    def signing_bytes(self) -> bytes:
        core = {
            "correlation_id": self.correlation_id,
            "workflow_plan_sha256": self.workflow_plan_sha256,
            "stage_id": self.stage_id,
            "hop_index": self.hop_index,
            "nonce": self.nonce,
            "tenant_id": self.tenant_id,
            "security_label": self.security_label,
            "payload_sha256": self.payload_sha256,
            "prev_chain_digest": self.prev_chain_digest,
            "chain_digest": self.chain_digest,
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":")).encode()


def mint_clemmys_envelope(
    *,
    correlation_id: str,
    workflow_plan_sha256: str,
    stage_id: str,
    hop_index: int,
    tenant_id: str,
    security_label: str,
    payload: Any,
    prev_chain_digest: str = "0" * 64,
    private_key_path: Path,
) -> ClemmysEnvelope:
    """Create and sign a Clemmys hop envelope binding correlation, tenant, label, & payload."""
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")

    nonce = secrets.token_hex(16)
    p_hash = canonical_payload_sha256(payload)
    chain_digest = _compute_chain_digest(
        prev_chain_digest=prev_chain_digest,
        correlation_id=correlation_id,
        workflow_plan_sha256=workflow_plan_sha256,
        stage_id=stage_id,
        hop_index=hop_index,
        nonce=nonce,
        tenant_id=tenant_id,
        security_label=security_label,
        payload_sha256=p_hash,
    )

    stub = ClemmysEnvelope(
        correlation_id=correlation_id,
        workflow_plan_sha256=workflow_plan_sha256,
        stage_id=stage_id,
        hop_index=hop_index,
        nonce=nonce,
        tenant_id=tenant_id,
        security_label=security_label,
        payload_sha256=p_hash,
        prev_chain_digest=prev_chain_digest,
        chain_digest=chain_digest,
        signature_b64="",
    )
    sig_b64 = base64.b64encode(priv.sign(stub.signing_bytes())).decode("ascii")
    return ClemmysEnvelope(
        correlation_id=stub.correlation_id,
        workflow_plan_sha256=stub.workflow_plan_sha256,
        stage_id=stub.stage_id,
        hop_index=stub.hop_index,
        nonce=stub.nonce,
        tenant_id=stub.tenant_id,
        security_label=stub.security_label,
        payload_sha256=stub.payload_sha256,
        prev_chain_digest=stub.prev_chain_digest,
        chain_digest=stub.chain_digest,
        signature_b64=sig_b64,
    )


@dataclass
class ClemmysChainVerifier:
    """Verifies hop sequence, DAG membership, tenant continuity, chain digest, and replay nonces."""

    trusted_pub_key_path: Path
    expected_plan_sha256: str
    allowed_stages: set[str]
    expected_tenant_id: str | None = None
    max_nonce_cache: int = 100_000
    _seen_nonces: set[str] = field(default_factory=set)
    _nonce_fifo: deque[str] = field(default_factory=deque)
    _last_hop: dict[str, tuple[int, str, str]] = field(default_factory=dict)

    def _record_nonce(self, nonce: str) -> None:
        if len(self._nonce_fifo) >= self.max_nonce_cache:
            evicted = self._nonce_fifo.popleft()
            self._seen_nonces.discard(evicted)
        self._nonce_fifo.append(nonce)
        self._seen_nonces.add(nonce)

    def verify_hop(self, envelope: ClemmysEnvelope, payload: Any) -> tuple[bool, str]:
        if not self.trusted_pub_key_path.exists():
            return False, "Trusted public key missing"
        if envelope.workflow_plan_sha256 != self.expected_plan_sha256:
            return False, "Workflow plan digest mismatch"
        if envelope.stage_id not in self.allowed_stages:
            return False, f"Stage '{envelope.stage_id}' not in compiled DAG"
        if self.expected_tenant_id is not None and envelope.tenant_id != self.expected_tenant_id:
            return (
                False,
                (
                    f"Tenant mismatch: expected '{self.expected_tenant_id}', "
                    f"got '{envelope.tenant_id}'"
                ),
            )
        if envelope.nonce in self._seen_nonces:
            return False, f"Replay detected: nonce {envelope.nonce} already consumed"

        try:
            pub = serialization.load_pem_public_key(self.trusted_pub_key_path.read_bytes())
            if not isinstance(pub, Ed25519PublicKey):
                return False, "Key is not Ed25519"
            sig_bytes = base64.b64decode(envelope.signature_b64, validate=True)
            pub.verify(sig_bytes, envelope.signing_bytes())
        except (InvalidSignature, ValueError, TypeError, OSError) as exc:
            return False, f"Invalid envelope signature: {exc}"

        try:
            actual_p_hash = canonical_payload_sha256(payload)
        except (ValueError, TypeError) as exc:
            return False, f"Invalid payload encoding: {exc}"

        if not hmac.compare_digest(actual_p_hash, envelope.payload_sha256):
            return False, "Payload digest mismatch against envelope"

        expected_chain = _compute_chain_digest(
            prev_chain_digest=envelope.prev_chain_digest,
            correlation_id=envelope.correlation_id,
            workflow_plan_sha256=envelope.workflow_plan_sha256,
            stage_id=envelope.stage_id,
            hop_index=envelope.hop_index,
            nonce=envelope.nonce,
            tenant_id=envelope.tenant_id,
            security_label=envelope.security_label,
            payload_sha256=actual_p_hash,
        )
        if not hmac.compare_digest(expected_chain, envelope.chain_digest):
            return False, "Clemmys chain digest continuity broken"

        prev_entry = self._last_hop.get(envelope.correlation_id)
        if prev_entry is None:
            last_hop, last_digest, chain_tenant = -1, "0" * 64, envelope.tenant_id
        else:
            last_hop, last_digest, chain_tenant = prev_entry

        if envelope.tenant_id != chain_tenant:
            return (
                False,
                f"Cross-tenant hop hijack rejected: '{chain_tenant}' -> '{envelope.tenant_id}'",
            )
        if envelope.hop_index != last_hop + 1:
            return (
                False,
                f"Out-of-order / skipped hop: expected {last_hop + 1}, got {envelope.hop_index}",
            )
        if not hmac.compare_digest(envelope.prev_chain_digest, last_digest):
            return False, "Previous hop chain digest mismatch"

        self._record_nonce(envelope.nonce)
        self._last_hop[envelope.correlation_id] = (
            envelope.hop_index,
            envelope.chain_digest,
            chain_tenant,
        )
        return True, "ok"

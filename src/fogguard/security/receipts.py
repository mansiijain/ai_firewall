"""S-FaaS signed execution receipts & output->input hash reconciliation (Paper A P3)."""

from __future__ import annotations

import base64
import hmac
import json
import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from fogguard.security.clemmys import canonical_payload_sha256


@dataclass(frozen=True)
class ExecutionReceipt:
    """Cryptographic worker receipt attesting input, output, compute ms, and label."""

    receipt_id: str
    correlation_id: str
    stage_id: str
    worker_node_id: str
    input_sha256: str
    output_sha256: str
    billed_ms: float
    security_label: str
    timestamp: str
    signer_id: str
    signature_b64: str

    def canonical_bytes(self) -> bytes:
        core = {
            "receipt_id": self.receipt_id,
            "correlation_id": self.correlation_id,
            "stage_id": self.stage_id,
            "worker_node_id": self.worker_node_id,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "billed_ms": self.billed_ms,
            "security_label": self.security_label,
            "timestamp": self.timestamp,
            "signer_id": self.signer_id,
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def issue_execution_receipt(
    *,
    correlation_id: str,
    stage_id: str,
    worker_node_id: str,
    input_payload: Any,
    output_payload: Any,
    billed_ms: float,
    security_label: str,
    private_key_path: Path,
    signer_id: str = "fogguard-worker",
) -> ExecutionReceipt:
    """Create and sign an S-FaaS execution receipt for a worker invocation."""
    if not math.isfinite(billed_ms) or billed_ms < 0.0:
        raise ValueError(f"billed_ms must be finite and >= 0, got {billed_ms!r}")
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    stub = ExecutionReceipt(
        receipt_id=uuid.uuid4().hex,
        correlation_id=correlation_id,
        stage_id=stage_id,
        worker_node_id=worker_node_id,
        input_sha256=canonical_payload_sha256(input_payload),
        output_sha256=canonical_payload_sha256(output_payload),
        billed_ms=round(float(billed_ms), 4),
        security_label=security_label,
        timestamp=datetime.now(UTC).isoformat(),
        signer_id=signer_id,
        signature_b64="",
    )
    sig_b64 = base64.b64encode(priv.sign(stub.canonical_bytes())).decode("ascii")
    return ExecutionReceipt(
        receipt_id=stub.receipt_id,
        correlation_id=stub.correlation_id,
        stage_id=stub.stage_id,
        worker_node_id=stub.worker_node_id,
        input_sha256=stub.input_sha256,
        output_sha256=stub.output_sha256,
        billed_ms=stub.billed_ms,
        security_label=stub.security_label,
        timestamp=stub.timestamp,
        signer_id=stub.signer_id,
        signature_b64=sig_b64,
    )


def verify_receipt_chain(
    receipts: list[ExecutionReceipt],
    *,
    trusted_pub_key_path: Path,
) -> tuple[bool, str]:
    """Verify receipt signatures, uniqueness, non-negative durations, & hash continuity."""
    if not receipts:
        return False, "Empty receipt chain"
    if not trusted_pub_key_path.exists():
        return False, f"Trusted public key missing: {trusted_pub_key_path}"
    try:
        pub = serialization.load_pem_public_key(trusted_pub_key_path.read_bytes())
    except (ValueError, TypeError, OSError) as exc:
        return False, f"Malformed trusted public key: {exc}"
    if not isinstance(pub, Ed25519PublicKey):
        return False, "Key is not Ed25519"

    prev_out: str | None = None
    corr = receipts[0].correlation_id
    seen_ids: set[str] = set()
    for r in receipts:
        if r.correlation_id != corr:
            return False, f"Receipt correlation_id mismatch on stage '{r.stage_id}'"
        if r.receipt_id in seen_ids:
            return False, f"Duplicate receipt_id '{r.receipt_id}' in chain"
        seen_ids.add(r.receipt_id)
        if not math.isfinite(r.billed_ms) or r.billed_ms < 0.0:
            return False, f"Invalid billed_ms {r.billed_ms!r} at stage '{r.stage_id}'"
        try:
            pub.verify(base64.b64decode(r.signature_b64, validate=True), r.canonical_bytes())
        except (InvalidSignature, ValueError, TypeError) as exc:
            return False, f"Receipt signature invalid at stage '{r.stage_id}': {exc}"
        if prev_out is not None and not hmac.compare_digest(prev_out, r.input_sha256):
            return False, f"Output/input digest discontinuity before stage '{r.stage_id}'"
        prev_out = r.output_sha256

    return True, f"Verified {len(receipts)} signed execution receipt(s)"

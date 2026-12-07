"""Layered AttestationProvider abstraction per ADR 0005 and Paper A P3."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


@dataclass(frozen=True)
class AttestationEvidence:
    """Node attestation quote submitted for verification."""

    node_id: str
    provider: str  # none | signed-digest | tpm | sgx-gramine
    measurement_sha256: str
    nonce: str
    signature_b64: str = ""
    pcr_values: dict[str, str] = field(default_factory=dict)
    hardware_simulated: bool = True
    issued_at: str = ""


@dataclass(frozen=True)
class AttestationResult:
    """Verification outcome determining node effective trust_level (0..3)."""

    node_id: str
    verified: bool
    provider: str
    effective_trust_level: int  # 0..3
    hardware_simulated: bool
    reason: str


class AttestationProvider(Protocol):
    """Honest multi-tier attestation verifier."""

    name: str
    max_trust_level: int

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        allowed_measurements: set[str],
        trusted_pub_key_path: Path | None = None,
        allow_simulated: bool = False,
    ) -> AttestationResult: ...


def _canonical_quote_bytes(evidence: AttestationEvidence) -> bytes:
    """Include simulation and timestamp flags in signature payload to prevent quote stripping."""
    payload = {
        "node_id": evidence.node_id,
        "provider": evidence.provider,
        "measurement_sha256": evidence.measurement_sha256,
        "nonce": evidence.nonce,
        "pcr_values": evidence.pcr_values,
        "hardware_simulated": evidence.hardware_simulated,
        "issued_at": evidence.issued_at,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue_signed_quote(
    *,
    node_id: str,
    provider: str,
    measurement_sha256: str,
    nonce: str,
    private_key_path: Path,
    pcr_values: dict[str, str] | None = None,
    hardware_simulated: bool = True,
) -> AttestationEvidence:
    """Create a cryptographically signed attestation quote covering simulation metadata."""
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key for quote signing")
    ev = AttestationEvidence(
        node_id=node_id,
        provider=provider,
        measurement_sha256=measurement_sha256,
        nonce=nonce,
        pcr_values=pcr_values or {},
        hardware_simulated=hardware_simulated,
        issued_at=datetime.now(UTC).isoformat(),
    )
    sig_b64 = base64.b64encode(priv.sign(_canonical_quote_bytes(ev))).decode("ascii")
    return AttestationEvidence(
        node_id=ev.node_id,
        provider=ev.provider,
        measurement_sha256=ev.measurement_sha256,
        nonce=ev.nonce,
        signature_b64=sig_b64,
        pcr_values=ev.pcr_values,
        hardware_simulated=ev.hardware_simulated,
        issued_at=ev.issued_at,
    )


def _verify_quote_sig(evidence: AttestationEvidence, trusted_pub_key_path: Path | None) -> bool:
    if (
        trusted_pub_key_path is None
        or not trusted_pub_key_path.exists()
        or not evidence.signature_b64
    ):
        return False
    try:
        pub = serialization.load_pem_public_key(trusted_pub_key_path.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return False
        sig = base64.b64decode(evidence.signature_b64, validate=True)
        pub.verify(sig, _canonical_quote_bytes(evidence))
        return True
    except (InvalidSignature, ValueError, TypeError, OSError):
        return False


class NoneAttestationProvider:
    """Baseline zero-attestation provider (yields trust_level=0)."""

    name = "none"
    max_trust_level = 0

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        allowed_measurements: set[str],
        trusted_pub_key_path: Path | None = None,
        allow_simulated: bool = False,
    ) -> AttestationResult:
        if evidence.provider != self.name:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason=f"Provider mismatch: expected '{self.name}', got '{evidence.provider}'",
            )
        return AttestationResult(
            node_id=evidence.node_id,
            verified=True,
            provider=self.name,
            effective_trust_level=0,
            hardware_simulated=True,
            reason="No attestation mechanism present; assigned trust_level=0",
        )


class SignedDigestAttestationProvider:
    """Software binary/bundle Ed25519 signed-digest verification (trust_level=1)."""

    name = "signed-digest"
    max_trust_level = 1

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        allowed_measurements: set[str],
        trusted_pub_key_path: Path | None = None,
        allow_simulated: bool = False,
    ) -> AttestationResult:
        if evidence.provider != self.name:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason=f"Provider mismatch: expected '{self.name}', got '{evidence.provider}'",
            )
        if evidence.nonce != expected_nonce:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason="Attestation nonce mismatch (replay rejected)",
            )
        if evidence.measurement_sha256 not in allowed_measurements:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason="Measurement digest not in allowlist",
            )
        if not _verify_quote_sig(evidence, trusted_pub_key_path):
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason="Invalid quote Ed25519 signature",
            )
        return AttestationResult(
            node_id=evidence.node_id,
            verified=True,
            provider=self.name,
            effective_trust_level=1,
            hardware_simulated=evidence.hardware_simulated,
            reason="Verified signed software digest",
        )


class TpmAttestationProvider:
    """TPM 2.0 PCR quote verification (trust_level=2)."""

    name = "tpm"
    max_trust_level = 2

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        allowed_measurements: set[str],
        trusted_pub_key_path: Path | None = None,
        allow_simulated: bool = False,
    ) -> AttestationResult:
        if evidence.provider != self.name:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason=f"Provider mismatch: expected '{self.name}', got '{evidence.provider}'",
            )
        if evidence.hardware_simulated and not allow_simulated:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason="Simulated TPM quote rejected unless allow_simulated=True",
            )
        if (
            evidence.nonce != expected_nonce
            or evidence.measurement_sha256 not in allowed_measurements
        ):
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=evidence.hardware_simulated,
                reason="TPM nonce or measurement mismatch",
            )
        pcr0 = str(evidence.pcr_values.get("pcr0", "")).strip()
        if not pcr0 or not _verify_quote_sig(evidence, trusted_pub_key_path):
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=evidence.hardware_simulated,
                reason="Missing non-empty PCR0 or invalid TPM AK signature",
            )
        return AttestationResult(
            node_id=evidence.node_id,
            verified=True,
            provider=self.name,
            effective_trust_level=2,
            hardware_simulated=evidence.hardware_simulated,
            reason="Verified TPM quote and PCR0 measurement",
        )


class SgxGramineAttestationProvider:
    """Intel SGX / Gramine enclave quote verifier (trust_level=3, honest simulation flag)."""

    name = "sgx-gramine"
    max_trust_level = 3

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        allowed_measurements: set[str],
        trusted_pub_key_path: Path | None = None,
        allow_simulated: bool = False,
    ) -> AttestationResult:
        if evidence.provider != self.name:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason=f"Provider mismatch: expected '{self.name}', got '{evidence.provider}'",
            )
        if evidence.hardware_simulated and not allow_simulated:
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=True,
                reason="Simulated enclave quote rejected unless allow_simulated=True",
            )
        if (
            evidence.nonce != expected_nonce
            or evidence.measurement_sha256 not in allowed_measurements
            or not _verify_quote_sig(evidence, trusted_pub_key_path)
        ):
            return AttestationResult(
                node_id=evidence.node_id,
                verified=False,
                provider=self.name,
                effective_trust_level=0,
                hardware_simulated=evidence.hardware_simulated,
                reason="SGX/Gramine MRENCLAVE or quote signature verification failed",
            )
        note = (
            "Verified SGX/Gramine mock quote (simulated in CI without /dev/sgx_enclave)"
            if evidence.hardware_simulated
            else "Verified hardware SGX/Gramine enclave quote"
        )
        return AttestationResult(
            node_id=evidence.node_id,
            verified=True,
            provider=self.name,
            effective_trust_level=3,
            hardware_simulated=evidence.hardware_simulated,
            reason=note,
        )


_PROVIDERS: dict[str, Any] = {
    "none": NoneAttestationProvider,
    "signed-digest": SignedDigestAttestationProvider,
    "tpm": TpmAttestationProvider,
    "sgx-gramine": SgxGramineAttestationProvider,
}


def verify_node_attestation(
    evidence: AttestationEvidence,
    *,
    expected_nonce: str,
    allowed_measurements: set[str],
    trusted_pub_key_path: Path | None = None,
    allow_simulated: bool = False,
) -> AttestationResult:
    """Dispatch attestation verification according to provider name."""
    cls = _PROVIDERS.get(evidence.provider)
    if cls is None:
        return AttestationResult(
            node_id=evidence.node_id,
            verified=False,
            provider=evidence.provider,
            effective_trust_level=0,
            hardware_simulated=True,
            reason=f"Unknown attestation provider '{evidence.provider}'",
        )
    prov: AttestationProvider = cls()
    return prov.verify(
        evidence,
        expected_nonce=expected_nonce,
        allowed_measurements=allowed_measurements,
        trusted_pub_key_path=trusted_pub_key_path,
        allow_simulated=allow_simulated,
    )


def compute_artifact_measurement(path: Path) -> str:
    """Compute SHA-256 measurement digest of a worker bundle/binary."""
    return hashlib.sha256(path.read_bytes()).hexdigest()

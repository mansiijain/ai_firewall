"""Ed25519 artifact signing and verification (with optional cosign verification hook)."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass(frozen=True)
class KeyPairPaths:
    """Paths to Ed25519 PEM private and public key files."""

    private_key_path: Path
    public_key_path: Path


def ensure_signing_keypair(keys_dir: Path) -> KeyPairPaths:
    """Create or load an Ed25519 signing keypair inside keys_dir (never commit private keys)."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / "fogguard_ed25519.key.pem"
    pub_path = keys_dir / "fogguard_ed25519.pub.pem"
    if not priv_path.exists() or not pub_path.exists():
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_path.write_bytes(priv_bytes)
        pub_path.write_bytes(pub_bytes)
    return KeyPairPaths(private_key_path=priv_path, public_key_path=pub_path)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def sign_artifact_bundle(
    files: list[Path],
    *,
    private_key_path: Path,
    public_key_path: Path,
    output_sig_path: Path,
    signer_id: str = "fogguard-local-root",
) -> dict[str, Any]:
    """Create a canonical manifest of file SHA-256 digests and sign it with Ed25519."""
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Expected an Ed25519 private key")

    base_dir = output_sig_path.parent.resolve()
    entries: dict[str, str] = {}
    for fp in sorted(files, key=lambda p: p.name):
        if not fp.exists():
            raise FileNotFoundError(f"Cannot sign missing artifact: {fp}")
        try:
            key = fp.resolve().relative_to(base_dir).as_posix()
        except ValueError:
            key = fp.name
        entries[key] = _sha256_file(fp)

    manifest = {
        "schema": "fogguard-sig/v1",
        "signer_id": signer_id,
        "signed_at": datetime.now(UTC).isoformat(),
        "files": entries,
    }
    payload_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(payload_bytes)).decode("ascii")
    pub_b64 = base64.b64encode(public_key_path.read_bytes()).decode("ascii")

    envelope = {
        "manifest": manifest,
        "signature_b64": sig_b64,
        "public_key_pem_b64": pub_b64,
    }
    output_sig_path.parent.mkdir(parents=True, exist_ok=True)
    output_sig_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return envelope


def verify_artifact_bundle(
    sig_path: Path,
    *,
    trusted_public_key_path: Path | None = None,
    artifact_dir: Path | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 signature and all file SHA-256 digests against the manifest."""
    if not sig_path.exists():
        return False, f"Signature file missing: {sig_path}"

    envelope = json.loads(sig_path.read_text(encoding="utf-8"))
    manifest = envelope.get("manifest", {})
    sig_b64 = envelope.get("signature_b64", "")

    if trusted_public_key_path is not None:
        pub_bytes = trusted_public_key_path.read_bytes()
    else:
        pub_bytes = base64.b64decode(envelope.get("public_key_pem_b64", ""))
    pub = serialization.load_pem_public_key(pub_bytes)
    if not isinstance(pub, Ed25519PublicKey):
        return False, "Public key is not Ed25519"

    payload_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        pub.verify(base64.b64decode(sig_b64), payload_bytes)
    except InvalidSignature:
        return False, "Invalid Ed25519 signature"

    base_dir = (artifact_dir or sig_path.parent).resolve()
    files_map: dict[str, str] = manifest.get("files", {})
    if not files_map:
        return False, "Empty signed manifest"

    for rel, expected_digest in files_map.items():
        fp = base_dir / rel
        if not fp.exists():
            return False, f"Signed file missing: {fp}"
        actual = _sha256_file(fp)
        if actual != expected_digest:
            return False, f"Digest mismatch on {rel}: expected {expected_digest}, got {actual}"

    return True, f"Verified {len(files_map)} signed artifact(s)"

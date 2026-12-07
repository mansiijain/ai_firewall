"""Ed25519 artifact signing and verification (fail-closed by default)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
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


def _write_private_key_atomic(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(os.fspath(path), flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_signing_keypair(keys_dir: Path) -> KeyPairPaths:
    """Create or load an Ed25519 signing keypair inside keys_dir safely."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / "fogguard_ed25519.key.pem"
    pub_path = keys_dir / "fogguard_ed25519.pub.pem"

    if priv_path.exists() and not pub_path.exists():
        # Never overwrite an existing private key; derive public key from it
        loaded = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise TypeError(f"Expected Ed25519 private key at {priv_path}")
        pub_bytes = loaded.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_path.write_bytes(pub_bytes)
        return KeyPairPaths(private_key_path=priv_path, public_key_path=pub_path)

    if not priv_path.exists():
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
        try:
            _write_private_key_atomic(priv_path, priv_bytes)
            pub_path.write_bytes(pub_bytes)
        except FileExistsError:
            # Another concurrent process won the creation race
            if not pub_path.exists():
                loaded = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
                if isinstance(loaded, Ed25519PrivateKey):
                    pub_path.write_bytes(
                        loaded.public_key().public_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        )
                    )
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
    allow_untrusted_embedded_key: bool = False,
) -> tuple[bool, str]:
    """Verify Ed25519 signature and all file SHA-256 digests against the manifest."""
    if not sig_path.exists():
        return False, f"Signature file missing: {sig_path}"

    try:
        envelope = json.loads(sig_path.read_text(encoding="utf-8"))
        if not isinstance(envelope, dict):
            return False, "Malformed signature envelope: expected JSON object"
        manifest = envelope.get("manifest")
        sig_b64 = envelope.get("signature_b64")
        if not isinstance(manifest, dict) or not isinstance(sig_b64, str) or not sig_b64:
            return False, "Malformed signature envelope: missing manifest or signature_b64"
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
        return False, f"Failed to parse signature file: {exc}"

    if trusted_public_key_path is not None:
        if not trusted_public_key_path.exists():
            return False, f"Trusted public key missing: {trusted_public_key_path}"
        pub_bytes = trusted_public_key_path.read_bytes()
    elif allow_untrusted_embedded_key:
        try:
            pub_bytes = base64.b64decode(envelope.get("public_key_pem_b64", ""), validate=True)
        except (binascii.Error, ValueError, TypeError) as exc:
            return False, f"Invalid embedded public key encoding: {exc}"
    else:
        return False, "Trusted public key path is required for verification"

    try:
        pub = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(pub, Ed25519PublicKey):
            return False, "Public key is not Ed25519"
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        return False, f"Malformed public key or signature encoding: {exc}"

    payload_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        pub.verify(sig_bytes, payload_bytes)
    except InvalidSignature:
        return False, "Invalid Ed25519 signature"

    base_dir = (artifact_dir or sig_path.parent).resolve()
    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        return False, "Empty signed manifest"

    for rel, expected_digest in files_map.items():
        if not isinstance(rel, str) or not isinstance(expected_digest, str):
            return False, "Malformed manifest entry"
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            return False, f"Unsafe manifest path rejected: {rel}"
        fp = (base_dir / rel_path).resolve()
        if not fp.is_relative_to(base_dir):
            return False, f"Manifest path escapes artifact directory: {rel}"
        if not fp.exists():
            return False, f"Signed file missing: {fp}"
        actual = _sha256_file(fp)
        if actual != expected_digest:
            return False, f"Digest mismatch on {rel}: expected {expected_digest}, got {actual}"

    return True, f"Verified {len(files_map)} signed artifact(s)"

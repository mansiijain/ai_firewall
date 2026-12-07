"""Tamper-evident hash-chained append-only JSONL audit log with signed checkpoints."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditVerifyResult:
    """Verification result across hash links and Ed25519 checkpoint/entry signatures."""

    ok: bool
    entries_checked: int
    last_seq: int
    root_hash: str
    checkpoint_verified: bool
    reason: str


def _canonical_entry_hash(core: dict[str, Any]) -> str:
    raw = json.dumps(core, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class TamperEvidentAuditLog:
    """Thread-safe append-only hash-chained ledger with Ed25519 signatures and checkpoints."""

    def __init__(
        self,
        log_path: Path,
        *,
        private_key_path: Path,
        public_key_path: Path,
        checkpoint_path: Path | None = None,
        signer_id: str = "fogguard-audit",
    ) -> None:
        self.log_path = log_path
        self.private_key_path = private_key_path
        self.public_key_path = public_key_path
        self.checkpoint_path = checkpoint_path or log_path.with_suffix(".checkpoint.json")
        self.signer_id = signer_id
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev_hash = self._recover_tail()

    def _recover_tail(self) -> tuple[int, str]:
        if not self.log_path.exists():
            return 0, GENESIS_HASH
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_HASH
        # Fail closed on restart if existing tail hash/sequence/signature is inconsistent
        has_ckpt = self.checkpoint_path.exists()
        res = verify_audit_log(
            self.log_path,
            trusted_pub_key_path=self.public_key_path,
            checkpoint_path=self.checkpoint_path if has_ckpt else None,
            require_checkpoint=has_ckpt,
        )
        if not res.ok:
            raise ValueError(f"Refusing to append to unverified/tampered audit log: {res.reason}")
        return res.entries_checked, res.root_hash

    def _sign_text(self, text: str) -> str:
        priv = serialization.load_pem_private_key(self.private_key_path.read_bytes(), password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise TypeError("Expected Ed25519 private key")
        return base64.b64encode(priv.sign(text.encode("utf-8"))).decode("ascii")

    def append(
        self,
        *,
        tenant: str,
        event_type: str,
        actor: str,
        payload_summary: dict[str, Any],
        receipt_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            core = {
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat(),
                "tenant": tenant,
                "event_type": event_type,
                "actor": actor,
                "payload_summary": payload_summary,
                "receipt_id": receipt_id,
                "prev_hash": self._prev_hash,
                "signer_id": self.signer_id,
            }
            entry_hash = _canonical_entry_hash(core)
            sig_b64 = self._sign_text(entry_hash)
            record = {**core, "entry_hash": entry_hash, "signature_b64": sig_b64}
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n")
                f.flush()
            self._prev_hash = entry_hash
            self._seq += 1
            return record

    def write_checkpoint(self) -> Path:
        with self._lock:
            ckpt_core = {
                "schema": "fogguard-audit-checkpoint/v1",
                "entry_count": self._seq,
                "last_seq": self._seq - 1,
                "root_hash": self._prev_hash,
                "checkpointed_at": datetime.now(UTC).isoformat(),
                "signer_id": self.signer_id,
            }
            canonical = json.dumps(
                ckpt_core, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
            ckpt = {**ckpt_core, "signature_b64": self._sign_text(canonical)}
            self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.checkpoint_path.with_name(f".{self.checkpoint_path.name}.tmp")
            tmp_path.write_text(json.dumps(ckpt, indent=2), encoding="utf-8")
            tmp_path.replace(self.checkpoint_path)
            return self.checkpoint_path


def _load_ed25519_pub(path: Path) -> Ed25519PublicKey | str:
    if not path.exists():
        return f"Trusted public key missing: {path}"
    try:
        pub = serialization.load_pem_public_key(path.read_bytes())
    except (ValueError, TypeError, OSError) as exc:
        return f"Malformed public key {path}: {exc}"
    if not isinstance(pub, Ed25519PublicKey):
        return f"Public key is not Ed25519: {path}"
    return pub


def verify_audit_log(
    log_path: Path,
    *,
    trusted_pub_key_path: Path,
    checkpoint_path: Path | None = None,
    require_checkpoint: bool = True,
    trusted_keys_by_signer: dict[str, Path] | None = None,
) -> AuditVerifyResult:
    """Verify full hash-chain continuity, signatures, and signed checkpoint sealing."""
    if not log_path.exists():
        return AuditVerifyResult(
            ok=False,
            entries_checked=0,
            last_seq=-1,
            root_hash=GENESIS_HASH,
            checkpoint_verified=False,
            reason=f"Audit log not found: {log_path}",
        )

    default_pub_or_err = _load_ed25519_pub(trusted_pub_key_path)
    if isinstance(default_pub_or_err, str):
        return AuditVerifyResult(
            ok=False,
            entries_checked=0,
            last_seq=-1,
            root_hash=GENESIS_HASH,
            checkpoint_verified=False,
            reason=default_pub_or_err,
        )
    signer_pubs: dict[str, Ed25519PublicKey] = {}
    if trusted_keys_by_signer:
        for sid, kp_path in trusted_keys_by_signer.items():
            loaded = _load_ed25519_pub(kp_path)
            if isinstance(loaded, str):
                return AuditVerifyResult(
                    ok=False,
                    entries_checked=0,
                    last_seq=-1,
                    root_hash=GENESIS_HASH,
                    checkpoint_verified=False,
                    reason=loaded,
                )
            signer_pubs[sid] = loaded

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines):
        try:
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError("audit record must be JSON object")
            seq_val = int(rec.get("seq", -1))
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Corrupt record at line {idx + 1}: {exc}",
            )
        if seq_val != idx:
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Sequence mismatch at line {idx + 1}: expected seq={idx}, got {seq_val}",
            )
        if not hmac.compare_digest(str(rec.get("prev_hash", "")), expected_prev):
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Hash chain broken at seq={idx} (prev_hash mismatch)",
            )
        try:
            core = {k: v for k, v in rec.items() if k not in {"entry_hash", "signature_b64"}}
            recomputed = _canonical_entry_hash(core)
        except (ValueError, TypeError) as exc:
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Invalid payload encoding at seq={idx}: {exc}",
            )
        if not hmac.compare_digest(recomputed, str(rec.get("entry_hash", ""))):
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Entry payload tampered at seq={idx}",
            )
        pub = signer_pubs.get(str(rec.get("signer_id", "")), default_pub_or_err)
        try:
            sig = base64.b64decode(str(rec.get("signature_b64", "")), validate=True)
            pub.verify(sig, recomputed.encode("utf-8"))
        except (InvalidSignature, ValueError, TypeError) as exc:
            return AuditVerifyResult(
                ok=False,
                entries_checked=idx,
                last_seq=idx - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Invalid Ed25519 signature at seq={idx}: {exc}",
            )
        expected_prev = recomputed

    ckpt_file = checkpoint_path or log_path.with_suffix(".checkpoint.json")
    if not ckpt_file.exists():
        if require_checkpoint or checkpoint_path is not None:
            return AuditVerifyResult(
                ok=False,
                entries_checked=len(lines),
                last_seq=len(lines) - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=f"Required checkpoint file missing: {ckpt_file}",
            )
        return AuditVerifyResult(
            ok=True,
            entries_checked=len(lines),
            last_seq=len(lines) - 1,
            root_hash=expected_prev,
            checkpoint_verified=False,
            reason=f"Verified {len(lines)} hash-chained entries (uncheckpointed mode)",
        )

    try:
        ckpt = json.loads(ckpt_file.read_text(encoding="utf-8"))
        if not isinstance(ckpt, dict) or ckpt.get("schema") != "fogguard-audit-checkpoint/v1":
            raise ValueError("Invalid checkpoint schema")
        sig_b64 = str(ckpt.get("signature_b64", ""))
        core_ckpt = {k: v for k, v in ckpt.items() if k != "signature_b64"}
        canonical = json.dumps(core_ckpt, sort_keys=True, separators=(",", ":"), allow_nan=False)
        ckpt_pub = signer_pubs.get(str(ckpt.get("signer_id", "")), default_pub_or_err)
        ckpt_pub.verify(base64.b64decode(sig_b64, validate=True), canonical.encode("utf-8"))

        entry_count = int(ckpt["entry_count"])
        last_seq = int(ckpt["last_seq"])
        if entry_count < 0 or last_seq != entry_count - 1:
            raise ValueError("Inconsistent checkpoint entry_count / last_seq")
        if entry_count > len(lines):
            return AuditVerifyResult(
                ok=False,
                entries_checked=len(lines),
                last_seq=len(lines) - 1,
                root_hash=expected_prev,
                checkpoint_verified=False,
                reason=(
                    f"Log truncation detected: checkpoint expects {entry_count} "
                    f"entries, found {len(lines)}"
                ),
            )
        if last_seq >= 0:
            ckpt_entry = json.loads(lines[last_seq])
            if not hmac.compare_digest(str(ckpt["root_hash"]), str(ckpt_entry["entry_hash"])):
                return AuditVerifyResult(
                    ok=False,
                    entries_checked=len(lines),
                    last_seq=len(lines) - 1,
                    root_hash=expected_prev,
                    checkpoint_verified=False,
                    reason="Checkpoint root_hash mismatch against sealed log entry",
                )
    except (InvalidSignature, json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
        return AuditVerifyResult(
            ok=False,
            entries_checked=len(lines),
            last_seq=len(lines) - 1,
            root_hash=expected_prev,
            checkpoint_verified=False,
            reason=f"Checkpoint verification failed: {exc}",
        )

    return AuditVerifyResult(
        ok=True,
        entries_checked=len(lines),
        last_seq=len(lines) - 1,
        root_hash=expected_prev,
        checkpoint_verified=True,
        reason=f"Verified {len(lines)} hash-chained entries cleanly",
    )

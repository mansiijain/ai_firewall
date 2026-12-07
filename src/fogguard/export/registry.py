"""Model stage registry (staging, shadow, canary, production, archived) with metric gates."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fogguard.export.signing import verify_artifact_bundle

StageName = Literal["staging", "shadow", "canary", "production", "archived"]
VALID_STAGES: tuple[str, ...] = ("staging", "shadow", "canary", "production", "archived")


@dataclass
class RegisteredModel:
    """Single versioned model entry in the FogGuard model registry."""

    model_id: str
    version: str
    model_type: str
    profile: str
    stage: StageName
    bundle_dir: str
    macro_f1: float
    ece: float
    audit_passed: bool
    signature_verified: bool
    is_synthetic: bool
    canary_percent: int = 0
    registered_at: str = ""
    updated_at: str = ""
    previous_stage: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ModelRegistry:
    """JSON-backed model registry enforcing promotion gates and one-command rollback."""

    def __init__(self, registry_path: Path = Path("artifacts/registry/registry.json")) -> None:
        self.registry_path = registry_path
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.registry_path.exists():
            self._write({"models": {}, "history": []})

    def _read(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.registry_path.read_text(encoding="utf-8"))
        return data

    def _write(self, data: dict[str, Any]) -> None:
        tmp = self.registry_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self.registry_path)

    def register(
        self,
        *,
        model_id: str,
        version: str,
        bundle_dir: Path,
        trusted_pub_key: Path | None = None,
    ) -> RegisteredModel:
        prep = json.loads((bundle_dir / "preprocessor.json").read_text(encoding="utf-8"))
        summary_path = bundle_dir / "run_summary.json"
        summary = (
            json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
        )
        metrics = summary.get("metrics", {})
        audit = summary.get("leakage_audit", {})

        sig_path = bundle_dir / "bundle.sig.json"
        sig_ok, _ = verify_artifact_bundle(
            sig_path, trusted_public_key_path=trusted_pub_key, artifact_dir=bundle_dir
        )
        now = datetime.now(UTC).isoformat()
        entry = RegisteredModel(
            model_id=model_id,
            version=version,
            model_type=str(prep.get("model", "unknown")),
            profile=str(prep.get("profile", "cicflow-v1")),
            stage="staging",
            bundle_dir=os.fspath(bundle_dir),
            macro_f1=float(metrics.get("macro_f1", 0.0)),
            ece=float(metrics.get("ece", 1.0)),
            audit_passed=bool(audit.get("passed", False)),
            signature_verified=sig_ok,
            is_synthetic=bool(summary.get("is_synthetic", False)),
            canary_percent=0,
            registered_at=now,
            updated_at=now,
        )
        data = self._read()
        data["models"][model_id] = entry.to_dict()
        data["history"].append(
            {"ts": now, "action": "register", "model_id": model_id, "stage": "staging"}
        )
        self._write(data)
        return entry

    def list_models(self) -> list[dict[str, Any]]:
        data = self._read()
        return list(data["models"].values())

    def promote(
        self,
        model_id: str,
        target_stage: StageName,
        *,
        canary_percent: int = 10,
        min_macro_f1: float = 0.80,
        max_ece: float = 0.25,
        require_audit_pass: bool = True,
        require_signature: bool = True,
        trusted_pub_key: Path | None = None,
    ) -> RegisteredModel:
        if target_stage not in VALID_STAGES:
            raise ValueError(f"Invalid stage '{target_stage}'")
        data = self._read()
        if model_id not in data["models"]:
            raise KeyError(f"Model '{model_id}' not found in registry")

        raw = data["models"][model_id]
        entry = RegisteredModel(**raw)

        # Re-verify bundle signature before promoting beyond staging
        if target_stage in ("shadow", "canary", "production"):
            bdir = Path(entry.bundle_dir)
            sig_ok, reason = verify_artifact_bundle(
                bdir / "bundle.sig.json",
                trusted_public_key_path=trusted_pub_key,
                artifact_dir=bdir,
            )
            entry.signature_verified = sig_ok
            if require_signature and not sig_ok:
                raise PermissionError(f"Promotion blocked: signature check failed ({reason})")
            if require_audit_pass and not entry.audit_passed:
                raise PermissionError("Promotion blocked: leakage audit did not pass")
            if entry.macro_f1 < min_macro_f1:
                raise PermissionError(
                    f"Promotion blocked: macro_f1={entry.macro_f1:.4f} < {min_macro_f1}"
                )
            if entry.ece > max_ece:
                raise PermissionError(f"Promotion blocked: ece={entry.ece:.4f} > {max_ece}")

        now = datetime.now(UTC).isoformat()
        # Archive existing model at production/canary when promoting a new one to production
        if target_stage == "production":
            for mid, other in data["models"].items():
                if mid != model_id and other["stage"] == "production":
                    other["previous_stage"] = "production"
                    other["stage"] = "archived"
                    other["updated_at"] = now

        entry.previous_stage = entry.stage
        entry.stage = target_stage
        entry.canary_percent = (
            canary_percent
            if target_stage == "canary"
            else (100 if target_stage == "production" else 0)
        )
        entry.updated_at = now
        data["models"][model_id] = entry.to_dict()
        data["history"].append(
            {
                "ts": now,
                "action": "promote",
                "model_id": model_id,
                "from_stage": entry.previous_stage,
                "to_stage": target_stage,
            }
        )
        self._write(data)
        return entry

    def rollback(self, *, reason: str = "operator rollback") -> RegisteredModel:
        """Roll back production stage to the most recently archived production model."""
        data = self._read()
        archived_prod = [
            m
            for m in data["models"].values()
            if m.get("stage") == "archived" and m.get("previous_stage") == "production"
        ]
        if not archived_prod:
            raise RuntimeError("No previous production model available for rollback")
        archived_prod.sort(key=lambda m: m.get("updated_at", ""), reverse=True)
        restore = RegisteredModel(**archived_prod[0])

        now = datetime.now(UTC).isoformat()
        for other in data["models"].values():
            if other["stage"] == "production" and other["model_id"] != restore.model_id:
                other["previous_stage"] = "production"
                other["stage"] = "archived"
                other["canary_percent"] = 0
                other["updated_at"] = now

        restore.previous_stage = "archived"
        restore.stage = "production"
        restore.canary_percent = 100
        restore.updated_at = now
        data["models"][restore.model_id] = restore.to_dict()
        data["history"].append(
            {
                "ts": now,
                "action": "rollback",
                "restored_model_id": restore.model_id,
                "reason": reason,
            }
        )
        self._write(data)
        return restore

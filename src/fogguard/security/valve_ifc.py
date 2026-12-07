"""Valve-style dynamic runtime IFC sidecar with fail-closed allowlists & cleanup."""

from __future__ import annotations

import shutil
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fogguard.workflow.schema import SecLevel

ValveMode = Literal["learning", "enforcing"]


@dataclass(frozen=True)
class CapabilityProfile:
    """Allowed runtime capabilities for a function stage."""

    function_name: str
    max_clearance: SecLevel = SecLevel.INTERNAL
    allowed_topics: frozenset[str] = frozenset()
    allowed_egress: frozenset[str] = frozenset()
    allow_filesystem_write: bool = False


@dataclass
class ValveViolationError(PermissionError):
    """Raised when Valve runtime IFC blocks an unauthorized flow, topic, egress, or FS write."""

    stage_id: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"ValveViolationError[{self.rule}] at '{self.stage_id}': {self.detail}"


@dataclass
class ValveSidecar:
    """Runtime IFC enforcement & warm-container cleanup sidecar (Datta et al.)."""

    mode: ValveMode = "enforcing"
    profiles: dict[str, CapabilityProfile] = field(default_factory=dict)
    learned_topics: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    learned_egress: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    violations: list[dict[str, Any]] = field(default_factory=list)
    cleanups_performed: int = 0

    def register_profile(self, profile: CapabilityProfile) -> None:
        self.profiles[profile.function_name] = profile

    def pre_invoke(
        self,
        *,
        stage_id: str,
        function_name: str,
        incoming_label: str,
        target_topic: str | None = None,
        requested_egress: str | None = None,
        requested_fs_write: bool = False,
    ) -> None:
        in_sec = SecLevel.parse(incoming_label)
        prof = self.profiles.get(function_name)

        if target_topic:
            self.learned_topics[function_name].add(target_topic)
        if requested_egress:
            self.learned_egress[function_name].add(requested_egress)

        if prof is None:
            if self.mode == "enforcing":
                self._record_and_maybe_raise(
                    stage_id,
                    "ERR_VALVE_UNREGISTERED_FN",
                    f"No runtime capability profile registered for function '{function_name}'",
                )
            return

        if int(in_sec) > int(prof.max_clearance):
            self._record_and_maybe_raise(
                stage_id,
                "ERR_VALVE_CLEARANCE",
                f"Incoming data label {in_sec.name} > max_clearance {prof.max_clearance.name}",
            )

        # Deny-by-default even when allowed_topics is empty (matches allowed_egress)
        if target_topic and target_topic not in prof.allowed_topics:
            self._record_and_maybe_raise(
                stage_id,
                "ERR_VALVE_TOPIC_DENIED",
                f"Topic '{target_topic}' not in allowlist for '{function_name}'",
            )

        if requested_egress and requested_egress not in prof.allowed_egress:
            self._record_and_maybe_raise(
                stage_id,
                "ERR_VALVE_EGRESS_DENIED",
                f"Unauthorized egress '{requested_egress}' blocked (anti-exfiltration)",
            )

        if requested_fs_write and not prof.allow_filesystem_write:
            self._record_and_maybe_raise(
                stage_id,
                "ERR_VALVE_FS_WRITE_DENIED",
                f"Filesystem mutation disallowed for read-only function '{function_name}'",
            )

    def _record_and_maybe_raise(self, stage_id: str, rule: str, detail: str) -> None:
        entry = {"stage_id": stage_id, "rule": rule, "detail": detail, "mode": self.mode}
        self.violations.append(entry)
        if self.mode == "enforcing":
            raise ValveViolationError(stage_id=stage_id, rule=rule, detail=detail)

    def post_invoke_cleanup(
        self,
        *,
        scratch_dir: Path | None = None,
        ephemeral_state: dict[str, Any] | None = None,
    ) -> None:
        """Wipe ephemeral sandbox scratch state safely (handles symlinks, never ignores errors)."""
        if scratch_dir is not None and scratch_dir.exists():
            for child in list(scratch_dir.iterdir()):
                # Check symlink first because child.is_dir() returns True for directory symlinks
                if child.is_symlink() or not child.is_dir():
                    child.unlink()
                else:
                    shutil.rmtree(child)
        if ephemeral_state is not None:
            ephemeral_state.clear()
        self.cleanups_performed += 1

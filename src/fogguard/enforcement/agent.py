"""Guarded enforcement agent with thread safety, signed commands, state recovery & rollback."""

from __future__ import annotations

import base64
import ipaddress
import json
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from fogguard.enforcement.drivers import EnforcementDriver, NoopVirtualDriver
from fogguard.enforcement.policy import PolicyBundle, PolicyEngine, PolicyOutcome, is_ip_allowlisted
from fogguard.security.audit_log import TamperEvidentAuditLog

_MAX_SEEN_COMMANDS = 10_000


@dataclass(frozen=True)
class SignedEnforcementCommand:
    """Ed25519-signed instruction authorizing an enforcement mutation."""

    command_id: str
    target_cidr: str
    action: str
    ttl_seconds: int
    reason: str
    actor: str
    issued_at: str
    signature_b64: str

    def canonical_bytes(self) -> bytes:
        core = {
            "command_id": self.command_id,
            "target_cidr": self.target_cidr,
            "action": self.action,
            "ttl_seconds": self.ttl_seconds,
            "reason": self.reason,
            "actor": self.actor,
            "issued_at": self.issued_at,
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sign_enforcement_command(
    *,
    target_cidr: str,
    action: str,
    ttl_seconds: int,
    reason: str,
    actor: str,
    private_key_path: Path,
    issued_at: str | None = None,
) -> SignedEnforcementCommand:
    """Create and Ed25519-sign an enforcement command."""
    norm = str(ipaddress.ip_network(target_cidr.strip(), strict=False))
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    stub = SignedEnforcementCommand(
        command_id=uuid.uuid4().hex,
        target_cidr=norm,
        action=action,
        ttl_seconds=int(ttl_seconds),
        reason=reason,
        actor=actor,
        issued_at=issued_at or datetime.now(UTC).isoformat(),
        signature_b64="",
    )
    sig_b64 = base64.b64encode(priv.sign(stub.canonical_bytes())).decode("ascii")
    return SignedEnforcementCommand(
        command_id=stub.command_id,
        target_cidr=stub.target_cidr,
        action=stub.action,
        ttl_seconds=stub.ttl_seconds,
        reason=stub.reason,
        actor=stub.actor,
        issued_at=stub.issued_at,
        signature_b64=sig_b64,
    )


def verify_enforcement_command(
    cmd: SignedEnforcementCommand,
    *,
    trusted_pub_key_path: Path,
    max_age_seconds: int = 300,
    now_epoch: float | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 signature and freshness of an enforcement command fail-closed."""
    if not trusted_pub_key_path.exists():
        return False, f"Trusted public key missing: {trusted_pub_key_path}"
    if cmd.ttl_seconds < 1:
        return False, f"Invalid ttl_seconds={cmd.ttl_seconds}"
    try:
        issued_dt = datetime.fromisoformat(cmd.issued_at)
        now = time.time() if now_epoch is None else now_epoch
        age = now - issued_dt.timestamp()
        if age < -30.0 or age > max_age_seconds:
            return False, f"Signed command expired or future-dated (age={age:.1f}s)"
    except ValueError as exc:
        return False, f"Malformed command issued_at timestamp: {exc}"

    try:
        pub = serialization.load_pem_public_key(trusted_pub_key_path.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return False, "Key is not Ed25519"
        pub.verify(base64.b64decode(cmd.signature_b64, validate=True), cmd.canonical_bytes())
        return True, "ok"
    except (InvalidSignature, ValueError, TypeError, OSError) as exc:
        return False, f"Invalid enforcement command signature: {exc}"


@dataclass
class ActiveRule:
    """Currently active TTL-bounded netfilter entry."""

    target_cidr: str
    action: str
    expires_at_epoch: float
    created_at: str
    reason: str


@dataclass
class PendingApproval:
    """Candidate action awaiting operator confirmation."""

    action_id: str
    target_cidr: str
    action: str
    ttl_seconds: int
    risk_score: float
    reason: str
    created_at: str
    created_at_epoch: float = 0.0
    status: str = "pending"  # pending | approved | rejected | expired


@dataclass(frozen=True)
class EnforcementResult:
    """Structured result emitted on every enforcement evaluation."""

    target_cidr: str
    status: str  # observe | allowlist_protected | queued_approval | enforced | blast_radius_capped | kill_switch | denied  # noqa: E501
    action: str
    active_rule_count: int
    commands: list[list[str]] = field(default_factory=list)
    action_id: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GuardedEnforcer:
    """Thread-safe, safe-by-default IPS enforcement controller with persistence & rollback."""

    def __init__(
        self,
        policy: PolicyBundle,
        *,
        driver: EnforcementDriver | None = None,
        enforce_enabled: bool = False,
        require_signed_commands: bool = False,
        trusted_pub_key_path: Path | None = None,
        state_path: Path | None = None,
        audit_log: TamperEvidentAuditLog | None = None,
        tenant: str = "campus-edge",
        approval_max_age_seconds: int = 3600,
    ) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy)
        self.driver: EnforcementDriver = driver if driver is not None else NoopVirtualDriver()
        self.enforce_enabled = enforce_enabled
        self.require_signed_commands = require_signed_commands
        self.trusted_pub_key_path = trusted_pub_key_path
        self.state_path = state_path
        self.audit_log = audit_log
        self.tenant = tenant
        self.approval_max_age_seconds = approval_max_age_seconds
        self._lock = threading.RLock()

        self.kill_switch_active: bool = bool(policy.guardrails.kill_switch_enabled)
        self.active_rules: dict[str, ActiveRule] = {}
        self.pending_approvals: dict[str, PendingApproval] = {}
        self._recent_action_epochs: deque[float] = deque()
        self._seen_command_fifo: deque[str] = deque()
        self._seen_command_ids: set[str] = set()

        if state_path is not None and state_path.exists():
            try:
                saved = json.loads(state_path.read_text(encoding="utf-8"))
                if saved.get("kill_switch_active"):
                    self.kill_switch_active = True
                    self.enforce_enabled = False
                for aid, raw_pa in saved.get("pending_approvals", {}).items():
                    self.pending_approvals[aid] = PendingApproval(**raw_pa)
                for cid in saved.get("seen_command_ids", []):
                    self._record_command_id(str(cid))
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                # Corrupt persisted state fails safe by engaging kill switch until rollback
                self.kill_switch_active = True
                self.enforce_enabled = False

    def _record_command_id(self, cid: str) -> None:
        if len(self._seen_command_fifo) >= _MAX_SEEN_COMMANDS:
            evicted = self._seen_command_fifo.popleft()
            self._seen_command_ids.discard(evicted)
        self._seen_command_fifo.append(cid)
        self._seen_command_ids.add(cid)

    def _audit(self, event_type: str, actor: str, summary: dict[str, Any]) -> None:
        if self.audit_log is not None:
            self.audit_log.append(
                tenant=self.tenant,
                event_type=event_type,
                actor=actor,
                payload_summary=summary,
            )

    def _persist_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "enforce_enabled": self.enforce_enabled,
            "kill_switch_active": self.kill_switch_active,
            "driver": self.driver.name,
            "active_rules": {k: asdict(v) for k, v in self.active_rules.items()},
            "pending_approvals": {k: asdict(v) for k, v in self.pending_approvals.items()},
            "seen_command_ids": list(self._seen_command_fifo),
        }
        tmp = self.state_path.with_name(f".{self.state_path.name}.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def recover_or_rollback(self, *, actor: str = "startup-recovery") -> int:
        """Startup crash recovery: flush leftover FogGuard netfilter rules cleanly."""
        with self._lock:
            recovered = 0
            if self.state_path is not None and self.state_path.exists():
                try:
                    data = json.loads(self.state_path.read_text(encoding="utf-8"))
                    recovered = len(data.get("active_rules", {}))
                except (OSError, json.JSONDecodeError):
                    recovered = -1
            self.driver.flush_all()
            self.active_rules.clear()
            self._persist_state()
            self._audit(
                "enforcement.startup_rollback",
                actor,
                {"cleared_orphan_rules": recovered, "driver": self.driver.name},
            )
            return recovered

    def prune_expired(self, *, now_epoch: float | None = None) -> list[str]:
        """Remove any active rules and stale pending approvals whose TTL has elapsed."""
        with self._lock:
            now = time.time() if now_epoch is None else now_epoch
            expired = [k for k, r in self.active_rules.items() if r.expires_at_epoch <= now]
            for target in expired:
                self.driver.remove_block(target)
                del self.active_rules[target]
                self._audit("enforcement.ttl_expired", "ttl-reaper", {"target_cidr": target})
            stale_approvals = False
            for item in self.pending_approvals.values():
                if (
                    item.status == "pending"
                    and item.created_at_epoch > 0.0
                    and (now - item.created_at_epoch) > float(self.approval_max_age_seconds)
                ):
                    item.status = "expired"
                    stale_approvals = True
            if expired or stale_approvals:
                self._persist_state()
            return expired

    def kill_switch(
        self, *, actor: str = "operator", reason: str = "manual kill switch"
    ) -> list[list[str]]:
        """Immediately halt active enforcement and flush every rule in FogGuard's table."""
        with self._lock:
            self.kill_switch_active = True
            self.enforce_enabled = False
            cmds = self.driver.flush_all()
            cleared = len(self.active_rules)
            self.active_rules.clear()
            self._persist_state()
            self._audit(
                "enforcement.kill_switch",
                actor,
                {"reason": reason, "flushed_rules": cleared},
            )
            return cmds

    def _verify_and_consume_command(
        self,
        *,
        signed_command: SignedEnforcementCommand | None,
        target_cidr: str,
        expected_action: str,
        requested_ttl: int,
        now_epoch: float,
    ) -> tuple[bool, int, str]:
        if not self.require_signed_commands:
            return True, requested_ttl, "ok"
        if signed_command is None or self.trusted_pub_key_path is None:
            return False, requested_ttl, "Missing Ed25519 signed enforcement command or trusted key"
        if signed_command.command_id in self._seen_command_ids:
            return False, requested_ttl, f"Replay command_id {signed_command.command_id} rejected"
        ok_sig, msg_sig = verify_enforcement_command(
            signed_command,
            trusted_pub_key_path=self.trusted_pub_key_path,
            now_epoch=now_epoch,
        )
        if not ok_sig:
            return False, requested_ttl, msg_sig
        if signed_command.target_cidr != target_cidr:
            return (
                False,
                requested_ttl,
                f"Signed target mismatch: {signed_command.target_cidr} != {target_cidr}",
            )
        if signed_command.action != expected_action:
            return (
                False,
                requested_ttl,
                f"Signed action mismatch: {signed_command.action} != {expected_action}",
            )
        eff_ttl = min(int(requested_ttl), int(signed_command.ttl_seconds))
        self._record_command_id(signed_command.command_id)
        self._persist_state()
        return True, eff_ttl, "ok"

    def apply(
        self,
        event: dict[str, Any],
        *,
        signed_command: SignedEnforcementCommand | None = None,
        now_epoch: float | None = None,
        actor: str = "fogguard-enforcer",
    ) -> EnforcementResult:
        """Evaluate scored event and apply guarded TTL-bounded enforcement if permitted."""
        with self._lock:
            now = time.time() if now_epoch is None else now_epoch
            self.prune_expired(now_epoch=now)

            outcome: PolicyOutcome = self.engine.evaluate(
                event, enforce_flag=(self.enforce_enabled and not self.kill_switch_active)
            )
            target = outcome.target_ip

            if outcome.allowlisted:
                return EnforcementResult(
                    target_cidr=target,
                    status="allowlist_protected",
                    action="allow",
                    active_rule_count=len(self.active_rules),
                    reason=outcome.reason,
                )

            if (
                self.kill_switch_active
                or not self.enforce_enabled
                or self.policy.default_mode != "enforce"
            ):
                self._audit(
                    "enforcement.observe",
                    actor,
                    {"target_cidr": target, "recommended": outcome.recommended_action},
                )
                return EnforcementResult(
                    target_cidr=target,
                    status="kill_switch" if self.kill_switch_active else "observe",
                    action="observe",
                    active_rule_count=len(self.active_rules),
                    reason=outcome.reason,
                )

            if outcome.recommended_action in {"allow", "observe_alert"}:
                return EnforcementResult(
                    target_cidr=target,
                    status="observe",
                    action="observe",
                    active_rule_count=len(self.active_rules),
                    reason=outcome.reason,
                )

            if outcome.requires_approval:
                aid = uuid.uuid4().hex[:12]
                self.pending_approvals[aid] = PendingApproval(
                    action_id=aid,
                    target_cidr=target,
                    action=outcome.recommended_action,
                    ttl_seconds=outcome.ttl_seconds,
                    risk_score=outcome.risk_score,
                    reason=outcome.reason,
                    created_at=datetime.now(UTC).isoformat(),
                    created_at_epoch=now,
                )
                self._persist_state()
                self._audit(
                    "enforcement.queued_approval",
                    actor,
                    {
                        "action_id": aid,
                        "target_cidr": target,
                        "action": outcome.recommended_action,
                    },
                )
                return EnforcementResult(
                    target_cidr=target,
                    status="queued_approval",
                    action="observe",
                    active_rule_count=len(self.active_rules),
                    action_id=aid,
                    reason=f"Action queued for operator approval (id={aid})",
                )

            ok_cmd, eff_ttl, msg_cmd = self._verify_and_consume_command(
                signed_command=signed_command,
                target_cidr=target,
                expected_action=outcome.recommended_action,
                requested_ttl=outcome.ttl_seconds,
                now_epoch=now,
            )
            if not ok_cmd:
                return EnforcementResult(
                    target_cidr=target,
                    status="denied",
                    action="observe",
                    active_rule_count=len(self.active_rules),
                    reason=f"Signed command verification failed: {msg_cmd}",
                )

            return self._commit_driver_rule(
                target_cidr=target,
                action=outcome.recommended_action,
                ttl_seconds=eff_ttl,
                reason=outcome.reason,
                now_epoch=now,
                actor=actor,
            )

    def approve_pending(
        self,
        action_id: str,
        *,
        signed_command: SignedEnforcementCommand | None = None,
        actor: str = "secops-operator",
        now_epoch: float | None = None,
    ) -> EnforcementResult:
        """Approve and apply a queued enforcement candidate strictly honoring all safety gates."""
        with self._lock:
            now = time.time() if now_epoch is None else now_epoch
            self.prune_expired(now_epoch=now)

            if action_id not in self.pending_approvals:
                raise KeyError(f"Unknown approval action_id '{action_id}'")
            item = self.pending_approvals[action_id]
            if item.status != "pending":
                raise ValueError(
                    f"Action '{action_id}' has status={item.status} (expected pending)"
                )
            if (
                self.kill_switch_active
                or not self.enforce_enabled
                or self.policy.default_mode != "enforce"
            ):
                raise PermissionError(
                    "Cannot apply approval while kill switch is active or policy is observe-only"
                )

            allowlisted, cidr = is_ip_allowlisted(item.target_cidr, self.policy.allowlist)
            if allowlisted:
                item.status = "rejected"
                self._persist_state()
                return EnforcementResult(
                    target_cidr=item.target_cidr,
                    status="allowlist_protected",
                    action="allow",
                    active_rule_count=len(self.active_rules),
                    action_id=action_id,
                    reason=f"Allowlist CIDR {cidr} overrides pending approval",
                )

            ok_cmd, eff_ttl, msg_cmd = self._verify_and_consume_command(
                signed_command=signed_command,
                target_cidr=item.target_cidr,
                expected_action=item.action,
                requested_ttl=item.ttl_seconds,
                now_epoch=now,
            )
            if not ok_cmd:
                return EnforcementResult(
                    target_cidr=item.target_cidr,
                    status="denied",
                    action="observe",
                    active_rule_count=len(self.active_rules),
                    action_id=action_id,
                    reason=f"Signed command verification failed: {msg_cmd}",
                )

            res = self._commit_driver_rule(
                target_cidr=item.target_cidr,
                action=item.action,
                ttl_seconds=eff_ttl,
                reason=f"Approved by {actor}: {item.reason}",
                now_epoch=now,
                actor=actor,
                action_id=action_id,
            )
            if res.status == "enforced":
                item.status = "approved"
                self._persist_state()
            return res

    def _commit_driver_rule(
        self,
        *,
        target_cidr: str,
        action: str,
        ttl_seconds: int,
        reason: str,
        now_epoch: float,
        actor: str,
        action_id: str | None = None,
    ) -> EnforcementResult:
        g = self.policy.guardrails
        while self._recent_action_epochs and (now_epoch - self._recent_action_epochs[0]) > 60.0:
            self._recent_action_epochs.popleft()

        if len(self._recent_action_epochs) >= g.max_actions_per_minute:
            return EnforcementResult(
                target_cidr=target_cidr,
                status="blast_radius_capped",
                action="observe",
                active_rule_count=len(self.active_rules),
                action_id=action_id,
                reason=f"Per-minute rate cap reached ({g.max_actions_per_minute}/min)",
            )
        if (
            target_cidr not in self.active_rules
            and len(self.active_rules) >= g.max_total_active_blocks
        ):
            return EnforcementResult(
                target_cidr=target_cidr,
                status="blast_radius_capped",
                action="observe",
                active_rule_count=len(self.active_rules),
                action_id=action_id,
                reason=f"Total active block cap reached ({g.max_total_active_blocks})",
            )

        # Apply netfilter rule before committing to active_rules so failed driver leaves state clean
        cmds = self.driver.apply_block(target_cidr, ttl_seconds=ttl_seconds, action=action)
        self.active_rules[target_cidr] = ActiveRule(
            target_cidr=target_cidr,
            action=action,
            expires_at_epoch=now_epoch + float(ttl_seconds),
            created_at=datetime.now(UTC).isoformat(),
            reason=reason,
        )
        self._persist_state()
        self._recent_action_epochs.append(now_epoch)
        self._audit(
            "enforcement.applied",
            actor,
            {"target_cidr": target_cidr, "action": action, "ttl_seconds": ttl_seconds},
        )
        return EnforcementResult(
            target_cidr=target_cidr,
            status="enforced",
            action=action,
            active_rule_count=len(self.active_rules),
            commands=cmds,
            action_id=action_id,
            reason=reason,
        )

    def status_snapshot(self, *, now_epoch: float | None = None) -> dict[str, Any]:
        with self._lock:
            self.prune_expired(now_epoch=now_epoch)
            return {
                "profile": self.policy.profile,
                "default_mode": self.policy.default_mode,
                "enforce_enabled": self.enforce_enabled,
                "kill_switch_active": self.kill_switch_active,
                "driver": self.driver.name,
                "active_rules_count": len(self.active_rules),
                "pending_approvals_count": sum(
                    1 for p in self.pending_approvals.values() if p.status == "pending"
                ),
                "active_targets": sorted(self.active_rules.keys()),
            }

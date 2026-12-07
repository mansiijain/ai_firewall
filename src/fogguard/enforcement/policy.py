"""Declarative YAML policy engine (`fogguard-policy/v1`) and OPA/Rego bridge."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PolicyProfile = Literal["observe-only", "balanced", "strict"]
EnforcementMode = Literal["observe", "enforce"]

_MAX_POLICY_YAML_BYTES = 1_048_576
_SAFE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_IPV4_MAPPED_PREFIX = ipaddress.IPv6Network("::ffff:0:0/96")


class _StrictSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader rejecting duplicate mapping keys."""


def _construct_mapping_no_dups(loader: _StrictSafeLoader, node: yaml.MappingNode) -> dict[str, Any]:
    seen: set[str] = set()
    out: dict[str, Any] = {}
    for key_node, val_node in node.value:
        key = str(loader.construct_object(key_node, deep=True))
        if key in seen:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate mapping key: {key!r}",
                key_node.start_mark,
            )
        seen.add(key)
        out[key] = loader.construct_object(val_node, deep=True)
    return out


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_no_dups
)


class ThresholdConfig(BaseModel):
    """Detection confidence & score thresholds driving firewall policy decisions."""

    model_config = ConfigDict(extra="forbid")

    alert_attack_prob: float = Field(default=0.50, ge=0.0, le=1.0)
    rate_limit_attack_prob: float = Field(default=0.70, ge=0.0, le=1.0)
    block_attack_prob: float = Field(default=0.88, ge=0.0, le=1.0)
    min_confidence: float = Field(default=0.60, ge=0.0, le=1.0)
    require_signed_model: bool = True

    @field_validator(
        "alert_attack_prob", "rate_limit_attack_prob", "block_attack_prob", "min_confidence"
    )
    @classmethod
    def _finite_prob(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Probability threshold must be finite")
        return float(v)

    @model_validator(mode="after")
    def _monotonic_thresholds(self) -> ThresholdConfig:
        if not (self.alert_attack_prob <= self.rate_limit_attack_prob <= self.block_attack_prob):
            raise ValueError(
                "Thresholds must satisfy alert <= rate_limit <= block attack probability"
            )
        return self


class GuardrailConfig(BaseModel):
    """Blast-radius, TTL, and approval-gate safety controls."""

    model_config = ConfigDict(extra="forbid")

    max_actions_per_minute: int = Field(default=20, ge=1, le=5000)
    max_total_active_blocks: int = Field(default=200, ge=1, le=10000)
    default_ttl_seconds: int = Field(default=300, ge=5, le=86400)
    require_approval_for_cidr: bool = True
    require_approval_for_block: bool = True
    kill_switch_enabled: bool = False


class PolicyMetadata(BaseModel):
    """Policy bundle identifying metadata."""

    model_config = ConfigDict(extra="forbid")

    name: str
    version: str = "1.0.0"
    description: str = ""
    owner: str = "secops"

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        if not _SAFE_SLUG_RE.fullmatch(v) or ".." in v or "/" in v or "\\" in v:
            raise ValueError(f"Unsafe policy metadata.name: {v!r}")
        return v


class PolicyBundle(BaseModel):
    """Top-level fogguard-policy/v1 schema."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    api_version: Literal["fogguard-policy/v1"] = Field(alias="apiVersion")
    kind: Literal["PolicyBundle"]
    metadata: PolicyMetadata
    profile: PolicyProfile = "observe-only"
    default_mode: EnforcementMode = "observe"
    allowlist: list[str] = Field(default_factory=lambda: ["127.0.0.1/32", "::1/128", "10.0.0.1/32"])
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    guardrails: GuardrailConfig = Field(default_factory=GuardrailConfig)

    @field_validator("allowlist")
    @classmethod
    def _validate_cidrs(cls, cidrs: list[str]) -> list[str]:
        normalized: list[str] = []
        for raw in cidrs:
            net = ipaddress.ip_network(raw.strip(), strict=False)
            normalized.append(str(net))
        return normalized


@dataclass(frozen=True)
class PolicyOutcome:
    """Explainable decision emitted by PolicyEngine for a scored flow."""

    target_ip: str
    recommended_action: str  # allow | observe_alert | rate_limit | block
    effective_action: str  # allow | observe | rate_limit | block
    risk_score: float
    allowlisted: bool
    requires_approval: bool
    ttl_seconds: int
    reason: str
    explanation: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_policy_bundle(path: Path | str) -> PolicyBundle:
    """Safely parse and validate a fogguard-policy/v1 YAML bundle."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if len(text.encode("utf-8")) > _MAX_POLICY_YAML_BYTES:
        raise ValueError(f"Policy YAML {p} exceeds {_MAX_POLICY_YAML_BYTES} byte limit")
    loader = _StrictSafeLoader(text)
    try:
        raw = loader.get_single_data()
    finally:
        loader.dispose()
    if not isinstance(raw, dict):
        raise ValueError(f"Policy YAML {p} must decode to a mapping")
    return PolicyBundle.model_validate(raw)


def _expand_network_views(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Return network plus mapped IPv4 view for ::ffff:0:0/96 prefixes."""
    views: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [net]
    if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED_PREFIX):
        # Convert ::ffff:<v4_prefix>/<len>=96..128 safely to equivalent IPv4 CIDR
        v4_prefix_len = net.prefixlen - 96
        start_v4 = ipaddress.IPv4Address(int(net.network_address) & 0xFFFF_FFFF)
        v4_net = ipaddress.IPv4Network((start_v4, v4_prefix_len), strict=False)
        views.append(v4_net)
    elif isinstance(net, ipaddress.IPv6Network) and _IPV4_MAPPED_PREFIX.subnet_of(net):
        views.append(ipaddress.IPv4Network("0.0.0.0/0"))
    return views


def _networks_overlap(
    a: ipaddress.IPv4Network | ipaddress.IPv6Network,
    b: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    for va in _expand_network_views(a):
        for vb in _expand_network_views(b):
            if va.version == vb.version and (va.subnet_of(vb) or vb.subnet_of(va)):  # type: ignore[arg-type]
                return True
    return False


def is_ip_allowlisted(target: str, allowlist: list[str]) -> tuple[bool, str | None]:
    """Check whether an IP or CIDR overlaps any protected allowlist network (handles ::ffff:)."""
    clean = target.strip()
    target_net = ipaddress.ip_network(clean, strict=False)
    for cidr in allowlist:
        allowed_net = ipaddress.ip_network(cidr, strict=False)
        if _networks_overlap(target_net, allowed_net):
            return True, cidr
    return False, None


class PolicyEngine:
    """Evaluates scored IDS predictions against a PolicyBundle."""

    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle

    def evaluate(
        self,
        event: dict[str, Any],
        *,
        enforce_flag: bool = False,
    ) -> PolicyOutcome:
        raw_ip = str(event.get("src_ip", event.get("target_ip", ""))).strip()
        if not raw_ip:
            raise ValueError("Scored event lacks `src_ip` / `target_ip`")
        target_net = ipaddress.ip_network(raw_ip, strict=False)
        # Canonicalize ::ffff:w.x.y.z/128 directly to IPv4 representation where mapped
        views = _expand_network_views(target_net)
        norm_ip = str(views[-1])
        prob = float(event.get("attack_prob", 0.0))
        conf = float(event.get("confidence", prob))
        drift_psi = float(event.get("window_drift_psi", 0.0))
        signed_ok = bool(event.get("model_signed", True))

        if (
            not math.isfinite(prob)
            or not math.isfinite(conf)
            or not math.isfinite(drift_psi)
            or drift_psi < 0.0
        ):
            raise ValueError("Invalid non-finite or negative metric in scored event")

        allowlisted, matched_cidr = is_ip_allowlisted(raw_ip, self.bundle.allowlist)
        risk = round(min(1.0, max(0.0, 0.7 * prob + 0.2 * conf + 0.1 * min(1.0, drift_psi))), 4)

        if allowlisted:
            return PolicyOutcome(
                target_ip=norm_ip,
                recommended_action="allow",
                effective_action="allow",
                risk_score=risk,
                allowlisted=True,
                requires_approval=False,
                ttl_seconds=0,
                reason=f"Protected by allowlist CIDR {matched_cidr}",
                explanation={"matched_allowlist": matched_cidr, "attack_prob": prob},
            )

        t = self.bundle.thresholds
        g = self.bundle.guardrails

        if g.kill_switch_enabled:
            return PolicyOutcome(
                target_ip=norm_ip,
                recommended_action="observe_alert" if prob >= t.alert_attack_prob else "allow",
                effective_action="observe",
                risk_score=risk,
                allowlisted=False,
                requires_approval=False,
                ttl_seconds=0,
                reason="Kill switch enabled: active mutations suspended (observe only)",
                explanation={"kill_switch": True, "attack_prob": prob},
            )

        if t.require_signed_model and not signed_ok:
            return PolicyOutcome(
                target_ip=norm_ip,
                recommended_action="observe_alert",
                effective_action="observe",
                risk_score=risk,
                allowlisted=False,
                requires_approval=False,
                ttl_seconds=0,
                reason="Unsigned model inference denied active enforcement authority",
                explanation={"model_signed": False},
            )

        eff_net = views[-1]
        max_host_prefix = 32 if eff_net.version == 4 else 128
        is_cidr = eff_net.prefixlen < max_host_prefix
        rec = "allow"
        if prob >= t.block_attack_prob and conf >= t.min_confidence:
            rec = "block"
        elif prob >= t.rate_limit_attack_prob and conf >= t.min_confidence:
            rec = "rate_limit"
        elif prob >= t.alert_attack_prob:
            rec = "observe_alert"

        can_enforce = enforce_flag and self.bundle.default_mode == "enforce"
        needs_approval = (rec == "block" and g.require_approval_for_block) or (
            is_cidr and rec in {"block", "rate_limit"} and g.require_approval_for_cidr
        )

        if rec in {"allow", "observe_alert"} or not can_enforce:
            eff = "allow" if rec == "allow" else "observe"
        elif needs_approval:
            eff = "observe"
        else:
            eff = rec

        return PolicyOutcome(
            target_ip=norm_ip,
            recommended_action=rec,
            effective_action=eff,
            risk_score=risk,
            allowlisted=False,
            requires_approval=needs_approval and rec in {"block", "rate_limit"},
            ttl_seconds=g.default_ttl_seconds if rec in {"block", "rate_limit"} else 0,
            reason=(
                f"profile={self.bundle.profile} rec={rec} eff={eff} "
                f"(prob={prob:.3f}, conf={conf:.3f}, enforce_flag={enforce_flag})"
            ),
            explanation={
                "profile": self.bundle.profile,
                "default_mode": self.bundle.default_mode,
                "attack_prob": prob,
                "confidence": conf,
                "predicted_class": event.get("predicted_class"),
                "drift_psi": drift_psi,
            },
        )


def export_rego(bundle: PolicyBundle) -> str:
    """Generate matching Open Policy Agent (OPA) Rego rules using net.cidr_intersects."""
    allow_set = ", ".join(f'"{c}"' for c in bundle.allowlist)
    return f"""package fogguard.policy

import rego.v1

default action := "observe"
default allowlisted := false

allowlist := {{{allow_set}}}

allowlisted if {{
    some cidr in allowlist
    net.cidr_intersects(cidr, input.target_ip)
}}

action := "allow" if {{
    allowlisted
}}

action := "block" if {{
    not allowlisted
    not {str(bundle.guardrails.kill_switch_enabled).lower()}
    "{bundle.default_mode}" == "enforce"
    input.enforce_flag == true
    input.attack_prob >= {bundle.thresholds.block_attack_prob}
    input.confidence >= {bundle.thresholds.min_confidence}
}}

action := "rate_limit" if {{
    not allowlisted
    not {str(bundle.guardrails.kill_switch_enabled).lower()}
    "{bundle.default_mode}" == "enforce"
    input.enforce_flag == true
    input.attack_prob >= {bundle.thresholds.rate_limit_attack_prob}
    input.attack_prob < {bundle.thresholds.block_attack_prob}
    input.confidence >= {bundle.thresholds.min_confidence}
}}
"""

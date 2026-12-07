"""Packet-filter drivers (NoopVirtual, Nftables, Iptables) strictly scoped to FogGuard."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Protocol

_TRUSTED_SYSTEM_PATH = "/usr/sbin:/sbin:/usr/bin:/bin"
_SAFE_NFT_IDENT_RE = re.compile(r"\Afogguard_[a-z0-9_]{1,23}\Z")
_SAFE_IPT_CHAIN_RE = re.compile(r"\AFOGGUARD_[A-Z0-9_]{1,23}\Z")


def _validate_target_network(
    target_cidr: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(target_cidr.strip(), strict=False)


def _validate_ttl(ttl_seconds: int) -> int:
    ttl = int(ttl_seconds)
    if ttl < 1 or ttl > 86400:
        raise ValueError(f"ttl_seconds must be within 1..86400, got {ttl_seconds!r}")
    return ttl


def _validate_nft_ident(name: str) -> str:
    if not _SAFE_NFT_IDENT_RE.fullmatch(name):
        raise ValueError(f"nftables identifier must match fogguard_* prefix: {name!r}")
    return name


def _validate_ipt_chain(name: str) -> str:
    if not _SAFE_IPT_CHAIN_RE.fullmatch(name):
        raise ValueError(f"iptables chain must match FOGGUARD_* prefix: {name!r}")
    return name


def _run_trusted_commands(cmds: list[list[str]], *, execute: bool) -> None:
    if not execute:
        return
    for argv in cmds:
        binary = argv[0]
        if binary not in {"nft", "iptables", "ip6tables"}:
            raise ValueError(f"Disallowed firewall binary: {binary!r}")
        exe = shutil.which(binary, path=_TRUSTED_SYSTEM_PATH)
        if exe is None:
            raise FileNotFoundError(
                f"Trusted netfilter binary '{binary}' not found in {_TRUSTED_SYSTEM_PATH}"
            )
        # Chain/table creation uses check=False gracefully if chain already exists;
        # all rule additions/deletions/flushes strictly require check=True.
        allow_already_exists = len(argv) >= 3 and argv[1] == "-N"
        subprocess.run(  # noqa: S603
            [exe, *argv[1:]],
            check=not allow_already_exists,
            shell=False,
            capture_output=True,
            text=True,
        )


class EnforcementDriver(Protocol):
    """Driver abstraction isolating firewall table setup/mutation/rollback."""

    name: str

    def apply_block(
        self, target_cidr: str, *, ttl_seconds: int, action: str
    ) -> list[list[str]]: ...

    def remove_block(self, target_cidr: str) -> list[list[str]]: ...

    def flush_all(self) -> list[list[str]]: ...

    def active_targets(self) -> set[str]: ...


@dataclass
class NoopVirtualDriver:
    """Safe cross-platform virtual netfilter driver for laptop/CI testing & observe mode."""

    name: str = "virtual"
    _rules: dict[str, str] = field(default_factory=dict)
    command_log: list[list[str]] = field(default_factory=list)

    def apply_block(self, target_cidr: str, *, ttl_seconds: int, action: str) -> list[list[str]]:
        safe = str(_validate_target_network(target_cidr))
        ttl = _validate_ttl(ttl_seconds)
        self._rules[safe] = action
        cmds = [["virtual-fw", "add", safe, f"action={action}", f"ttl={ttl}s"]]
        self.command_log.extend(cmds)
        return cmds

    def remove_block(self, target_cidr: str) -> list[list[str]]:
        safe = str(_validate_target_network(target_cidr))
        self._rules.pop(safe, None)
        cmds = [["virtual-fw", "del", safe]]
        self.command_log.extend(cmds)
        return cmds

    def flush_all(self) -> list[list[str]]:
        self._rules.clear()
        cmds = [["virtual-fw", "flush", "fogguard_guard"]]
        self.command_log.extend(cmds)
        return cmds

    def active_targets(self) -> set[str]:
        return set(self._rules.keys())


@dataclass
class NftablesDriver:
    """Dedicated `inet fogguard_*` nftables driver supporting IPv4 + IPv6 sets & timeouts."""

    table_name: str = "fogguard_guard"
    set_v4: str = "fogguard_v4"
    set_v6: str = "fogguard_v6"
    execute: bool = False
    name: str = "nftables"
    _tracked: set[str] = field(default_factory=set)
    _initialized_sets: set[str] = field(default_factory=set)
    rendered_commands: list[list[str]] = field(default_factory=list)

    def _run(self, cmds: list[list[str]]) -> None:
        _validate_nft_ident(self.table_name)
        _validate_nft_ident(self.set_v4)
        _validate_nft_ident(self.set_v6)
        self.rendered_commands.extend(cmds)
        _run_trusted_commands(cmds, execute=self.execute)

    def apply_block(self, target_cidr: str, *, ttl_seconds: int, action: str) -> list[list[str]]:
        net = _validate_target_network(target_cidr)
        ttl = _validate_ttl(ttl_seconds)
        safe = str(net)
        is_v6 = net.version == 6
        set_name = self.set_v6 if is_v6 else self.set_v4
        addr_type = "ipv6_addr" if is_v6 else "ipv4_addr"
        saddr_kw = "ip6" if is_v6 else "ip"
        elem = safe.split("/")[0] if safe.endswith(("/32", "/128")) else safe

        cmds: list[list[str]] = []
        if set_name not in self._initialized_sets:
            cmds.extend(
                [
                    ["nft", "add", "table", "inet", self.table_name],
                    [
                        "nft",
                        "add",
                        "set",
                        "inet",
                        self.table_name,
                        set_name,
                        f"{{ type {addr_type}; flags timeout,interval; }}",
                    ],
                    [
                        "nft",
                        "add",
                        "chain",
                        "inet",
                        self.table_name,
                        "input",
                        "{ type filter hook input priority 0; policy accept; }",
                    ],
                    [
                        "nft",
                        "add",
                        "rule",
                        "inet",
                        self.table_name,
                        "input",
                        f"{saddr_kw} saddr @{set_name} drop",
                    ],
                ]
            )
            self._initialized_sets.add(set_name)
        cmds.append(
            [
                "nft",
                "add",
                "element",
                "inet",
                self.table_name,
                set_name,
                f"{{ {elem} timeout {ttl}s }}",
            ]
        )
        self._run(cmds)
        self._tracked.add(safe)
        return cmds

    def remove_block(self, target_cidr: str) -> list[list[str]]:
        net = _validate_target_network(target_cidr)
        safe = str(net)
        set_name = self.set_v6 if net.version == 6 else self.set_v4
        elem = safe.split("/")[0] if safe.endswith(("/32", "/128")) else safe
        cmds = [
            [
                "nft",
                "delete",
                "element",
                "inet",
                self.table_name,
                set_name,
                f"{{ {elem} }}",
            ]
        ]
        self._run(cmds)
        self._tracked.discard(safe)
        return cmds

    def flush_all(self) -> list[list[str]]:
        cmds = [["nft", "flush", "table", "inet", self.table_name]]
        self._run(cmds)
        self._tracked.clear()
        return cmds

    def active_targets(self) -> set[str]:
        return set(self._tracked)


@dataclass
class IptablesDriver:
    """Dedicated `FOGGUARD_*` iptables/ip6tables fallback driver with exact-rule cleanup."""

    chain_name: str = "FOGGUARD_GUARD"
    execute: bool = False
    name: str = "iptables"
    _rule_specs: dict[str, tuple[str, list[str]]] = field(default_factory=dict)
    rendered_commands: list[list[str]] = field(default_factory=list)

    def _run(self, cmds: list[list[str]]) -> None:
        _validate_ipt_chain(self.chain_name)
        self.rendered_commands.extend(cmds)
        _run_trusted_commands(cmds, execute=self.execute)

    def apply_block(self, target_cidr: str, *, ttl_seconds: int, action: str) -> list[list[str]]:
        net = _validate_target_network(target_cidr)
        ttl = _validate_ttl(ttl_seconds)
        safe = str(net)
        binary = "ip6tables" if net.version == 6 else "iptables"
        verb = "DROP" if action == "block" else "REJECT"
        rule_args = [
            "-s",
            safe,
            "-m",
            "comment",
            "--comment",
            f"fogguard:ttl={ttl}",
            "-j",
            verb,
        ]
        cmds = [
            [binary, "-N", self.chain_name],
            [binary, "-A", self.chain_name, *rule_args],
        ]
        self._run(cmds)
        self._rule_specs[safe] = (binary, rule_args)
        return cmds

    def remove_block(self, target_cidr: str) -> list[list[str]]:
        net = _validate_target_network(target_cidr)
        safe = str(net)
        spec = self._rule_specs.get(safe)
        if spec is None:
            binary = "ip6tables" if net.version == 6 else "iptables"
            rule_args = ["-s", safe, "-j", "DROP"]
        else:
            binary, rule_args = spec
        cmds = [[binary, "-D", self.chain_name, *rule_args]]
        self._run(cmds)
        self._rule_specs.pop(safe, None)
        return cmds

    def flush_all(self) -> list[list[str]]:
        cmds = [
            ["iptables", "-F", self.chain_name],
            ["ip6tables", "-F", self.chain_name],
        ]
        self._run(cmds)
        self._rule_specs.clear()
        return cmds

    def active_targets(self) -> set[str]:
        return set(self._rule_specs.keys())

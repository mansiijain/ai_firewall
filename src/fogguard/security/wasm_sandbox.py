"""Wasmtime WebAssembly sandbox with zero host I/O, fuel metering, and tight caps."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any

import wasmtime

# Pure WASM kernel compiled from WAT:
# export decide_action(prob_bp: i32, block_thresh_bp: i32, alert_thresh_bp: i32) -> i32
_POLICY_DECISION_WAT = """
(module
  (memory (export "memory") 1)
  (func (export "decide_action") (param $prob i32) (param $blk i32) (param $alrt i32) (result i32)
    (if (result i32) (i32.ge_s (local.get $prob) (local.get $blk))
      (then (i32.const 2))
      (else
        (if (result i32) (i32.ge_s (local.get $prob) (local.get $alrt))
          (then (i32.const 1))
          (else (i32.const 0))
        )
      )
    )
  )
)
"""


class WasmSandboxTrapError(RuntimeError):
    """Raised when sandboxed WASM traps (out of fuel, memory/table cap, or disallowed import)."""


@dataclass(frozen=True)
class WasmExecResult:
    """Result of bounded WebAssembly sandbox invocation."""

    value: Any
    fuel_consumed: int
    wasm_sha256: str


def run_wasm_module_bytes(
    wasm_or_wat: bytes | str,
    export_name: str,
    *args: int,
    fuel_limit: int = 10_000,
    memory_limit_bytes: int = 1_048_576,
) -> WasmExecResult:
    """Execute a pure WebAssembly module with zero WASI host imports and resource limits."""
    try:
        wasm_bytes = (
            bytes(wasmtime.wat2wasm(wasm_or_wat))
            if isinstance(wasm_or_wat, str)
            else bytes(wasm_or_wat)
        )
        digest = hashlib.sha256(wasm_bytes).hexdigest()

        cfg = wasmtime.Config()
        cfg.consume_fuel = True
        engine = wasmtime.Engine(cfg)
        store = wasmtime.Store(engine)
        store.set_fuel(fuel_limit)
        store.set_limits(
            memory_size=memory_limit_bytes,
            table_elements=128,
            instances=4,
            tables=2,
            memories=1,
        )

        module = wasmtime.Module(engine, wasm_bytes)
        if module.imports:
            raise WasmSandboxTrapError(
                f"Disallowed host imports in WASM module: {[i.name for i in module.imports]}"
            )
        instance = wasmtime.Instance(store, module, [])
        fn = instance.exports(store).get(export_name)
        if not isinstance(fn, wasmtime.Func):
            raise WasmSandboxTrapError(f"WASM export '{export_name}' not found or not callable")
        val = fn(store, *args)
        remaining = store.get_fuel()
        return WasmExecResult(
            value=val,
            fuel_consumed=int(fuel_limit - remaining),
            wasm_sha256=digest,
        )
    except (wasmtime.WasmtimeError, wasmtime.Trap) as exc:
        raise WasmSandboxTrapError(f"WASM execution trapped cleanly: {exc}") from exc


def run_wasm_policy_kernel(
    *,
    attack_prob: float,
    block_threshold: float = 0.85,
    alert_threshold: float = 0.70,
    fuel_limit: int = 10_000,
) -> dict[str, Any]:
    """Evaluate finite decision thresholds strictly inside an isolated wasmtime WASM sandbox."""
    for name, val in (
        ("attack_prob", attack_prob),
        ("block_threshold", block_threshold),
        ("alert_threshold", alert_threshold),
    ):
        if not math.isfinite(val):
            raise ValueError(f"{name} must be finite, got {val!r}")

    prob_bp = int(round(max(0.0, min(1.0, attack_prob)) * 10_000))
    blk_bp = int(round(max(0.0, min(1.0, block_threshold)) * 10_000))
    alrt_bp = int(round(max(0.0, min(1.0, alert_threshold)) * 10_000))

    res = run_wasm_module_bytes(
        _POLICY_DECISION_WAT, "decide_action", prob_bp, blk_bp, alrt_bp, fuel_limit=fuel_limit
    )
    code = int(res.value)
    label = "block_candidate" if code == 2 else "observe_alert" if code == 1 else "allow"
    return {
        "code": code,
        "recommended_action": label,
        "sandbox": "wasmtime",
        "fuel_consumed": res.fuel_consumed,
        "wasm_sha256": res.wasm_sha256,
    }

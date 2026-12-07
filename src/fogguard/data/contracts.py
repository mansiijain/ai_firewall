"""Versioned feature contracts and validation rules for FogGuard IDS profiles."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pandas as pd
import yaml
from pydantic import BaseModel, Field


def _default_contracts_dir() -> Path:
    env_dir = os.environ.get("FOGGUARD_CONTRACTS_DIR")
    if env_dir:
        return Path(env_dir)
    candidates = [
        Path(__file__).resolve().parents[3] / "configs" / "contracts",
        Path(__file__).resolve().parents[1] / "configs" / "contracts",
        Path.cwd() / "configs" / "contracts",
        Path("/app/configs/contracts"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


CONTRACTS_DIR = _default_contracts_dir()


class FeatureSpec(BaseModel):
    """Single feature specification inside a versioned feature contract."""

    name: str
    aliases: list[str] = Field(default_factory=list)
    dtype: Literal["float64", "int64", "string"] = "float64"
    unit: str = "unitless"
    min_value: float | None = None
    max_value: float | None = None
    extraction_rule: str = ""
    deployable: bool = True
    leakage_risk: Literal["none", "low", "high", "identifier"] = "none"
    paper_dropped: bool = False


class ValidationReport(BaseModel):
    """Result of validating a DataFrame or batch against a FeatureContract."""

    profile: str
    version: str
    contract_digest: str
    valid: bool
    row_count: int
    missing_columns: list[str] = Field(default_factory=list)
    extra_columns: list[str] = Field(default_factory=list)
    nan_counts: dict[str, int] = Field(default_factory=dict)
    inf_counts: dict[str, int] = Field(default_factory=dict)
    out_of_range_counts: dict[str, int] = Field(default_factory=dict)
    class_counts: dict[str, int] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class FeatureContract(BaseModel):
    """Versioned schema contract for a dataset or live extraction profile."""

    profile: str
    version: str
    dataset: str
    label_column: str
    classes: list[str]
    paper_dropped_fields: list[str] = Field(default_factory=list)
    shortcut_fields: list[str] = Field(default_factory=list)
    features: list[FeatureSpec]

    def contract_digest(self) -> str:
        """Compute deterministic SHA-256 hash over canonical contract JSON."""
        canonical = json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def feature_names(
        self,
        *,
        include_paper_dropped: bool = False,
        deployable_only: bool = False,
        drop_shortcuts: bool = False,
        numeric_only: bool = False,
    ) -> list[str]:
        """Return ordered feature names matching the requested subset flags."""
        shortcut_set = set(self.shortcut_fields)
        names: list[str] = []
        for f in self.features:
            if not include_paper_dropped and f.paper_dropped:
                continue
            if deployable_only and not f.deployable:
                continue
            if drop_shortcuts and f.name in shortcut_set:
                continue
            if numeric_only and f.dtype == "string":
                continue
            names.append(f.name)
        return names

    def alias_map(self) -> dict[str, str]:
        """Map canonical name and all known aliases (stripped/lowercased) -> canonical name."""
        mapping: dict[str, str] = {}
        for f in self.features:
            mapping[f.name.strip().lower()] = f.name
            for alias in f.aliases:
                mapping[alias.strip().lower()] = f.name
        return mapping

    def canonicalize_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Rename aliased columns to canonical contract names without mutating input."""
        amap = self.alias_map()
        renamed: dict[str, str] = {}
        for col in df.columns:
            key = str(col).strip().lower()
            if key in amap and amap[key] not in renamed.values():
                renamed[col] = amap[key]
            else:
                renamed[col] = str(col).strip()
        out = df.copy()
        out.columns = [renamed[c] for c in out.columns]
        return out.loc[:, ~out.columns.duplicated()]

    def validate_dataframe(
        self,
        df: pd.DataFrame,
        *,
        include_paper_dropped: bool = False,
        deployable_only: bool = False,
        strict_ranges: bool = True,
    ) -> ValidationReport:
        """Validate columns, finite values, bounds, and class labels against the contract."""
        canon = self.canonicalize_dataframe(df)
        expected = self.feature_names(
            include_paper_dropped=include_paper_dropped,
            deployable_only=deployable_only,
        )
        expected_set = set(expected)
        present_set = set(canon.columns)

        missing = [c for c in expected if c not in present_set]
        extra = [
            c
            for c in canon.columns
            if c not in expected_set
            and c != self.label_column
            and c not in {f.name for f in self.features}
        ]

        spec_by_name = {f.name: f for f in self.features}
        nan_counts: dict[str, int] = {}
        inf_counts: dict[str, int] = {}
        out_of_range_counts: dict[str, int] = {}

        for name in expected:
            if name not in present_set:
                continue
            spec = spec_by_name[name]
            series = canon[name]
            if spec.dtype in ("float64", "int64"):
                num = pd.to_numeric(series, errors="coerce")
                n_nan = int(num.isna().sum())
                arr = num.to_numpy(dtype=np.float64, copy=False)
                n_inf = int(np.isinf(arr).sum())
                if n_nan:
                    nan_counts[name] = n_nan
                if n_inf:
                    inf_counts[name] = n_inf
                if strict_ranges and (spec.min_value is not None or spec.max_value is not None):
                    finite_mask = np.isfinite(arr)
                    oob = 0
                    if spec.min_value is not None:
                        oob += int((arr[finite_mask] < spec.min_value).sum())
                    if spec.max_value is not None:
                        oob += int((arr[finite_mask] > spec.max_value).sum())
                    if oob:
                        out_of_range_counts[name] = oob
            else:
                n_nan = int(series.isna().sum())
                if n_nan:
                    nan_counts[name] = n_nan

        class_counts: dict[str, int] = {}
        notes: list[str] = []
        if self.label_column in canon.columns:
            vc = canon[self.label_column].astype(str).str.strip().value_counts()
            class_counts = {str(k): int(v) for k, v in vc.items()}
            unknown = set(class_counts) - set(self.classes)
            if unknown:
                notes.append(f"Unknown labels outside contract: {sorted(unknown)}")
        else:
            notes.append(f"Label column '{self.label_column}' absent (inference-only batch).")

        valid = (
            len(missing) == 0
            and len(nan_counts) == 0
            and len(inf_counts) == 0
            and len(out_of_range_counts) == 0
            and len(canon) > 0
        )
        return ValidationReport(
            profile=self.profile,
            version=self.version,
            contract_digest=self.contract_digest(),
            valid=valid,
            row_count=int(len(canon)),
            missing_columns=missing,
            extra_columns=extra,
            nan_counts=nan_counts,
            inf_counts=inf_counts,
            out_of_range_counts=out_of_range_counts,
            class_counts=class_counts,
            notes=notes,
        )

    def validate_vector(
        self,
        values: list[float] | np.ndarray,
        *,
        feature_names: list[str] | None = None,
        strict_ranges: bool = True,
    ) -> np.ndarray:
        """Validate a single numeric feature vector for live inference."""
        names = feature_names or self.feature_names(numeric_only=True)
        arr = np.asarray(values, dtype=np.float64).reshape(1, -1)
        if arr.shape[1] != len(names):
            raise ValueError(
                f"Expected {len(names)} features for {self.profile}, got {arr.shape[1]}"
            )
        if not np.isfinite(arr).all():
            raise ValueError("Input contains NaN or Inf values")
        if strict_ranges:
            specs = {f.name: f for f in self.features}
            for idx, name in enumerate(names):
                spec = specs.get(name)
                if spec is None:
                    continue
                val = float(arr[0, idx])
                if spec.min_value is not None and val < spec.min_value:
                    raise ValueError(f"Feature '{name}'={val} < min {spec.min_value}")
                if spec.max_value is not None and val > spec.max_value:
                    raise ValueError(f"Feature '{name}'={val} > max {spec.max_value}")
        return arr


def load_contract(profile: str, contracts_dir: Path | None = None) -> FeatureContract:
    """Load a versioned YAML feature contract by profile name."""
    base = contracts_dir or _default_contracts_dir()
    path = base / f"{profile}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Feature contract not found: {path}")
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    return FeatureContract.model_validate(data)


def list_contracts(contracts_dir: Path | None = None) -> list[str]:
    """Return available profile names in the contracts directory."""
    base = contracts_dir or _default_contracts_dir()
    return sorted(p.stem for p in base.glob("*.yaml"))

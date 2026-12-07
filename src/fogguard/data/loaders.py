"""Parquet conversion, normalization, and profiling utilities for IDS datasets."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from fogguard.data.contracts import FeatureContract, load_contract


@dataclass(frozen=True)
class ParquetConversionResult:
    """Summary emitted after converting CSV data to normalized Parquet."""

    profile: str
    source_csv: str
    parquet_path: str
    metadata_path: str
    row_count: int
    dropped_repeated_headers: int
    dropped_nonfinite_rows: int
    class_counts: dict[str, int]
    is_synthetic: bool
    data_origin: str
    sha256: str


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def convert_csv_to_parquet(
    csv_path: Path,
    parquet_path: Path,
    *,
    profile: str,
    contract: FeatureContract | None = None,
    max_rows: int | None = None,
    is_synthetic: bool = False,
    data_origin: str = "real",
) -> ParquetConversionResult:
    """Load raw CSV, remove repeated headers & Inf/NaN, normalize columns, write Parquet."""
    c = contract or load_contract(profile)
    df = pd.read_csv(csv_path, low_memory=False, encoding="latin-1", nrows=max_rows)
    df = c.canonicalize_dataframe(df)

    label_col = c.label_column
    dropped_headers = 0
    if label_col in df.columns:
        before = len(df)
        lbl_str = df[label_col].astype(str).str.strip()
        df = df.loc[~lbl_str.isin({label_col, "Label", "Attack_type"})].copy()
        dropped_headers = before - len(df)
        df[label_col] = (
            df[label_col]
            .astype(str)
            .str.strip()
            .str.replace(r"[\x96–]", "-", regex=True)
            .str.replace(r"\s+", " ", regex=True)
        )

    spec_by_name = {f.name: f for f in c.features}
    for col in list(df.columns):
        if col == label_col:
            continue
        spec = spec_by_name.get(col)
        if spec and spec.dtype in ("float64", "int64"):
            num = pd.to_numeric(df[col], errors="coerce")
            num = num.replace([np.inf, -np.inf], np.nan)
            df[col] = num.astype(np.float64 if spec.dtype == "float64" else np.float64)
        else:
            df[col] = df[col].fillna("").astype(str).str.strip()

    numeric_cols = [
        col for col in df.columns if col != label_col and pd.api.types.is_numeric_dtype(df[col])
    ]
    before_finite = len(df)
    if numeric_cols:
        df = df.dropna(subset=numeric_cols)
    dropped_nonfinite = before_finite - len(df)

    # Restore integer dtype cleanly after NaN drop if applicable
    for col in numeric_cols:
        spec = spec_by_name.get(col)
        if spec and spec.dtype == "int64":
            df[col] = df[col].round().astype(np.int64)

    parquet_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(parquet_path, index=False, engine="pyarrow")

    class_counts: dict[str, int] = {}
    if label_col in df.columns:
        vc = df[label_col].value_counts()
        class_counts = {str(k): int(v) for k, v in vc.items()}

    digest = _file_sha256(parquet_path)
    meta_path = parquet_path.with_suffix(".meta.json")
    result = ParquetConversionResult(
        profile=c.profile,
        source_csv=os.fspath(csv_path),
        parquet_path=os.fspath(parquet_path),
        metadata_path=os.fspath(meta_path),
        row_count=int(len(df)),
        dropped_repeated_headers=int(dropped_headers),
        dropped_nonfinite_rows=int(dropped_nonfinite),
        class_counts=class_counts,
        is_synthetic=is_synthetic,
        data_origin=data_origin,
        sha256=digest,
    )
    meta_payload = {
        **asdict(result),
        "contract_version": c.version,
        "contract_digest": c.contract_digest(),
        "created_at": datetime.now(UTC).isoformat(),
    }
    meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
    return result


def load_parquet_dataset(path: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Read a processed Parquet file and its optional .meta.json sidecar."""
    df = pd.read_parquet(path, engine="pyarrow")
    meta_path = path.with_suffix(".meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return df, meta


def profile_dataset(path: Path, *, profile: str) -> dict[str, Any]:
    """Compute validation, class distribution, and summary statistics for CSV or Parquet."""
    contract = load_contract(profile)
    if path.suffix.lower() == ".parquet":
        df, meta = load_parquet_dataset(path)
    else:
        df = pd.read_csv(path, low_memory=False, encoding="latin-1")
        meta = {}

    report = contract.validate_dataframe(df, include_paper_dropped=False, strict_ranges=False)
    canon = contract.canonicalize_dataframe(df)
    numeric_cols = contract.feature_names(include_paper_dropped=False, numeric_only=True)
    present_num = [col for col in numeric_cols if col in canon.columns]
    dup_rows = int(canon[present_num].duplicated().sum()) if present_num else 0

    return {
        "path": os.fspath(path),
        "profile": contract.profile,
        "contract_digest": contract.contract_digest(),
        "row_count": report.row_count,
        "valid": report.valid,
        "missing_columns": report.missing_columns,
        "duplicate_feature_rows": dup_rows,
        "class_counts": report.class_counts,
        "meta": meta,
    }

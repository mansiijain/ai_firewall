"""Checksum-verified, resumable dataset downloaders with synthetic fallback support."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from fogguard.data.synthetic import (
    generate_synthetic_cicids2018,
    generate_synthetic_edgeiiot,
)

CIC2018_BASE = (
    "https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms"
)


@dataclass(frozen=True)
class DatasetSource:
    """Catalog metadata for a supported dataset target."""

    key: str
    profile: str
    filename: str
    url: str | None
    requires_auth: bool
    manual_instructions: str


DATASET_CATALOG: dict[str, DatasetSource] = {
    "cicids2018-ddos": DatasetSource(
        key="cicids2018-ddos",
        profile="cicflow-v1",
        filename="Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",
        url=f"{CIC2018_BASE}/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",
        requires_auth=False,
        manual_instructions="Public AWS Open Data bucket (cse-cic-ids2018).",
    ),
    "cicids2018-web": DatasetSource(
        key="cicids2018-web",
        profile="cicflow-v1",
        filename="Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
        url=f"{CIC2018_BASE}/Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
        requires_auth=False,
        manual_instructions="Public AWS Open Data bucket (cse-cic-ids2018).",
    ),
    "cicids2018-dos": DatasetSource(
        key="cicids2018-dos",
        profile="cicflow-v1",
        filename="Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
        url=f"{CIC2018_BASE}/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
        requires_auth=False,
        manual_instructions="Public AWS Open Data bucket (cse-cic-ids2018).",
    ),
    "edgeiiot": DatasetSource(
        key="edgeiiot",
        profile="edgeiiot-v1",
        filename="DNN-EdgeIIoT-dataset.csv",
        url=None,
        requires_auth=True,
        manual_instructions=(
            "Edge-IIoTset requires IEEE DataPort or Kaggle authentication.\n"
            "1) Download DNN-EdgeIIoT-dataset.csv from "
            "https://ieee-dataport.org/documents/"
            "edge-iiotset-new-comprehensive-realistic-cyber-security-dataset-iot-and-iiot-applications\n"
            "2) Place it at data/raw/DNN-EdgeIIoT-dataset.csv or pass --local-file <path>."
        ),
    ),
}


@dataclass(frozen=True)
class DownloadResult:
    """Result record returned by dataset download or synthetic generation."""

    dataset: str
    profile: str
    path: str
    sha256: str
    bytes_size: int
    is_synthetic: bool
    data_origin: str
    resumed: bool


def compute_sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def verify_sha256(path: Path, expected_sha256: str) -> bool:
    """Verify file digest matches expected hex SHA-256."""
    return compute_sha256(path).lower() == expected_sha256.strip().lower()


def _resumable_http_download(url: str, dest: Path, timeout: float = 60.0) -> tuple[Path, bool]:
    """Download URL to dest using HTTP Range requests via a .part file."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    existing_bytes = part.stat().st_size if part.exists() else 0
    resumed = existing_bytes > 0

    headers: dict[str, str] = {}
    if existing_bytes > 0:
        headers["Range"] = f"bytes={existing_bytes}-"

    with httpx.stream("GET", url, headers=headers, follow_redirects=True, timeout=timeout) as resp:
        if resp.status_code == 416 and existing_bytes > 0:
            # Range already satisfied
            part.replace(dest)
            return dest, True
        resp.raise_for_status()
        mode = "ab" if (resp.status_code == 206 and existing_bytes > 0) else "wb"
        if mode == "wb":
            resumed = False
        with part.open(mode) as f:
            for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                f.write(chunk)

    part.replace(dest)
    return dest, resumed


def _record_manifest(raw_dir: Path, entry: dict[str, Any]) -> None:
    manifest_path = raw_dir / "manifest.json"
    entries: dict[str, Any] = {}
    if manifest_path.exists():
        entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries[entry["dataset"]] = {
        **entry,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
    manifest_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")


def download_dataset(
    dataset_key: str,
    *,
    raw_dir: Path = Path("data/raw"),
    expected_sha256: str | None = None,
    local_file: Path | None = None,
    fallback_synthetic: bool = True,
    synthetic_rows: int = 6000,
    seed: int = 42,
    force: bool = False,
) -> DownloadResult:
    """Fetch a dataset (real HTTP, verified local import, or deterministic synthetic fallback)."""
    if dataset_key == "synthetic-cicids2018":
        out = raw_dir / "synthetic_cicids2018.csv"
        generate_synthetic_cicids2018(out, n_rows=synthetic_rows, seed=seed)
        digest = compute_sha256(out)
        res = DownloadResult(
            dataset=dataset_key,
            profile="cicflow-v1",
            path=os.fspath(out),
            sha256=digest,
            bytes_size=out.stat().st_size,
            is_synthetic=True,
            data_origin="synthetic / pending real data",
            resumed=False,
        )
        _record_manifest(raw_dir, asdict(res))
        return res

    if dataset_key == "synthetic-edgeiiot":
        out = raw_dir / "synthetic_edgeiiot.csv"
        generate_synthetic_edgeiiot(out, n_rows=synthetic_rows, seed=seed)
        digest = compute_sha256(out)
        res = DownloadResult(
            dataset=dataset_key,
            profile="edgeiiot-v1",
            path=os.fspath(out),
            sha256=digest,
            bytes_size=out.stat().st_size,
            is_synthetic=True,
            data_origin="synthetic / pending real data",
            resumed=False,
        )
        _record_manifest(raw_dir, asdict(res))
        return res

    if dataset_key not in DATASET_CATALOG:
        supported = ", ".join(
            [*DATASET_CATALOG.keys(), "synthetic-cicids2018", "synthetic-edgeiiot"]
        )
        raise ValueError(f"Unknown dataset '{dataset_key}'. Supported: {supported}")

    src = DATASET_CATALOG[dataset_key]
    raw_dir.mkdir(parents=True, exist_ok=True)
    dest = raw_dir / src.filename

    if local_file is not None:
        if not local_file.exists():
            raise FileNotFoundError(f"Provided local file not found: {local_file}")
        if local_file.resolve() != dest.resolve():
            dest.write_bytes(local_file.read_bytes())
        digest = compute_sha256(dest)
        if expected_sha256 and digest.lower() != expected_sha256.lower():
            raise ValueError(f"SHA-256 mismatch for {dest}: got {digest}, want {expected_sha256}")
        res = DownloadResult(
            dataset=dataset_key,
            profile=src.profile,
            path=os.fspath(dest),
            sha256=digest,
            bytes_size=dest.stat().st_size,
            is_synthetic=False,
            data_origin=f"real local file ({local_file.name})",
            resumed=False,
        )
        _record_manifest(raw_dir, asdict(res))
        return res

    if dest.exists() and not force:
        digest = compute_sha256(dest)
        if expected_sha256 and digest.lower() != expected_sha256.lower():
            raise ValueError(f"Cached {dest} failed SHA-256 verification")
        res = DownloadResult(
            dataset=dataset_key,
            profile=src.profile,
            path=os.fspath(dest),
            sha256=digest,
            bytes_size=dest.stat().st_size,
            is_synthetic=False,
            data_origin="real cached dataset",
            resumed=False,
        )
        _record_manifest(raw_dir, asdict(res))
        return res

    if src.url and not src.requires_auth:
        try:
            _, resumed = _resumable_http_download(src.url, dest)
            digest = compute_sha256(dest)
            if expected_sha256 and digest.lower() != expected_sha256.lower():
                raise ValueError(f"Downloaded {dest} failed SHA-256 verification")
            res = DownloadResult(
                dataset=dataset_key,
                profile=src.profile,
                path=os.fspath(dest),
                sha256=digest,
                bytes_size=dest.stat().st_size,
                is_synthetic=False,
                data_origin=f"real download ({src.url})",
                resumed=resumed,
            )
            _record_manifest(raw_dir, asdict(res))
            return res
        except Exception as exc:
            if not fallback_synthetic:
                raise RuntimeError(f"Download failed for {dataset_key}: {exc}") from exc

    if not fallback_synthetic:
        raise RuntimeError(
            f"Automatic download unavailable for '{dataset_key}'.\n{src.manual_instructions}"
        )

    # Synthetic fallback explicitly marked as synthetic / pending real data
    fallback_key = "synthetic-cicids2018" if src.profile == "cicflow-v1" else "synthetic-edgeiiot"
    return download_dataset(
        fallback_key,
        raw_dir=raw_dir,
        synthetic_rows=synthetic_rows,
        seed=seed,
    )

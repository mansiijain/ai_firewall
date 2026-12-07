"""Unit tests for Phase 1 feature contracts, synthetic generators, downloaders, and loaders."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.data.contracts import list_contracts, load_contract
from fogguard.data.downloaders import compute_sha256, download_dataset, verify_sha256
from fogguard.data.loaders import convert_csv_to_parquet, load_parquet_dataset, profile_dataset
from fogguard.data.synthetic import generate_synthetic_cicids2018, generate_synthetic_edgeiiot

runner = CliRunner()


def test_feature_contracts_load_and_have_stable_digests():
    profiles = list_contracts()
    assert "cicflow-v1" in profiles
    assert "edgeiiot-v1" in profiles

    cic = load_contract("cicflow-v1")
    edge = load_contract("edgeiiot-v1")
    assert len(cic.feature_names(include_paper_dropped=False)) == 76
    assert len(cic.feature_names(include_paper_dropped=True)) == 79
    assert len(edge.feature_names(include_paper_dropped=False)) == 46
    assert len(edge.feature_names(include_paper_dropped=True)) == 61
    assert cic.contract_digest() == load_contract("cicflow-v1").contract_digest()


def test_synthetic_cicids2018_and_edgeiiot_validate_cleanly(tmp_path: Path):
    cic_csv = tmp_path / "cic.csv"
    edge_csv = tmp_path / "edge.csv"
    generate_synthetic_cicids2018(cic_csv, n_rows=300, seed=7)
    generate_synthetic_edgeiiot(edge_csv, n_rows=450, seed=7)

    cic = load_contract("cicflow-v1")
    edge = load_contract("edgeiiot-v1")

    cic_rep = cic.validate_dataframe(pd.read_csv(cic_csv), include_paper_dropped=True)
    edge_rep = edge.validate_dataframe(pd.read_csv(edge_csv), include_paper_dropped=True)
    assert cic_rep.valid is True
    assert edge_rep.valid is True
    assert set(cic_rep.class_counts.keys()) == {
        "Benign",
        "DDOS attack-HOIC",
        "DDOS attack-LOIC-UDP",
    }
    assert len(edge_rep.class_counts) == 15


def test_parquet_conversion_removes_repeated_headers_and_nonfinite(tmp_path: Path):
    raw_csv = tmp_path / "dirty_cic.csv"
    generate_synthetic_cicids2018(raw_csv, n_rows=100, seed=11)
    text = raw_csv.read_text(encoding="utf-8").splitlines()
    # Inject repeated header row and an Inf row
    inf_row = text[1].replace(text[1].split(",")[3], "Infinity", 1)
    dirty = [text[0], text[1], text[0], inf_row, *text[2:]]
    raw_csv.write_text("\n".join(dirty) + "\n", encoding="utf-8")

    pq_path = tmp_path / "processed" / "cic.parquet"
    conv = convert_csv_to_parquet(
        raw_csv,
        pq_path,
        profile="cicflow-v1",
        is_synthetic=True,
        data_origin="synthetic / pending real data",
    )
    assert conv.dropped_repeated_headers == 1
    assert conv.dropped_nonfinite_rows == 1
    assert conv.row_count == 100

    df_pq, meta = load_parquet_dataset(pq_path)
    assert len(df_pq) == 100
    assert meta["is_synthetic"] is True
    assert meta["data_origin"] == "synthetic / pending real data"


def test_edgeiiot_downloader_synthetic_fallback_and_sha_check(tmp_path: Path):
    res = download_dataset(
        "edgeiiot",
        raw_dir=tmp_path / "raw",
        fallback_synthetic=True,
        synthetic_rows=300,
        seed=5,
    )
    assert res.is_synthetic is True
    assert "synthetic" in res.data_origin
    assert verify_sha256(Path(res.path), compute_sha256(Path(res.path)))

    with pytest.raises(RuntimeError, match="IEEE DataPort"):
        download_dataset("edgeiiot", raw_dir=tmp_path / "raw2", fallback_synthetic=False)


def test_cli_data_fetch_validate_profile(tmp_path: Path):
    raw_dir = tmp_path / "raw"
    proc_dir = tmp_path / "processed"
    r_fetch = runner.invoke(
        app,
        [
            "data",
            "fetch",
            "--dataset",
            "synthetic-cicids2018",
            "--raw-dir",
            str(raw_dir),
            "--processed-dir",
            str(proc_dir),
            "--synthetic-rows",
            "250",
            "--json",
        ],
    )
    assert r_fetch.exit_code == 0, r_fetch.stdout
    fetched = json.loads(r_fetch.stdout)
    pq_file = fetched["parquet"]["parquet_path"]

    r_val = runner.invoke(
        app, ["data", "validate", "--input", pq_file, "--profile", "cicflow-v1", "--json"]
    )
    assert r_val.exit_code == 0, r_val.stdout
    assert json.loads(r_val.stdout)["valid"] is True

    r_prof = runner.invoke(
        app, ["data", "profile", "--input", pq_file, "--profile", "cicflow-v1", "--json"]
    )
    assert r_prof.exit_code == 0, r_prof.stdout
    assert profile_dataset(Path(pq_file), profile="cicflow-v1")["row_count"] == 250

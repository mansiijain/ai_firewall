"""
SF-IDS - Step 1: Preprocessing
Reads one or more CIC-IDS CSV files, cleans them, splits train/val/test BEFORE
scaling (no data leakage), standard-scales features, and saves artifacts.

Usage:
    python preprocess.py data/raw/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
    python preprocess.py "data/raw/*.csv" --merge-web --drop-shortcut
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

OUT_DIR = "artifacts"
MIN_CLASS_SAMPLES = 10
MAX_ROWS_PER_CLASS = 200_000
SHORTCUT_FEATURES = [
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "min_seg_size_forward",
    "act_data_pkt_fwd",
    "Destination Port",
]


def load(paths: list[str]) -> pd.DataFrame:
    frames = []
    for p in paths:
        print(f"Loading {p} ...")
        df = pd.read_csv(p, low_memory=False, encoding="latin-1")
        df.columns = df.columns.str.strip()
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def preprocess_files(
    paths: list[str],
    *,
    out_dir: str = OUT_DIR,
    merge_web: bool = False,
    drop_shortcut: bool = False,
    test_size: float = 0.2,
    val_size: float = 0.15,
    min_samples: int = MIN_CLASS_SAMPLES,
    max_rows_per_class: int = MAX_ROWS_PER_CLASS,
    model_version: str = "v1.0",
) -> dict:
    """Clean CSVs, split train/val/test before scaling, and persist artifacts."""
    os.makedirs(out_dir, exist_ok=True)
    df = load(paths)

    df = df.loc[:, ~df.columns.duplicated()]
    df["Label"] = df["Label"].astype(str).str.strip()
    df["Label"] = (
        df["Label"]
        .str.replace(r"[\x96–]", "-", regex=True)
        .str.replace(r"\s+", " ", regex=True)
    )
    if merge_web:
        df["Label"] = df["Label"].apply(
            lambda lbl: "Web Attack" if "Web Attack" in str(lbl) else lbl
        )
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()

    y_raw = df["Label"]
    X = df.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")
    X = X.loc[:, X.notna().all()]
    X = X.loc[:, X.std() > 0]
    if drop_shortcut:
        X = X.drop(columns=[c for c in SHORTCUT_FEATURES if c in X.columns])
    feature_names = list(X.columns)

    counts = y_raw.value_counts()
    keep = counts[counts >= min_samples].index
    mask = y_raw.isin(keep)
    X, y_raw = X[mask], y_raw[mask]
    idx = pd.Index([])
    for _, g in y_raw.groupby(y_raw):
        idx = idx.append(g.sample(min(len(g), max_rows_per_class), random_state=42).index)
    X, y_raw = X.loc[idx], y_raw.loc[idx]

    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)
    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X.values, y, test_size=test_size, stratify=y, random_state=42
    )

    if val_size > 0:
        X_train, X_val, y_train, y_val = train_test_split(
            X_train_full, y_train_full, test_size=val_size, stratify=y_train_full, random_state=42
        )
    else:
        X_train, y_train = X_train_full, y_train_full
        X_val, y_val = None, None

    # Scale: fit on TRAIN split only to prevent leakage
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)
    payload = {
        "X_train": torch.tensor(X_train_s, dtype=torch.float32),
        "y_train": torch.tensor(y_train, dtype=torch.long),
        "X_test": torch.tensor(X_test_s, dtype=torch.float32),
        "y_test": torch.tensor(y_test, dtype=torch.long),
    }
    if X_val is not None:
        payload["X_val"] = torch.tensor(scaler.transform(X_val), dtype=torch.float32)
        payload["y_val"] = torch.tensor(y_val, dtype=torch.long)

    out_path = Path(out_dir)
    torch.save(payload, out_path / "dataset.pt")
    joblib.dump(scaler, out_path / "scaler.pkl")
    joblib.dump(encoder, out_path / "encoder.pkl")

    meta = {
        "model_version": model_version,
        "shortcut_features_dropped": drop_shortcut,
        "feature_names": feature_names,
        "classes": list(encoder.classes_),
    }
    (out_path / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    demo = pd.DataFrame(X_test, columns=feature_names)
    demo["Label"] = encoder.inverse_transform(y_test)
    demo = pd.concat(
        [g.sample(min(len(g), 50), random_state=1) for _, g in demo.groupby("Label")]
    )
    demo.sample(frac=1, random_state=7).to_csv(out_path / "demo_traffic.csv", index=False)

    return {
        "features": len(feature_names),
        "classes": list(encoder.classes_),
        "train_shape": X_train_s.shape,
        "val_shape": X_val.shape if X_val is not None else None,
        "test_shape": X_test_s.shape,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Preprocess CIC-IDS CSV files")
    ap.add_argument("patterns", nargs="+", help="CSV file paths or globs")
    ap.add_argument("--out-dir", default=OUT_DIR)
    ap.add_argument("--merge-web", action="store_true")
    ap.add_argument("--drop-shortcut", action="store_true")
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--val-size", type=float, default=0.15)
    ap.add_argument("--min-samples", type=int, default=MIN_CLASS_SAMPLES)
    ap.add_argument("--max-rows", type=int, default=MAX_ROWS_PER_CLASS)
    ap.add_argument("--model-version", default="v1.0")
    args = ap.parse_args()

    paths = sorted({p for pattern in args.patterns for p in glob.glob(pattern)})
    if not paths:
        sys.exit("Give at least one CSV path, e.g. python preprocess.py \"data/raw/*.csv\"")

    info = preprocess_files(
        paths,
        out_dir=args.out_dir,
        merge_web=args.merge_web,
        drop_shortcut=args.drop_shortcut,
        test_size=args.test_size,
        val_size=args.val_size,
        min_samples=args.min_samples,
        max_rows_per_class=args.max_rows,
        model_version=args.model_version,
    )
    print(f"Preprocessed: {info}")


if __name__ == "__main__":
    main()

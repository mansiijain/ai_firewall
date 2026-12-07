"""End-to-end preprocessing and training smoke tests on synthetic CIC-IDS data."""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from firewall import FirewallConfig, FirewallEngine
from preprocess import SHORTCUT_FEATURES, preprocess_files
from train import train_from_artifacts


def _write_synthetic_csv(path: Path, n_benign: int = 80, n_attack: int = 40) -> None:
    rng = np.random.RandomState(42)
    cols = SHORTCUT_FEATURES + [f"feat_{i}" for i in range(12)]
    X_b = rng.normal(0.0, 1.0, size=(n_benign, len(cols)))
    X_a = rng.normal(3.0, 1.0, size=(n_attack, len(cols)))
    df = pd.DataFrame(np.vstack([X_b, X_a]), columns=cols)
    df["Label"] = ["BENIGN"] * n_benign + ["Web Attack \x96 XSS"] * n_attack
    df.to_csv(path, index=False)


def test_preprocess_and_train_smoke_pipeline(tmp_path):
    csv_path = tmp_path / "synthetic.csv"
    art_dir = tmp_path / "artifacts"
    _write_synthetic_csv(csv_path)

    info = preprocess_files(
        [str(csv_path)],
        out_dir=str(art_dir),
        merge_web=True,
        drop_shortcut=True,
        val_size=0.2,
        min_samples=5,
        model_version="v-test",
    )
    assert info["features"] == 12
    assert info["classes"] == ["BENIGN", "Web Attack"]
    assert (art_dir / "demo_traffic.csv").exists()

    meta = json.loads((art_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["shortcut_features_dropped"] is True
    for s in SHORTCUT_FEATURES:
        assert s not in meta["feature_names"]

    metrics = train_from_artifacts(
        art_dir=str(art_dir),
        epochs=3,
        batch_size=32,
        clip_z=10.0,
        save_plot=False,
    )
    assert metrics["accuracy"] >= 0.85
    assert "best_val_macro_f1" in metrics

    engine = FirewallEngine.from_artifacts(
        str(art_dir),
        config=FirewallConfig(db_path=str(tmp_path / "smoke.db")),
    )
    assert len(engine.feature_names) == 12

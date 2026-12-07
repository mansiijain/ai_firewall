"""Unit tests for Paper B neural architectures, baselines, and leakage-free training."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
import torch

from fogguard.data.synthetic import generate_synthetic_cicids2018
from fogguard.models.baselines import build_baseline_model
from fogguard.models.neural import MODEL_REGISTRY, build_neural_model
from fogguard.training.pipeline import ExperimentConfig, prepare_splits, run_training


@pytest.mark.parametrize("model_name", sorted(MODEL_REGISTRY))
def test_all_neural_models_forward_shapes(model_name: str):
    model = build_neural_model(model_name, num_features=76, num_classes=3)
    x = torch.randn(4, 76)
    logits = model(x)
    assert logits.shape == (4, 3)
    assert torch.isfinite(logits).all()


@pytest.mark.parametrize(
    "baseline_name",
    [
        "random_forest",
        "lightgbm",
        "gbdt",
        "logistic_regression",
        "decision_stump",
        "isolation_forest",
    ],
)
def test_all_baselines_fit_and_predict_proba(baseline_name: str):
    rng = np.random.RandomState(0)
    x = np.vstack([rng.normal(0.0, 1.0, (40, 16)), rng.normal(2.5, 1.0, (40, 16))])
    y = np.array([0] * 40 + [1] * 40)
    clf = build_baseline_model(baseline_name, seed=0, n_jobs=1).fit(x, y)
    probs = clf.predict_proba(x[:10])
    assert probs.shape == (10, 2)
    assert np.allclose(probs.sum(axis=1), 1.0, atol=1e-5)


def test_honest_resampling_never_touches_val_or_test(tmp_path: Path):
    csv_path = tmp_path / "cic.csv"
    generate_synthetic_cicids2018(csv_path, n_rows=600, seed=42)

    cfg = ExperimentConfig(
        name="honest_smote_test",
        mode="honest",
        dataset_parquet=str(csv_path),
        profile="cicflow-v1",
        model="dnn",
        split_strategy="group_dedup",
        deduplicate_before_split=True,
        resample_before_split=False,
        smote_in_train_only=True,
        smote_max_samples_per_class=400,
        epochs=2,
        output_dir=str(tmp_path / "run_honest"),
    )
    splits = prepare_splits(cfg)

    # Validation and test splits must keep natural minority ratios (DDOS LOIC-UDP << Benign)
    _, val_cnts = np.unique(splits.y_val, return_counts=True)
    _, test_cnts = np.unique(splits.y_test, return_counts=True)
    assert val_cnts.max() > val_cnts.min() * 3
    assert test_cnts.max() > test_cnts.min() * 3

    # Run training and verify pickle-free safetensors + preprocessor.json exist
    summary = run_training(cfg, log_mlflow=False)
    assert summary["leakage_audit"]["exact_cross_split_duplicates"] == 0
    assert summary["leakage_audit"]["passed"] is True
    assert (Path(cfg.output_dir) / "model.safetensors").exists()
    assert (Path(cfg.output_dir) / "preprocessor.json").exists()
    assert not list(Path(cfg.output_dir).glob("*.pkl"))


def test_isolation_forest_non_zero_benign_index_and_bilstm_backward_grad():
    rng = np.random.RandomState(42)
    # Benign class is index 2 (not 0), attack classes are 0 and 1
    x_tr = np.vstack(
        [
            rng.normal(6.0, 0.5, (20, 8)),
            rng.normal(-6.0, 0.5, (20, 8)),
            rng.normal(0.0, 0.5, (60, 8)),
        ]
    )
    y_tr = np.array([0] * 20 + [1] * 20 + [2] * 60)
    iso = build_baseline_model("isolation_forest", seed=42, n_jobs=1, benign_index=2).fit(
        x_tr, y_tr
    )
    preds_normal = iso.predict(rng.normal(0.0, 0.3, (15, 8)))
    preds_anom = iso.predict(rng.normal(6.0, 0.3, (15, 8)))
    assert np.mean(preds_normal == 2) >= 0.8
    assert np.mean(preds_anom != 2) >= 0.8

    # Verify DCNNBiLSTM backward branch propagates non-zero gradient to feature 0
    net = build_neural_model("dcnn_bilstm", num_features=16, num_classes=3)
    x = torch.randn(2, 16, requires_grad=True)
    out = net(x)
    out[:, 1].sum().backward()
    assert x.grad is not None
    assert float(x.grad[:, 0].abs().sum().item()) > 0.0

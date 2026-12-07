"""Unit tests for leakage audits, metrics, open-set scoring, and explainability."""

from __future__ import annotations

import numpy as np

from fogguard.evaluation.audits import run_leakage_audits
from fogguard.evaluation.explain import (
    explain_neural_integrated_gradients,
    explain_tabular_instance,
)
from fogguard.evaluation.metrics import (
    bootstrap_metric_ci,
    compute_classification_metrics,
    mcnemar_test,
)
from fogguard.evaluation.openset import evaluate_openset_rejection
from fogguard.models.baselines import build_baseline_model
from fogguard.models.neural import build_neural_model


def test_leakage_audit_flags_cross_split_duplicates():
    rng = np.random.RandomState(42)
    x_tr = rng.normal(size=(120, 10))
    y_tr = np.array([0] * 80 + [1] * 40)
    # Deliberately copy 20 train rows into test
    x_te = np.vstack([x_tr[:20], rng.normal(size=(40, 10))])
    y_te = np.array([0] * 20 + [0] * 25 + [1] * 15)
    fnames = [f"f{i}" for i in range(10)]

    audit_honest = run_leakage_audits(x_tr, y_tr, x_te, y_te, fnames, mode="honest")
    assert audit_honest.exact_cross_split_duplicates == 20
    assert audit_honest.passed is False
    assert audit_honest.shuffled_sanity_passed is True

    # Clean disjoint test passes
    x_te_clean = rng.normal(size=(60, 10))
    y_te_clean = np.array([0] * 40 + [1] * 20)
    audit_clean = run_leakage_audits(x_tr, y_tr, x_te_clean, y_te_clean, fnames, mode="honest")
    assert audit_clean.exact_cross_split_duplicates == 0
    assert audit_clean.passed is True


def test_metrics_calibration_bootstrap_mcnemar():
    y_true = np.array([0, 0, 0, 0, 1, 1, 2, 2])
    y_prob = np.array(
        [
            [0.9, 0.05, 0.05],
            [0.85, 0.1, 0.05],
            [0.7, 0.2, 0.1],
            [0.4, 0.5, 0.1],
            [0.1, 0.85, 0.05],
            [0.05, 0.9, 0.05],
            [0.05, 0.1, 0.85],
            [0.1, 0.1, 0.8],
        ]
    )
    m = compute_classification_metrics(y_true, y_prob, ["Benign", "HOIC", "UDP"])
    assert 0.0 <= m["ece"] <= 1.0
    assert m["roc_auc_ovr"] is not None
    assert m["pr_auc_ovr"] is not None
    assert "mcc" in m

    pred_a = np.argmax(y_prob, axis=1)
    pred_b = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    ci = bootstrap_metric_ci(y_true, pred_a, n_boot=50, seed=1)
    assert ci["ci95_low"] <= ci["mean"] <= ci["ci95_high"]
    mc = mcnemar_test(y_true, pred_a, pred_b)
    assert 0.0 <= mc["p_value"] <= 1.0


def test_openset_and_explainers():
    model = build_neural_model("dcnn_bilstm", num_features=12, num_classes=3)
    rng = np.random.RandomState(5)
    x_id = rng.normal(0.0, 1.0, size=(30, 12)).astype(np.float32)
    x_ood = rng.normal(6.0, 1.0, size=(30, 12)).astype(np.float32)
    os_res = evaluate_openset_rejection(model, x_id, x_ood, x_id_val=x_id[:15], method="energy")
    assert 0.0 <= os_res["auroc"] <= 1.0

    fnames = [f"feat_{i}" for i in range(12)]
    attrs = explain_neural_integrated_gradients(model, x_id[0], fnames, top_k=5)
    assert len(attrs) == 5
    assert all(a.direction in ("toward_predicted", "away_from_predicted") for a in attrs)

    rf = build_baseline_model("random_forest", seed=5, n_jobs=1).fit(
        np.vstack([x_id, x_ood]), np.array([0] * 30 + [1] * 30)
    )
    rf_attrs = explain_tabular_instance(rf, x_ood[0], fnames, top_k=5)
    assert len(rf_attrs) == 5


def test_paper_faithful_audit_marks_leakage_failed():
    rng = np.random.RandomState(7)
    x_tr = rng.normal(size=(80, 6))
    y_tr = np.array([0] * 50 + [1] * 30)
    x_te = np.vstack([x_tr[:10], rng.normal(size=(30, 6))])
    y_te = np.array([0] * 10 + [0] * 20 + [1] * 10)
    fnames = [f"f{i}" for i in range(6)]

    rep_dup = run_leakage_audits(x_tr, y_tr, x_te, y_te, fnames, mode="paper_faithful")
    assert rep_dup.passed is False

    rep_smote = run_leakage_audits(
        x_tr,
        y_tr,
        rng.normal(size=(30, 6)),
        np.array([0] * 20 + [1] * 10),
        fnames,
        mode="paper_faithful",
        resample_before_split=True,
    )
    assert rep_smote.passed is False

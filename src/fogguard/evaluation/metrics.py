"""Honest multi-class, imbalance-aware, calibration, and statistical significance metrics."""

from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import chi2
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    matthews_corrcoef,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.preprocessing import label_binarize


def expected_calibration_error(
    y_true: np.ndarray, y_prob: np.ndarray, *, n_bins: int = 10
) -> tuple[float, list[dict[str, float]]]:
    """Compute Expected Calibration Error (ECE) and reliability diagram bins."""
    conf = np.max(y_prob, axis=1)
    pred = np.argmax(y_prob, axis=1)
    acc = (pred == y_true).astype(np.float64)

    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    reliability: list[dict[str, float]] = []
    n = max(len(y_true), 1)
    for b_idx in range(n_bins):
        lo, hi = bins[b_idx], bins[b_idx + 1]
        if b_idx == n_bins - 1:
            mask = (conf >= lo) & (conf <= hi)
        else:
            mask = (conf >= lo) & (conf < hi)
        cnt = int(np.sum(mask))
        if cnt == 0:
            reliability.append(
                {"bin_low": float(lo), "bin_high": float(hi), "count": 0, "acc": 0.0, "conf": 0.0}
            )
            continue
        bin_acc = float(np.mean(acc[mask]))
        bin_conf = float(np.mean(conf[mask]))
        ece += (cnt / n) * abs(bin_acc - bin_conf)
        reliability.append(
            {
                "bin_low": round(float(lo), 2),
                "bin_high": round(float(hi), 2),
                "count": cnt,
                "acc": round(bin_acc, 4),
                "conf": round(bin_conf, 4),
            }
        )
    return float(ece), reliability


def fpr_at_target_recall(
    y_true_binary: np.ndarray, attack_score: np.ndarray, *, target_recall: float
) -> float:
    """Compute False Positive Rate at the lowest threshold achieving >= target_recall."""
    pos_mask = y_true_binary == 1
    neg_mask = y_true_binary == 0
    if not np.any(pos_mask) or not np.any(neg_mask):
        return 0.0
    pos_scores = np.sort(attack_score[pos_mask])
    # Threshold such that target_recall fraction of positives are >= threshold
    q = max(0.0, min(1.0, 1.0 - target_recall))
    thresh = float(np.quantile(pos_scores, q, method="lower"))
    fp = float(np.sum(attack_score[neg_mask] >= thresh))
    return fp / float(np.sum(neg_mask))


def compute_classification_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    classes: list[str],
    *,
    benign_names: tuple[str, ...] = ("benign", "normal"),
    fn_cost: float = 10.0,
    fp_cost: float = 1.0,
) -> dict[str, Any]:
    """Compute comprehensive multi-class, imbalance-aware, and calibration metrics."""
    y_pred = np.argmax(y_prob, axis=1)
    n_cls = len(classes)
    labels = list(range(n_cls))

    acc = float(accuracy_score(y_true, y_pred))
    bal_acc = float(balanced_accuracy_score(y_true, y_pred))
    mcc = float(matthews_corrcoef(y_true, y_pred))
    p_mac, r_mac, f1_mac, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="macro", zero_division=0
    )
    _, _, f1_wt, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="weighted", zero_division=0
    )

    per_p, per_r, per_f1, per_sup = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average=None, zero_division=0
    )
    per_class = {
        cls_name: {
            "precision": round(float(per_p[i]), 4),
            "recall": round(float(per_r[i]), 4),
            "f1": round(float(per_f1[i]), 4),
            "support": int(per_sup[i]),
        }
        for i, cls_name in enumerate(classes)
    }

    # One-vs-rest ROC-AUC and PR-AUC
    roc_auc_ovr: float | None = None
    pr_auc_ovr: float | None = None
    present = sorted(set(y_true.tolist()))
    if len(present) >= 2:
        try:
            y_bin = label_binarize(y_true, classes=labels)
            if n_cls == 2:
                roc_auc_ovr = float(roc_auc_score(y_true, y_prob[:, 1]))
                pr_auc_ovr = float(average_precision_score(y_true, y_prob[:, 1]))
            else:
                roc_auc_ovr = float(
                    roc_auc_score(y_bin[:, present], y_prob[:, present], average="macro")
                )
                pr_auc_ovr = float(
                    average_precision_score(y_bin[:, present], y_prob[:, present], average="macro")
                )
        except ValueError:
            roc_auc_ovr = None
            pr_auc_ovr = None

    # Attack vs Benign operational FPR@Recall & cost-sensitive error
    benign_indices = [i for i, c in enumerate(classes) if c.strip().lower() in benign_names]
    benign_idx = benign_indices[0] if benign_indices else 0
    y_att_true = (y_true != benign_idx).astype(int)
    att_prob = 1.0 - y_prob[:, benign_idx]
    fpr95 = fpr_at_target_recall(y_att_true, att_prob, target_recall=0.95)
    fpr99 = fpr_at_target_recall(y_att_true, att_prob, target_recall=0.99)

    y_att_pred = (y_pred != benign_idx).astype(int)
    fn_cnt = int(np.sum((y_att_true == 1) & (y_att_pred == 0)))
    fp_cnt = int(np.sum((y_att_true == 0) & (y_att_pred == 1)))
    avg_cost = (fn_cnt * fn_cost + fp_cnt * fp_cost) / max(len(y_true), 1)

    ece, reliability = expected_calibration_error(y_true, y_prob)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    report_txt = classification_report(
        y_true, y_pred, labels=labels, target_names=classes, zero_division=0, digits=4
    )

    return {
        "accuracy": round(acc, 6),
        "balanced_accuracy": round(bal_acc, 6),
        "macro_precision": round(float(p_mac), 6),
        "macro_recall": round(float(r_mac), 6),
        "macro_f1": round(float(f1_mac), 6),
        "weighted_f1": round(float(f1_wt), 6),
        "mcc": round(mcc, 6),
        "roc_auc_ovr": round(roc_auc_ovr, 6) if roc_auc_ovr is not None else None,
        "pr_auc_ovr": round(pr_auc_ovr, 6) if pr_auc_ovr is not None else None,
        "fpr_at_95_recall": round(fpr95, 6),
        "fpr_at_99_recall": round(fpr99, 6),
        "ece": round(ece, 6),
        "avg_misclassification_cost": round(float(avg_cost), 6),
        "false_negatives_attack": fn_cnt,
        "false_positives_attack": fp_cnt,
        "per_class": per_class,
        "reliability_bins": reliability,
        "confusion_matrix": cm.tolist(),
        "classification_report": report_txt,
    }


def bootstrap_metric_ci(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    *,
    metric: str = "macro_f1",
    n_boot: int = 200,
    seed: int = 42,
) -> dict[str, float]:
    """Compute bootstrap mean, std, and 95% CI for macro_f1 or accuracy."""
    rng = np.random.RandomState(seed)
    n = len(y_true)
    scores: list[float] = []
    for _ in range(n_boot):
        idx = rng.randint(0, n, size=n)
        yt, yp = y_true[idx], y_pred[idx]
        if metric == "accuracy":
            scores.append(float(accuracy_score(yt, yp)))
        else:
            _, _, f1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
            scores.append(float(f1))
    arr = np.asarray(scores, dtype=np.float64)
    return {
        "mean": round(float(np.mean(arr)), 6),
        "std": round(float(np.std(arr)), 6),
        "ci95_low": round(float(np.quantile(arr, 0.025)), 6),
        "ci95_high": round(float(np.quantile(arr, 0.975)), 6),
    }


def mcnemar_test(y_true: np.ndarray, pred_a: np.ndarray, pred_b: np.ndarray) -> dict[str, float]:
    """Run continuity-corrected McNemar test comparing two classifiers on identical test rows."""
    correct_a = pred_a == y_true
    correct_b = pred_b == y_true
    n01 = int(np.sum(correct_a & ~correct_b))
    n10 = int(np.sum(~correct_a & correct_b))
    denom = n01 + n10
    if denom == 0:
        return {"n01": 0, "n10": 0, "statistic": 0.0, "p_value": 1.0}
    stat = ((abs(n01 - n10) - 1.0) ** 2) / float(denom)
    p_val = float(1.0 - chi2.cdf(stat, df=1))
    return {"n01": n01, "n10": n10, "statistic": round(stat, 6), "p_value": round(p_val, 8)}

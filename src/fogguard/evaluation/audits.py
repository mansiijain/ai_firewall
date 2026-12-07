"""Automated leakage, duplicate cross-split, decision-stump, and sanity audits."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
from sklearn.feature_selection import mutual_info_classif
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.tree import DecisionTreeClassifier


@dataclass(frozen=True)
class LeakageAuditReport:
    """Structured leakage & sanity audit outcome."""

    mode: str
    passed: bool
    train_rows: int
    test_rows: int
    exact_cross_split_duplicates: int
    cross_split_overlap_rate: float
    max_single_feature_stump_acc: float
    top_single_feature: str
    flagged_single_features: list[dict[str, Any]]
    shuffled_label_acc: float
    shuffled_macro_f1: float
    majority_baseline_acc: float
    shuffled_sanity_passed: bool
    top_mi_features: list[dict[str, Any]]
    range_shift_features: list[str]
    findings: list[str]
    resample_before_split_flag: bool = False
    near_duplicate_fraction: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _row_hashes(x: np.ndarray) -> set[bytes]:
    rounded = np.round(x.astype(np.float64), 6)
    return {hashlib.blake2b(row.tobytes(), digest_size=16).digest() for row in rounded}


def run_leakage_audits(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    *,
    mode: str = "honest",
    stump_acc_threshold: float = 0.95,
    resample_before_split: bool = False,
    seed: int = 42,
) -> LeakageAuditReport:
    """Execute Section 8.2 leakage and sanity checks on train/test splits."""
    train_hashes = _row_hashes(x_train)
    test_rounded = np.round(x_test.astype(np.float64), 6)
    overlap_cnt = sum(
        1
        for row in test_rounded
        if hashlib.blake2b(row.tobytes(), digest_size=16).digest() in train_hashes
    )
    overlap_rate = overlap_cnt / max(len(x_test), 1)

    # Single-feature decision-stump baseline (cap sample size for speed on huge datasets)
    rng = np.random.RandomState(seed)
    tr_idx = rng.choice(len(x_train), size=min(len(x_train), 25_000), replace=False)
    te_idx = rng.choice(len(x_test), size=min(len(x_test), 25_000), replace=False)
    xt_sub, yt_sub = x_train[tr_idx], y_train[tr_idx]
    xe_sub, ye_sub = x_test[te_idx], y_test[te_idx]

    stump_scores: list[tuple[str, float]] = []
    for j, fname in enumerate(feature_names):
        dt = DecisionTreeClassifier(max_depth=1, random_state=seed)
        dt.fit(xt_sub[:, [j]], yt_sub)
        acc_j = float(accuracy_score(ye_sub, dt.predict(xe_sub[:, [j]])))
        stump_scores.append((fname, acc_j))
    stump_scores.sort(key=lambda item: item[1], reverse=True)
    top_feat, max_stump_acc = stump_scores[0] if stump_scores else ("none", 0.0)
    flagged_stumps = [
        {"feature": f, "stump_acc": round(a, 4)}
        for f, a in stump_scores
        if a >= stump_acc_threshold
    ]

    # Shuffled-label sanity test averaged over 3 random label permutations
    shuf_accs: list[float] = []
    shuf_f1s: list[float] = []
    for offset in range(3):
        perm_rng = np.random.RandomState(seed + 101 * (offset + 1))
        y_shuffled = perm_rng.permutation(yt_sub)
        clf_shuf = LogisticRegression(C=0.01, max_iter=500, random_state=seed + offset)
        try:
            clf_shuf.fit(xt_sub, y_shuffled)
            shuf_pred = clf_shuf.predict(xe_sub)
        except Exception:
            maj_cls = int(np.bincount(y_shuffled).argmax())
            shuf_pred = np.full_like(ye_sub, maj_cls)
        shuf_accs.append(float(accuracy_score(ye_sub, shuf_pred)))
        _, _, f1_i, _ = precision_recall_fscore_support(
            ye_sub, shuf_pred, average="macro", zero_division=0
        )
        shuf_f1s.append(float(f1_i))
    shuffled_acc = float(np.mean(shuf_accs))
    shuffled_f1 = float(np.mean(shuf_f1s))

    # Check near-duplicate proximity across train/test on a fast random subset
    from sklearn.neighbors import NearestNeighbors

    nn_sample_n = min(1000, len(xe_sub))
    near_dup_frac = 0.0
    if nn_sample_n > 0 and len(xt_sub) > 0:
        nn = NearestNeighbors(n_neighbors=1).fit(xt_sub)
        dists, _ = nn.kneighbors(xe_sub[:nn_sample_n])
        near_dup_frac = float(np.mean(dists[:, 0] < 1e-2))

    _, counts = np.unique(y_test, return_counts=True)
    n_cls = max(len(counts), 2)
    majority_acc = float(np.max(counts) / max(len(y_test), 1))
    shuffled_ok = (shuffled_f1 <= (1.0 / n_cls) + 0.15) and (
        shuffled_acc <= max(majority_acc + 0.12, (1.0 / n_cls) + 0.18)
    )

    # Mutual information ranking
    mi_vals = mutual_info_classif(xt_sub, yt_sub, random_state=seed)
    mi_ranked = sorted(zip(feature_names, mi_vals, strict=True), key=lambda x: x[1], reverse=True)
    top_mi = [{"feature": f, "mi": round(float(v), 5)} for f, v in mi_ranked[:15]]

    # Train vs test range divergence check
    tr_min = np.min(x_train, axis=0)
    tr_max = np.max(x_train, axis=0)
    te_min = np.min(x_test, axis=0)
    te_max = np.max(x_test, axis=0)
    span = np.maximum(tr_max - tr_min, 1e-6)
    range_shifts: list[str] = []
    for j, fname in enumerate(feature_names):
        if te_max[j] > tr_max[j] + 3.0 * span[j] or te_min[j] < tr_min[j] - 3.0 * span[j]:
            range_shifts.append(fname)

    findings: list[str] = []
    if resample_before_split:
        findings.append(
            "Resampling (SMOTE) ran BEFORE train/test split — synthetic neighbors leak."
        )
    if overlap_cnt > 0:
        findings.append(
            f"Cross-split duplicate leakage: {overlap_cnt} test rows ({overlap_rate:.2%}) "
            f"also appear identically in train."
        )
    if flagged_stumps:
        findings.append(
            f"{len(flagged_stumps)} single feature(s) exceed {stump_acc_threshold:.0%} "
            f"stump accuracy (top={top_feat}: {max_stump_acc:.2%})."
        )
    if not shuffled_ok:
        findings.append(
            f"Shuffled-label sanity failed: acc={shuffled_acc:.3f} vs majority={majority_acc:.3f}."
        )
    if range_shifts:
        findings.append(f"{len(range_shifts)} feature(s) exhibit >3x span shift in test split.")

    passed = (overlap_cnt == 0) and shuffled_ok and (not resample_before_split)

    return LeakageAuditReport(
        mode=mode,
        passed=passed,
        train_rows=int(len(x_train)),
        test_rows=int(len(x_test)),
        exact_cross_split_duplicates=int(overlap_cnt),
        cross_split_overlap_rate=round(float(overlap_rate), 6),
        max_single_feature_stump_acc=round(float(max_stump_acc), 6),
        top_single_feature=top_feat,
        flagged_single_features=flagged_stumps,
        shuffled_label_acc=round(float(shuffled_acc), 6),
        shuffled_macro_f1=round(float(shuffled_f1), 6),
        majority_baseline_acc=round(float(majority_acc), 6),
        shuffled_sanity_passed=shuffled_ok,
        top_mi_features=top_mi,
        range_shift_features=range_shifts,
        findings=findings,
        resample_before_split_flag=resample_before_split,
        near_duplicate_fraction=round(near_dup_frac, 6),
    )

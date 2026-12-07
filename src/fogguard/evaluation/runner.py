"""Evaluation runner: paper_faithful vs honest comparison, ablations, LOAO, and plots."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
import torch

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from fogguard.evaluation.audits import run_leakage_audits
from fogguard.evaluation.metrics import bootstrap_metric_ci, mcnemar_test
from fogguard.evaluation.openset import evaluate_openset_rejection
from fogguard.models.neural import build_neural_model
from fogguard.training.pipeline import (
    ExperimentConfig,
    load_experiment_config,
    prepare_splits,
    run_training,
)


def _save_confusion_plot(
    cm: list[list[int]], classes: list[str], out_path: Path, title: str
) -> None:
    arr = np.asarray(cm, dtype=np.float64)
    norm = arr / np.maximum(arr.sum(axis=1, keepdims=True), 1.0)
    n = len(classes)
    fig, ax = plt.subplots(figsize=(max(5.0, 0.7 * n + 2.5), max(4.5, 0.6 * n + 2.0)))
    ax.imshow(norm, cmap="Blues", vmin=0.0, vmax=1.0)
    ax.set_xticks(range(n), classes, rotation=45, ha="right", fontsize=8)
    ax.set_yticks(range(n), classes, fontsize=8)
    for i in range(n):
        for j in range(n):
            ax.text(
                j,
                i,
                str(int(arr[i, j])),
                ha="center",
                va="center",
                color="white" if norm[i, j] > 0.5 else "black",
                fontsize=7,
            )
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=140)
    plt.close(fig)


def _save_calibration_plot(bins: list[dict[str, float]], out_path: Path, title: str) -> None:
    confs = [b["conf"] for b in bins if b["count"] > 0]
    accs = [b["acc"] for b in bins if b["count"] > 0]
    fig, ax = plt.subplots(figsize=(5.2, 4.5))
    ax.plot([0, 1], [0, 1], "--", color="gray", label="Perfect calibration")
    if confs:
        ax.plot(confs, accs, "o-", color="#2563eb", label="Model reliability")
    ax.set_xlabel("Mean Predicted Confidence")
    ax.set_ylabel("Empirical Accuracy")
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=140)
    plt.close(fig)


def run_single_eval(config: ExperimentConfig) -> dict[str, Any]:
    """Run training+evaluation across configured seeds and generate plots + summary."""
    seed_runs: list[dict[str, Any]] = []
    out_root = Path(config.output_dir)
    for s in config.seeds:
        cfg_s = config.model_copy(
            update={"seed": s, "output_dir": os.fspath(out_root / f"seed_{s}")}
        )
        seed_runs.append(run_training(cfg_s))

    accs = [float(r["metrics"]["accuracy"]) for r in seed_runs]
    f1s = [float(r["metrics"]["macro_f1"]) for r in seed_runs]
    mccs = [float(r["metrics"]["mcc"]) for r in seed_runs]
    eces = [float(r["metrics"]["ece"]) for r in seed_runs]
    fprs95 = [float(r["metrics"]["fpr_at_95_recall"]) for r in seed_runs]
    rocs = [
        float(r["metrics"]["roc_auc_ovr"])
        for r in seed_runs
        if r["metrics"]["roc_auc_ovr"] is not None
    ]
    prs = [
        float(r["metrics"]["pr_auc_ovr"])
        for r in seed_runs
        if r["metrics"]["pr_auc_ovr"] is not None
    ]

    first = seed_runs[0]
    first_preds_npz = Path(first["artifact_dir"]) / "test_predictions.npz"
    bootstrap_f1_ci: dict[str, float] = {}
    if first_preds_npz.exists():
        loaded = np.load(first_preds_npz)
        bootstrap_f1_ci = bootstrap_metric_ci(
            loaded["y_true"], loaded["y_pred"], metric="macro_f1", n_boot=200, seed=config.seed
        )

    _save_confusion_plot(
        first["metrics"]["confusion_matrix"],
        list(first["metrics"].get("per_class", {}).keys()),
        out_root / "confusion_matrix.png",
        f"{config.name} ({config.model}, {config.mode})",
    )
    _save_calibration_plot(
        first["metrics"]["reliability_bins"],
        out_root / "calibration.png",
        f"Reliability Diagram ({config.name})",
    )

    agg = {
        "experiment": config.name,
        "mode": config.mode,
        "model": config.model,
        "profile": config.profile,
        "seeds": config.seeds,
        "is_synthetic": first["is_synthetic"],
        "data_origin": first["data_origin"],
        "accuracy_mean": round(float(np.mean(accs)), 6),
        "accuracy_std": round(float(np.std(accs)), 6),
        "macro_f1_mean": round(float(np.mean(f1s)), 6),
        "macro_f1_std": round(float(np.std(f1s)), 6),
        "mcc_mean": round(float(np.mean(mccs)), 6),
        "mcc_std": round(float(np.std(mccs)), 6),
        "ece_mean": round(float(np.mean(eces)), 6),
        "ece_std": round(float(np.std(eces)), 6),
        "fpr_at_95_recall_mean": round(float(np.mean(fprs95)), 6),
        "roc_auc_ovr_mean": round(float(np.mean(rocs)), 6) if rocs else None,
        "pr_auc_ovr_mean": round(float(np.mean(prs)), 6) if prs else None,
        "bootstrap_macro_f1_ci": bootstrap_f1_ci,
        "leakage_audit": first["leakage_audit"],
        "first_run": first,
        "generated_at": datetime.now(UTC).isoformat(),
    }
    (out_root / "eval_summary.json").write_text(json.dumps(agg, indent=2), encoding="utf-8")
    return agg


def run_loao_openset(
    base_config: ExperimentConfig,
    *,
    out_dir: Path,
    epochs: int = 4,
) -> dict[str, Any]:
    """True Leave-One-Attack-Out open-set evaluation: exclude an attack class from train & val."""
    splits = prepare_splits(base_config.model_copy(update={"smote_in_train_only": False}))
    if len(splits.classes) < 3:
        return {}

    benign_idx = next(
        (i for i, c in enumerate(splits.classes) if c.strip().lower() in ("benign", "normal")),
        0,
    )
    attack_indices = [i for i in range(len(splits.classes)) if i != benign_idx]
    ood_cls = attack_indices[-1]
    ood_name = splits.classes[ood_cls]

    tr_mask = splits.y_train != ood_cls
    val_mask = splits.y_val != ood_cls
    x_tr_id = splits.x_train[tr_mask]
    y_tr_id = np.where(
        splits.y_train[tr_mask] > ood_cls, splits.y_train[tr_mask] - 1, splits.y_train[tr_mask]
    )
    x_val_id = splits.x_val[val_mask]

    n_known_classes = len(splits.classes) - 1
    model = build_neural_model(
        "dcnn_bilstm",
        num_features=len(splits.feature_names),
        num_classes=n_known_classes,
    )
    optimizer = torch.optim.Adam(model.parameters(), lr=base_config.lr)
    criterion = torch.nn.CrossEntropyLoss()
    ds = torch.utils.data.TensorDataset(
        torch.tensor(x_tr_id, dtype=torch.float32),
        torch.tensor(y_tr_id, dtype=torch.long),
    )
    loader = torch.utils.data.DataLoader(ds, batch_size=base_config.batch_size, shuffle=True)
    for _ in range(max(1, epochs)):
        model.train()
        for xb, yb in loader:
            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()

    x_test_id = splits.x_test[splits.y_test != ood_cls][:2000]
    x_test_ood = splits.x_test[splits.y_test == ood_cls][:2000]
    if len(x_test_id) < 10 or len(x_test_ood) < 5:
        return {}

    res = evaluate_openset_rejection(
        model,
        x_test_id,
        x_test_ood,
        x_id_val=x_val_id[:2000],
        method="energy",
    )
    res["held_out_attack_class"] = ood_name
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "loao_openset.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    return res


def run_paper_vs_honest_comparison(
    dataset: str,
    *,
    out_dir: Path = Path("artifacts/eval"),
    max_rows: int | None = None,
    epochs: int | None = None,
    seeds: list[int] | None = None,
) -> dict[str, Any]:
    """Compare paper_faithful vs honest and all model/baseline ablations."""
    exp_dir = Path("configs/experiments")
    if dataset == "cicids2018":
        pf_cfg = load_experiment_config(exp_dir / "cicids2018_paper_faithful.yaml")
        hon_cfg = load_experiment_config(exp_dir / "cicids2018_honest.yaml")
    elif dataset == "edgeiiot":
        pf_cfg = load_experiment_config(exp_dir / "edgeiiot_paper_faithful.yaml")
        hon_cfg = load_experiment_config(exp_dir / "edgeiiot_honest.yaml")
    else:
        raise ValueError("dataset must be 'cicids2018' or 'edgeiiot'")

    overrides: dict[str, Any] = {}
    if max_rows is not None:
        overrides["max_rows"] = max_rows
    if epochs is not None:
        overrides["epochs"] = epochs
    if seeds is not None:
        overrides["seeds"] = seeds

    comp_dir = out_dir / dataset
    comp_dir.mkdir(parents=True, exist_ok=True)

    runs: list[dict[str, Any]] = []
    configs_to_run: list[tuple[str, ExperimentConfig]] = [
        (
            "paper_faithful:dcnn_bilstm",
            pf_cfg.model_copy(
                update={**overrides, "output_dir": str(comp_dir / "paper_faithful_dcnn_bilstm")}
            ),
        ),
        (
            "honest:dcnn_bilstm",
            hon_cfg.model_copy(
                update={**overrides, "output_dir": str(comp_dir / "honest_dcnn_bilstm")}
            ),
        ),
        (
            "honest:dcnn_bilstm_attn",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_attn",
                    "model": "dcnn_bilstm_attn",
                    "output_dir": str(comp_dir / "honest_dcnn_bilstm_attn"),
                }
            ),
        ),
        (
            "honest:dnn",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_dnn",
                    "model": "dnn",
                    "output_dir": str(comp_dir / "honest_dnn"),
                }
            ),
        ),
        (
            "honest:cnn",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_cnn",
                    "model": "cnn",
                    "output_dir": str(comp_dir / "honest_cnn"),
                }
            ),
        ),
        (
            "honest:ae",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_ae",
                    "model": "ae",
                    "output_dir": str(comp_dir / "honest_ae"),
                }
            ),
        ),
        (
            "honest:lstm",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_lstm",
                    "model": "lstm",
                    "output_dir": str(comp_dir / "honest_lstm"),
                }
            ),
        ),
        (
            "honest:random_forest",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_rf",
                    "model": "random_forest",
                    "seeds": [42],
                    "output_dir": str(comp_dir / "honest_rf"),
                }
            ),
        ),
        (
            "honest:lightgbm",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_lgbm",
                    "model": "lightgbm",
                    "seeds": [42],
                    "output_dir": str(comp_dir / "honest_lgbm"),
                }
            ),
        ),
        (
            "honest:logistic_regression",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_logreg",
                    "model": "logistic_regression",
                    "seeds": [42],
                    "output_dir": str(comp_dir / "honest_logreg"),
                }
            ),
        ),
        (
            "honest:isolation_forest",
            hon_cfg.model_copy(
                update={
                    **overrides,
                    "name": f"{dataset}_honest_isoforest",
                    "model": "isolation_forest",
                    "seeds": [42],
                    "output_dir": str(comp_dir / "honest_isoforest"),
                }
            ),
        ),
    ]

    for label, cfg in configs_to_run:
        res = run_single_eval(cfg)
        res["comparison_label"] = label
        runs.append(res)

    pf_res = runs[0]
    hon_res = runs[1]
    attn_res = runs[2]

    # Paired McNemar test on shared honest test set (dcnn_bilstm vs dcnn_bilstm_attn)
    mcnemar_attn: dict[str, float] = {}
    hon_npz = Path(hon_res["first_run"]["artifact_dir"]) / "test_predictions.npz"
    attn_npz = Path(attn_res["first_run"]["artifact_dir"]) / "test_predictions.npz"
    if hon_npz.exists() and attn_npz.exists():
        d1 = np.load(hon_npz)
        d2 = np.load(attn_npz)
        if len(d1["y_true"]) == len(d2["y_true"]) and np.array_equal(d1["y_true"], d2["y_true"]):
            mcnemar_attn = mcnemar_test(d1["y_true"], d1["y_pred"], d2["y_pred"])

    inflation_diff = {
        "accuracy_gap": round(pf_res["accuracy_mean"] - hon_res["accuracy_mean"], 6),
        "macro_f1_gap": round(pf_res["macro_f1_mean"] - hon_res["macro_f1_mean"], 6),
        "paper_faithful_cross_split_duplicates": pf_res["leakage_audit"][
            "exact_cross_split_duplicates"
        ],
        "honest_cross_split_duplicates": hon_res["leakage_audit"]["exact_cross_split_duplicates"],
        "paper_faithful_audit_passed": pf_res["leakage_audit"]["passed"],
        "honest_audit_passed": hon_res["leakage_audit"]["passed"],
    }

    openset_summary = run_loao_openset(
        hon_cfg.model_copy(update=overrides),
        out_dir=comp_dir,
        epochs=min(4, epochs or hon_cfg.epochs),
    )

    report = {
        "dataset": dataset,
        "is_synthetic": pf_res["is_synthetic"],
        "data_origin": pf_res["data_origin"],
        "inflation_diff": inflation_diff,
        "mcnemar_dcnn_bilstm_vs_attn": mcnemar_attn,
        "openset_loao_energy_eval": openset_summary,
        "runs": runs,
        "generated_at": datetime.now(UTC).isoformat(),
    }
    (comp_dir / "comparison_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        f"# {dataset.upper()} — Paper-Faithful vs Honest Evaluation Report",
        "",
        f"- **Data origin**: `{pf_res['data_origin']}` (synthetic={pf_res['is_synthetic']})",
        f"- **Paper-faithful cross-split duplicates**: "
        f"{inflation_diff['paper_faithful_cross_split_duplicates']}",
        f"- **Honest cross-split duplicates**: {inflation_diff['honest_cross_split_duplicates']}",
        f"- **Accuracy gap (paper_faithful - honest)**: {inflation_diff['accuracy_gap']:+.4f}",
        f"- **Macro-F1 gap (paper_faithful - honest)**: {inflation_diff['macro_f1_gap']:+.4f}",
        f"- **McNemar (DCNNBiLSTM vs +Attn)**: `{mcnemar_attn}`",
        f"- **Open-set LOAO Energy Eval**: `{openset_summary}`",
        "",
        "| Run | Mode | Acc (mean±std) | Macro-F1 (mean±std) | MCC (mean±std) | "
        "PR-AUC | ROC-AUC | FPR@95 | ECE | Audit Passed |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in runs:
        pr = f"{r['pr_auc_ovr_mean']:.4f}" if r.get("pr_auc_ovr_mean") is not None else "n/a"
        roc = f"{r['roc_auc_ovr_mean']:.4f}" if r.get("roc_auc_ovr_mean") is not None else "n/a"
        md.append(
            f"| {r['comparison_label']} | {r['mode']} | "
            f"{r['accuracy_mean']:.4f}±{r['accuracy_std']:.4f} | "
            f"{r['macro_f1_mean']:.4f}±{r['macro_f1_std']:.4f} | "
            f"{r['mcc_mean']:.4f}±{r['mcc_std']:.4f} | "
            f"{pr} | {roc} | {r['fpr_at_95_recall_mean']:.4f} | "
            f"{r['ece_mean']:.4f} | {r['leakage_audit']['passed']} |"
        )
    (comp_dir / "comparison_report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return report


def audit_config_splits(config: ExperimentConfig) -> dict[str, Any]:
    """Prepare splits for config and run leakage audits without full training."""
    splits = prepare_splits(config)
    rep = run_leakage_audits(
        splits.x_train,
        splits.y_train,
        splits.x_test,
        splits.y_test,
        splits.feature_names,
        mode=config.mode,
        resample_before_split=config.resample_before_split,
        seed=config.seed,
    )
    return {
        "config": config.name,
        "mode": config.mode,
        "is_synthetic": splits.is_synthetic,
        "data_origin": splits.data_origin,
        **rep.to_dict(),
    }

"""Optuna hyperparameter optimization restricted strictly to honest configurations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import optuna

from fogguard.training.pipeline import ExperimentConfig, run_training


def run_optuna_sweep(
    base_config: ExperimentConfig,
    *,
    n_trials: int = 5,
) -> dict[str, Any]:
    """Run Optuna hyperparameter search on honest mode only using validation macro-F1."""
    if base_config.mode != "honest":
        raise ValueError("Optuna hyperparameter sweeps are permitted ONLY on mode='honest'.")

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    study = optuna.create_study(
        direction="maximize", sampler=optuna.samplers.TPESampler(seed=base_config.seed)
    )

    def objective(trial: optuna.Trial) -> float:
        lr = trial.suggest_float("lr", 1e-4, 2e-3, log=True)
        batch_size = trial.suggest_categorical("batch_size", [128, 256, 512])
        cfg = base_config.model_copy(
            update={
                "lr": lr,
                "batch_size": int(batch_size),
                "output_dir": str(Path(base_config.output_dir) / f"trial_{trial.number}"),
            }
        )
        res = run_training(cfg, log_mlflow=False)
        return float(res["best_val_macro_f1"])

    study.optimize(objective, n_trials=n_trials)
    return {
        "best_val_macro_f1": round(float(study.best_value), 6),
        "best_params": dict(study.best_params),
        "n_trials": n_trials,
    }

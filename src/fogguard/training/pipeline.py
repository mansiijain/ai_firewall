"""Config-driven, reproducible training pipeline with leakage guards and MLflow tracking."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import random
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as fn
import yaml
from imblearn.over_sampling import SMOTE
from pydantic import BaseModel, Field
from safetensors.torch import save_file as save_safetensors
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from torch.utils.data import DataLoader, TensorDataset

from fogguard.data.contracts import FeatureContract, load_contract
from fogguard.data.loaders import load_parquet_dataset
from fogguard.evaluation.audits import run_leakage_audits
from fogguard.evaluation.metrics import compute_classification_metrics
from fogguard.models.baselines import build_baseline_model
from fogguard.models.neural import MODEL_REGISTRY, AutoencoderIDS, build_neural_model


class ExperimentConfig(BaseModel):
    """Pydantic experiment configuration shared across training and evaluation."""

    name: str = "experiment"
    mode: Literal["paper_faithful", "honest"] = "honest"
    dataset_parquet: str
    profile: str = "cicflow-v1"
    model: str = "dcnn_bilstm"
    seed: int = 42
    seeds: list[int] = Field(default_factory=lambda: [42])
    split_strategy: Literal["stratified", "temporal", "group_dedup"] = "group_dedup"
    test_size: float = 0.25
    val_size: float = 0.15
    deduplicate_before_split: bool = True
    resample_before_split: bool = False
    smote_in_train_only: bool = True
    smote_max_samples_per_class: int | None = 25000
    drop_paper_fields: bool = True
    drop_shortcuts: bool = False
    max_rows: int | None = None
    epochs: int = 8
    batch_size: int = 512
    lr: float = 1e-4
    class_weight: bool = True
    focal_loss: bool = False
    grad_clip: float = 1.0
    early_stopping_patience: int = 4
    clip_z: float | None = 10.0
    mixed_precision: bool = True
    mlflow_tracking_uri: str = "sqlite:///artifacts/mlflow.db"
    output_dir: str = "artifacts/runs/default"

    def config_hash(self) -> str:
        canonical = json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_experiment_config(path: Path | str) -> ExperimentConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return ExperimentConfig.model_validate(data)


class FocalLoss(nn.Module):
    """Multi-class Focal Loss for severe class imbalance."""

    def __init__(self, weight: torch.Tensor | None = None, gamma: float = 2.0) -> None:
        super().__init__()
        self.weight = weight
        self.gamma = gamma

    def forward(self, logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        ce = fn.cross_entropy(logits, targets, weight=self.weight, reduction="none")
        pt = torch.exp(-ce)
        return (((1.0 - pt) ** self.gamma) * ce).mean()


@dataclass
class PreparedSplits:
    """Prepared splits, encoders, feature names, and dataset provenance."""

    x_train: np.ndarray
    y_train: np.ndarray
    x_val: np.ndarray
    y_val: np.ndarray
    x_test: np.ndarray
    y_test: np.ndarray
    feature_names: list[str]
    classes: list[str]
    scaler_mean: list[float]
    scaler_scale: list[float]
    is_synthetic: bool
    data_origin: str
    contract_digest: str


def set_deterministic_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def _git_commit() -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        return "unknown"
    try:
        out = subprocess.check_output(  # noqa: S603
            [git_bin, "rev-parse", "--short", "HEAD"], stderr=subprocess.DEVNULL
        )
        return out.decode("utf-8").strip()
    except Exception:
        return "unknown"


def _apply_smote_safely(
    x: np.ndarray,
    y: np.ndarray,
    *,
    seed: int,
    max_per_class: int | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Fit SMOTE on the given split with safe k_neighbors and optional minority cap."""
    vals, counts = np.unique(y, return_counts=True)
    if len(vals) < 2 or np.min(counts) < 2:
        return x, y
    k = min(5, int(np.min(counts)) - 1)
    if k < 1:
        return x, y
    majority = int(np.max(counts))
    target_cap = min(majority, max_per_class) if max_per_class else majority
    sampling_strategy = {
        int(cls_id): max(int(cnt), target_cap)
        for cls_id, cnt in zip(vals, counts, strict=True)
        if int(cnt) < target_cap
    }
    if not sampling_strategy:
        return x, y
    smote = SMOTE(k_neighbors=k, sampling_strategy=sampling_strategy, random_state=seed)
    x_res, y_res = smote.fit_resample(x, y)
    return np.asarray(x_res, dtype=np.float32), np.asarray(y_res, dtype=np.int64)


def prepare_splits(config: ExperimentConfig) -> PreparedSplits:
    """Load Parquet, extract contracted features, and build honest or paper_faithful splits."""
    contract: FeatureContract = load_contract(config.profile)
    pq_path = Path(config.dataset_parquet)
    if pq_path.suffix.lower() == ".parquet":
        df, meta = load_parquet_dataset(pq_path)
    else:
        df = pd.read_csv(pq_path, low_memory=False, encoding="latin-1")
        meta = {}

    is_synthetic = bool(meta.get("is_synthetic", False))
    data_origin = str(meta.get("data_origin", "unknown"))
    df = contract.canonicalize_dataframe(df)

    # Proportional stratified subsample preserving real prevalence (with rare-class floor)
    label_col = contract.label_column
    if config.split_strategy == "temporal" and "Timestamp" in df.columns:
        ts_parsed = pd.to_datetime(df["Timestamp"], dayfirst=True, errors="coerce")
        df = df.assign(_parsed_ts=ts_parsed).sort_values("_parsed_ts", kind="mergesort")
        df = df.drop(columns=["_parsed_ts"]).reset_index(drop=True)

    if config.max_rows and len(df) > config.max_rows:
        if config.split_strategy == "temporal" and "Timestamp" in df.columns:
            # Keep chronological order when subsampling for temporal split
            idx_step = np.linspace(0, len(df) - 1, num=config.max_rows, dtype=int)
            df = df.iloc[idx_step].reset_index(drop=True)
        else:
            frac = config.max_rows / float(len(df))
            parts = []
            rng = np.random.RandomState(config.seed)
            for _lbl, grp in df.groupby(label_col):
                take = min(len(grp), max(200, int(round(len(grp) * frac))))
                if take >= len(grp):
                    parts.append(grp)
                else:
                    parts.append(grp.sample(n=take, random_state=int(rng.randint(0, 10000))))
            df = pd.concat(parts, ignore_index=True)

    feat_names = contract.feature_names(
        include_paper_dropped=not config.drop_paper_fields,
        drop_shortcuts=config.drop_shortcuts,
        numeric_only=True,
    )
    feat_names = [f for f in feat_names if f in df.columns]

    # Guard against accidental leakage of timestamp/string columns
    x_df = df[feat_names].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    valid_mask = x_df.notna().all(axis=1)
    x_df = x_df.loc[valid_mask].reset_index(drop=True)
    y_raw = df.loc[valid_mask, label_col].astype(str).str.strip().reset_index(drop=True)

    if config.deduplicate_before_split:
        dedup_mask = ~x_df.round(6).duplicated(keep="first")
        x_df = x_df.loc[dedup_mask].reset_index(drop=True)
        y_raw = y_raw.loc[dedup_mask].reset_index(drop=True)

    # Drop classes with < 4 rows after deduplication so splits remain valid
    vc = y_raw.value_counts()
    keep_classes = set(vc[vc >= 4].index)
    cls_mask = y_raw.isin(keep_classes)
    x_df = x_df.loc[cls_mask].reset_index(drop=True)
    y_raw = y_raw.loc[cls_mask].reset_index(drop=True)

    encoder = LabelEncoder()
    y_all = np.asarray(encoder.fit_transform(y_raw), dtype=np.int64)
    x_all = x_df.to_numpy(dtype=np.float32)
    classes = [str(c) for c in encoder.classes_]

    # Optional leaky paper_faithful resampling BEFORE split (Edge-IIoTset hypothesis demo)
    if config.mode == "paper_faithful" and config.resample_before_split:
        x_all, y_all = _apply_smote_safely(
            x_all, y_all, seed=config.seed, max_per_class=config.smote_max_samples_per_class
        )

    if config.split_strategy == "temporal" and "Timestamp" in df.columns:
        n = len(x_all)
        n_test = max(1, int(round(n * config.test_size)))
        n_train_full = n - n_test
        n_val = max(1, int(round(n_train_full * config.val_size)))
        x_tr, y_tr = x_all[: n_train_full - n_val], y_all[: n_train_full - n_val]
        x_val, y_val = (
            x_all[n_train_full - n_val : n_train_full],
            y_all[n_train_full - n_val : n_train_full],
        )
        x_te, y_te = x_all[n_train_full:], y_all[n_train_full:]
    elif config.split_strategy == "group_dedup" and not config.resample_before_split:
        if config.deduplicate_before_split:
            # Rows are already deduplicated on feature space; stratify directly
            x_tr_full, x_te, y_tr_full, y_te = train_test_split(
                x_all, y_all, test_size=config.test_size, stratify=y_all, random_state=config.seed
            )
        else:
            groups = pd.util.hash_pandas_object(
                pd.DataFrame(np.round(x_all, 6)), index=False
            ).to_numpy()
            n_splits = max(2, min(5, int(round(1.0 / max(config.test_size, 0.1)))))
            sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=config.seed)
            tr_full_idx, te_idx = next(sgkf.split(x_all, y_all, groups=groups))
            x_tr_full, y_tr_full = x_all[tr_full_idx], y_all[tr_full_idx]
            x_te, y_te = x_all[te_idx], y_all[te_idx]
        tr_idx, val_idx = train_test_split(
            np.arange(len(y_tr_full)),
            test_size=config.val_size,
            stratify=y_tr_full,
            random_state=config.seed,
        )
        x_tr, y_tr = x_tr_full[tr_idx], y_tr_full[tr_idx]
        x_val, y_val = x_tr_full[val_idx], y_tr_full[val_idx]
    else:
        x_tr_full, x_te, y_tr_full, y_te = train_test_split(
            x_all, y_all, test_size=config.test_size, stratify=y_all, random_state=config.seed
        )
        x_tr, x_val, y_tr, y_val = train_test_split(
            x_tr_full,
            y_tr_full,
            test_size=config.val_size,
            stratify=y_tr_full,
            random_state=config.seed,
        )

    # Fit scaler strictly on training split
    scaler = StandardScaler()
    x_tr_s = scaler.fit_transform(x_tr).astype(np.float32)
    x_val_s = scaler.transform(x_val).astype(np.float32)
    x_te_s = scaler.transform(x_te).astype(np.float32)

    if config.clip_z is not None:
        x_tr_s = np.clip(x_tr_s, -config.clip_z, config.clip_z)
        x_val_s = np.clip(x_val_s, -config.clip_z, config.clip_z)
        x_te_s = np.clip(x_te_s, -config.clip_z, config.clip_z)

    # Guard against post-clipping hash collisions across splits in honest mode
    if config.deduplicate_before_split:
        tr_hashes = {
            hashlib.blake2b(np.round(r.astype(np.float64), 6).tobytes(), digest_size=16).digest()
            for r in x_tr_s
        }
        keep_val = np.array(
            [
                hashlib.blake2b(
                    np.round(r.astype(np.float64), 6).tobytes(), digest_size=16
                ).digest()
                not in tr_hashes
                for r in x_val_s
            ],
            dtype=bool,
        )
        keep_te = np.array(
            [
                hashlib.blake2b(
                    np.round(r.astype(np.float64), 6).tobytes(), digest_size=16
                ).digest()
                not in tr_hashes
                for r in x_te_s
            ],
            dtype=bool,
        )
        if np.any(keep_val):
            x_val_s, y_val = x_val_s[keep_val], y_val[keep_val]
        if np.any(keep_te):
            x_te_s, y_te = x_te_s[keep_te], y_te[keep_te]

    # In honest mode, SMOTE fits strictly inside the scaled training fold only
    if config.smote_in_train_only and not config.resample_before_split:
        x_tr_s, y_tr = _apply_smote_safely(
            x_tr_s, y_tr, seed=config.seed, max_per_class=config.smote_max_samples_per_class
        )

    return PreparedSplits(
        x_train=x_tr_s,
        y_train=y_tr,
        x_val=x_val_s,
        y_val=y_val,
        x_test=x_te_s,
        y_test=y_te,
        feature_names=feat_names,
        classes=classes,
        scaler_mean=[float(v) for v in scaler.mean_],
        scaler_scale=[float(v) for v in scaler.scale_],
        is_synthetic=is_synthetic,
        data_origin=data_origin,
        contract_digest=contract.contract_digest(),
    )


def _predict_neural_probs(
    model: nn.Module, x: np.ndarray, device: torch.device, batch_size: int = 2048
) -> np.ndarray:
    model.eval()
    probs: list[np.ndarray] = []
    with torch.no_grad():
        for i in range(0, len(x), batch_size):
            xb = torch.tensor(x[i : i + batch_size], dtype=torch.float32, device=device)
            logits = model(xb)
            probs.append(torch.softmax(logits, dim=1).cpu().numpy())
    return np.vstack(probs)


def run_training(config: ExperimentConfig, *, log_mlflow: bool = True) -> dict[str, Any]:
    """Run one deterministic training + audit + evaluation job with pickle-free outputs."""
    set_deterministic_seed(config.seed)
    splits = prepare_splits(config)
    out_dir = Path(config.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    audit_report = run_leakage_audits(
        splits.x_train,
        splits.y_train,
        splits.x_test,
        splits.y_test,
        splits.feature_names,
        mode=config.mode,
        resample_before_split=config.resample_before_split,
        seed=config.seed,
    )

    n_feat = len(splits.feature_names)
    n_cls = len(splits.classes)
    model_key = config.model.strip().lower()
    t0 = time.perf_counter()

    if model_key in MODEL_REGISTRY:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        model = build_neural_model(model_key, num_features=n_feat, num_classes=n_cls).to(device)
        train_ds = TensorDataset(
            torch.tensor(splits.x_train, dtype=torch.float32),
            torch.tensor(splits.y_train, dtype=torch.long),
        )
        train_loader = DataLoader(train_ds, batch_size=config.batch_size, shuffle=True)

        weights_t: torch.Tensor | None = None
        if config.class_weight:
            cnts = torch.bincount(torch.tensor(splits.y_train), minlength=n_cls).float()
            weights_t = (cnts.sum() / (n_cls * cnts.clamp(min=1))).clamp(max=15.0).to(device)

        criterion: nn.Module = (
            FocalLoss(weight=weights_t)
            if config.focal_loss
            else nn.CrossEntropyLoss(weight=weights_t)
        )
        optimizer = torch.optim.Adam(model.parameters(), lr=config.lr)
        use_amp = config.mixed_precision and device.type == "cuda"
        grad_scaler = torch.amp.GradScaler("cuda") if use_amp else None

        best_val_f1 = -1.0
        best_state = copy.deepcopy({k: v.cpu() for k, v in model.state_dict().items()})
        stale = 0
        history: list[dict[str, float]] = []

        for epoch in range(1, config.epochs + 1):
            model.train()
            epoch_loss = 0.0
            for xb, yb in train_loader:
                xb, yb = xb.to(device), yb.to(device)
                optimizer.zero_grad()
                if use_amp and grad_scaler is not None:
                    with torch.amp.autocast("cuda"):
                        logits = model(xb)
                        loss = criterion(logits, yb)
                        if isinstance(model, AutoencoderIDS):
                            _, recon = model.encode_and_reconstruct(xb)
                            loss = loss + 0.1 * fn.mse_loss(recon, xb)
                    grad_scaler.scale(loss).backward()
                    if config.grad_clip > 0:
                        grad_scaler.unscale_(optimizer)
                        nn.utils.clip_grad_norm_(model.parameters(), config.grad_clip)
                    grad_scaler.step(optimizer)
                    grad_scaler.update()
                else:
                    logits = model(xb)
                    loss = criterion(logits, yb)
                    if isinstance(model, AutoencoderIDS):
                        _, recon = model.encode_and_reconstruct(xb)
                        loss = loss + 0.1 * fn.mse_loss(recon, xb)
                    loss.backward()
                    if config.grad_clip > 0:
                        nn.utils.clip_grad_norm_(model.parameters(), config.grad_clip)
                    optimizer.step()
                epoch_loss += float(loss.item()) * len(xb)

            val_prob = _predict_neural_probs(model, splits.x_val, device)
            val_metrics = compute_classification_metrics(splits.y_val, val_prob, splits.classes)
            val_f1 = float(val_metrics["macro_f1"])
            history.append(
                {
                    "epoch": float(epoch),
                    "loss": round(epoch_loss / max(len(splits.x_train), 1), 6),
                    "val_acc": float(val_metrics["accuracy"]),
                    "val_macro_f1": val_f1,
                }
            )
            if val_f1 > best_val_f1:
                best_val_f1 = val_f1
                best_state = copy.deepcopy({k: v.cpu() for k, v in model.state_dict().items()})
                stale = 0
            else:
                stale += 1
                if stale >= config.early_stopping_patience:
                    break

        cpu_model = build_neural_model(model_key, num_features=n_feat, num_classes=n_cls)
        cpu_model.load_state_dict(best_state)
        cpu_model.eval()

        weights_file = out_dir / "model.safetensors"
        save_safetensors(cpu_model.state_dict(), os.fspath(weights_file))
        test_prob = _predict_neural_probs(cpu_model, splits.x_test, torch.device("cpu"))
        hardware = (
            torch.cuda.get_device_name(0) if torch.cuda.is_available() else platform.processor()
        )
    else:
        benign_idx = next(
            (i for i, c in enumerate(splits.classes) if c.strip().lower() in ("benign", "normal")),
            0,
        )
        baseline = build_baseline_model(model_key, seed=config.seed, benign_index=benign_idx)
        baseline.fit(splits.x_train, splits.y_train)
        test_prob = baseline.predict_proba(splits.x_test)
        weights_file = out_dir / "baseline_meta.json"
        weights_file.write_text(
            json.dumps({"model": model_key, "classes": splits.classes}, indent=2),
            encoding="utf-8",
        )
        history = []
        best_val_f1 = 0.0
        hardware = platform.processor() or platform.machine()

    train_seconds = time.perf_counter() - t0
    metrics = compute_classification_metrics(splits.y_test, test_prob, splits.classes)
    y_pred = np.argmax(test_prob, axis=1)
    np.savez_compressed(out_dir / "test_predictions.npz", y_true=splits.y_test, y_pred=y_pred)

    preprocessor = {
        "profile": config.profile,
        "contract_digest": splits.contract_digest,
        "model": model_key,
        "num_features": n_feat,
        "num_classes": n_cls,
        "feature_names": splits.feature_names,
        "classes": splits.classes,
        "mean": splits.scaler_mean,
        "scale": splits.scaler_scale,
        "clip_z": config.clip_z,
        "weights_file": weights_file.name,
    }
    (out_dir / "preprocessor.json").write_text(json.dumps(preprocessor, indent=2), encoding="utf-8")

    summary: dict[str, Any] = {
        "experiment": config.name,
        "mode": config.mode,
        "model": model_key,
        "profile": config.profile,
        "seed": config.seed,
        "config_hash": config.config_hash(),
        "config": config.model_dump(),
        "git_commit": _git_commit(),
        "executed_at": datetime.now(UTC).isoformat(),
        "hardware": hardware,
        "is_synthetic": splits.is_synthetic,
        "data_origin": splits.data_origin,
        "train_rows": int(len(splits.x_train)),
        "val_rows": int(len(splits.x_val)),
        "test_rows": int(len(splits.x_test)),
        "train_seconds": round(train_seconds, 3),
        "best_val_macro_f1": round(best_val_f1, 6),
        "metrics": metrics,
        "leakage_audit": audit_report.to_dict(),
        "history": history,
        "artifact_dir": os.fspath(out_dir),
    }
    (out_dir / "run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if log_mlflow:
        os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")
        os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE", "true")
        import mlflow

        mlflow.set_tracking_uri(config.mlflow_tracking_uri)
        mlflow.set_experiment(f"fogguard-{config.profile}")
        with mlflow.start_run(run_name=f"{config.name}-{model_key}-s{config.seed}"):
            mlflow.log_params(
                {
                    "mode": config.mode,
                    "model": model_key,
                    "seed": config.seed,
                    "config_hash": config.config_hash(),
                    "is_synthetic": splits.is_synthetic,
                    "n_features": n_feat,
                }
            )
            mlflow.log_metrics(
                {
                    "accuracy": float(metrics["accuracy"]),
                    "macro_f1": float(metrics["macro_f1"]),
                    "mcc": float(metrics["mcc"]),
                    "ece": float(metrics["ece"]),
                    "train_seconds": float(train_seconds),
                    "cross_split_duplicates": float(audit_report.exact_cross_split_duplicates),
                }
            )
            mlflow.log_artifact(os.fspath(out_dir / "run_summary.json"))

    return summary

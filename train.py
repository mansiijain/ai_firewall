"""
SF-IDS - Step 2: Training + validation-based checkpointing + held-out test evaluation.

Usage:  python train.py --epochs 15 --art artifacts
"""
from __future__ import annotations

import argparse
import copy
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from torch.utils.data import DataLoader, TensorDataset

from model import DCNNBiLSTM

ART = "artifacts"


def evaluate(model: nn.Module, loader: DataLoader, device: torch.device):
    model.eval()
    preds, trues = [], []
    with torch.no_grad():
        for xb, yb in loader:
            preds.append(model(xb.to(device)).argmax(1).cpu())
            trues.append(yb)
    return torch.cat(trues).numpy(), torch.cat(preds).numpy()


def train_from_artifacts(
    *,
    art_dir: str = ART,
    epochs: int = 15,
    batch_size: int = 512,
    lr: float = 1e-3,
    weight_cap: float = 10.0,
    patience: int = 5,
    clip_z: float | None = None,
    save_plot: bool = True,
) -> dict:
    """Train DCNNBiLSTM using validation macro-F1 checkpointing and evaluate on held-out test set."""
    torch.manual_seed(42)
    art = Path(art_dir)
    data = torch.load(art / "dataset.pt", map_location="cpu", weights_only=True)
    meta = json.loads((art / "meta.json").read_text(encoding="utf-8"))
    classes = meta["classes"]

    X_train, y_train = data["X_train"], data["y_train"]
    if "X_val" in data and "y_val" in data:
        X_val, y_val = data["X_val"], data["y_val"]
    else:
        idx = np.arange(len(y_train))
        tr_i, va_i = train_test_split(
            idx, test_size=0.15, stratify=y_train.numpy(), random_state=42
        )
        X_val, y_val = X_train[va_i], y_train[va_i]
        X_train, y_train = X_train[tr_i], y_train[tr_i]

    X_test, y_test = data["X_test"], data["y_test"]
    if clip_z is not None:
        X_train = torch.clamp(X_train, -clip_z, clip_z)
        X_val = torch.clamp(X_val, -clip_z, clip_z)
        X_test = torch.clamp(X_test, -clip_z, clip_z)

    n_feat, n_cls = X_train.shape[1], len(classes)
    if torch.cuda.is_available():
        device = torch.device("cuda")
    elif torch.backends.mps.is_available():
        device = torch.device("mps")
    else:
        device = torch.device("cpu")

    train_loader = DataLoader(TensorDataset(X_train, y_train), batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(TensorDataset(X_val, y_val), batch_size=2048)
    test_loader = DataLoader(TensorDataset(X_test, y_test), batch_size=2048)

    counts = torch.bincount(y_train, minlength=n_cls).float()
    weights = (counts.sum() / (n_cls * counts.clamp(min=1))).clamp(max=weight_cap).to(device)

    model = DCNNBiLSTM(n_feat, n_cls).to(device)
    criterion = nn.CrossEntropyLoss(weight=weights)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(epochs, 1))

    best_val_f1 = -1.0
    best_state = copy.deepcopy({k: v.cpu() for k, v in model.state_dict().items()})
    stale = 0
    history = []
    t0 = time.time()

    for epoch in range(1, epochs + 1):
        model.train()
        total = 0.0
        for xb, yb in train_loader:
            xb, yb = xb.to(device), yb.to(device)
            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()
            total += loss.item() * len(xb)
        scheduler.step()

        yv_true, yv_pred = evaluate(model, val_loader, device)
        val_acc = accuracy_score(yv_true, yv_pred)
        _, _, val_f1, _ = precision_recall_fscore_support(
            yv_true, yv_pred, average="macro", zero_division=0
        )
        avg = total / len(train_loader.dataset)
        history.append(
            {"epoch": epoch, "loss": float(avg), "val_acc": float(val_acc), "val_macro_f1": float(val_f1)}
        )
        print(
            f"Epoch {epoch:2d}/{epochs} | loss {avg:.4f} | val acc {val_acc:.4f} | val macro-F1 {val_f1:.4f}"
        )

        if val_f1 > best_val_f1:
            best_val_f1 = float(val_f1)
            best_state = copy.deepcopy({k: v.cpu() for k, v in model.state_dict().items()})
            stale = 0
        else:
            stale += 1
            if stale >= patience:
                print(f"Early stopping at epoch {epoch} (best val macro-F1={best_val_f1:.4f})")
                break

    train_secs = time.time() - t0

    # Restore best validation checkpoint before held-out test evaluation
    cpu_model = DCNNBiLSTM(n_feat, n_cls)
    cpu_model.load_state_dict(best_state)
    cpu_model.eval()

    y_true, y_pred = evaluate(cpu_model, test_loader, torch.device("cpu"))
    p, r, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="macro", zero_division=0
    )
    report = classification_report(
        y_true, y_pred, labels=range(n_cls), target_names=classes, zero_division=0, digits=4
    )
    cm = confusion_matrix(y_true, y_pred, labels=range(n_cls))

    one = X_test[:1]
    with torch.no_grad():
        for _ in range(10):
            cpu_model(one)
        t_inf = time.time()
        for _ in range(200):
            cpu_model(one)
    latency_ms = (time.time() - t_inf) / 200 * 1000

    metrics = {
        "model_version": meta.get("model_version", "v1.0"),
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "clip_z": clip_z,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_precision": float(p),
        "macro_recall": float(r),
        "macro_f1": float(f1),
        "best_val_macro_f1": float(best_val_f1),
        "train_seconds": float(train_secs),
        "cpu_latency_ms_per_flow": float(latency_ms),
        "epochs": len(history),
        "classes": classes,
        "history": history,
        "confusion_matrix": cm.tolist(),
    }
    (art / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (art / "classification_report.txt").write_text(report, encoding="utf-8")
    torch.save(
        {"state_dict": cpu_model.state_dict(), "num_features": n_feat, "num_classes": n_cls},
        art / "sf_ids_model.pth",
    )

    if save_plot:
        try:
            import matplotlib

            matplotlib.use("Agg")
            import matplotlib.pyplot as plt

            norm = cm / cm.sum(axis=1, keepdims=True).clip(min=1)
            fig, ax = plt.subplots(figsize=(1.2 * n_cls + 3, 1.0 * n_cls + 2.5))
            ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
            ax.set_xticks(range(n_cls), classes, rotation=45, ha="right")
            ax.set_yticks(range(n_cls), classes)
            for i in range(n_cls):
                for j in range(n_cls):
                    ax.text(
                        j,
                        i,
                        cm[i, j],
                        ha="center",
                        va="center",
                        color="white" if norm[i, j] > 0.5 else "black",
                        fontsize=9,
                    )
            ax.set_xlabel("Predicted")
            ax.set_ylabel("Actual")
            ax.set_title("SF-IDS DCNN-BiLSTM - confusion matrix (test set)")
            fig.tight_layout()
            fig.savefig(art / "confusion_matrix.png", dpi=150)
            plt.close(fig)
        except Exception as e:
            print("Skipped plot:", e)

    return metrics


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--art", default=ART)
    ap.add_argument("--epochs", type=int, default=15)
    ap.add_argument("--batch", type=int, default=512)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--weight-cap", type=float, default=10.0)
    ap.add_argument("--patience", type=int, default=5)
    ap.add_argument("--clip", type=float, default=None)
    args = ap.parse_args()

    metrics = train_from_artifacts(
        art_dir=args.art,
        epochs=args.epochs,
        batch_size=args.batch,
        lr=args.lr,
        weight_cap=args.weight_cap,
        patience=args.patience,
        clip_z=args.clip,
    )
    print(
        f"\nAccuracy {metrics['accuracy']:.4f} | macro F1 {metrics['macro_f1']:.4f} | "
        f"CPU latency {metrics['cpu_latency_ms_per_flow']:.2f} ms/flow | trained in {metrics['train_seconds']:.0f}s"
    )


if __name__ == "__main__":
    main()

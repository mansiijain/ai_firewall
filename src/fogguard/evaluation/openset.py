"""Open-set unknown-attack detection via max-softmax, energy scoring, and LOAO evaluation."""

from __future__ import annotations

from typing import Any

import numpy as np
import torch


def compute_energy_scores(logits: np.ndarray, *, temperature: float = 1.0) -> np.ndarray:
    """Compute negative Helmholtz free energy; higher values mean higher OOD/unknown likelihood."""
    scaled = logits / max(temperature, 1e-6)
    m = np.max(scaled, axis=1, keepdims=True)
    lse = m[:, 0] + np.log(np.sum(np.exp(scaled - m), axis=1))
    return np.asarray(-temperature * lse, dtype=np.float64)


def compute_max_softmax_ood(logits: np.ndarray) -> np.ndarray:
    """Compute 1 - max(softmax(logits)); higher values indicate lower confidence / OOD."""
    ex = np.exp(logits - np.max(logits, axis=1, keepdims=True))
    probs = ex / np.sum(ex, axis=1, keepdims=True)
    return np.asarray(1.0 - np.max(probs, axis=1), dtype=np.float64)


def calibrate_ood_threshold(in_dist_scores: np.ndarray, *, target_tpr: float = 0.95) -> float:
    """Pick OOD rejection threshold retaining target_tpr of in-distribution validation samples."""
    q = max(0.0, min(1.0, target_tpr))
    return float(np.quantile(in_dist_scores, q))


@torch.no_grad()
def _batched_logits(model: torch.nn.Module, x: np.ndarray, batch_size: int = 2048) -> np.ndarray:
    model.eval()
    device = next(model.parameters()).device
    chunks: list[np.ndarray] = []
    for i in range(0, len(x), batch_size):
        xb = torch.tensor(x[i : i + batch_size], dtype=torch.float32, device=device)
        chunks.append(model(xb).cpu().numpy())
    return np.vstack(chunks) if chunks else np.empty((0, 0), dtype=np.float32)


def evaluate_openset_rejection(
    model: torch.nn.Module,
    x_id: np.ndarray,
    x_ood: np.ndarray,
    *,
    x_id_val: np.ndarray | None = None,
    method: str = "energy",
) -> dict[str, Any]:
    """Measure open-set unknown-attack detection AUROC and recall at 95% ID retention."""
    from sklearn.metrics import roc_auc_score

    logits_id = _batched_logits(model, x_id)
    logits_ood = _batched_logits(model, x_ood)
    logits_val = _batched_logits(model, x_id_val) if x_id_val is not None else logits_id

    if method == "max_softmax":
        s_id = compute_max_softmax_ood(logits_id)
        s_ood = compute_max_softmax_ood(logits_ood)
        s_val = compute_max_softmax_ood(logits_val)
    else:
        s_id = compute_energy_scores(logits_id)
        s_ood = compute_energy_scores(logits_ood)
        s_val = compute_energy_scores(logits_val)

    threshold = calibrate_ood_threshold(s_val, target_tpr=0.95)
    y_true = np.concatenate([np.zeros(len(s_id)), np.ones(len(s_ood))])
    scores = np.concatenate([s_id, s_ood])
    auroc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.5
    ood_recall = float(np.mean(s_ood >= threshold))
    id_false_alarm = float(np.mean(s_id >= threshold))
    return {
        "method": method,
        "threshold": round(threshold, 6),
        "auroc": round(auroc, 6),
        "ood_detection_rate_at_95_id": round(ood_recall, 6),
        "id_false_reject_rate": round(id_false_alarm, 6),
        "n_id": int(len(s_id)),
        "n_ood": int(len(s_ood)),
    }

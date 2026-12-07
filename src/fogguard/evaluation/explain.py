"""Top-k feature attribution explainers (Integrated Gradients & local occlusion)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
import torch


@dataclass(frozen=True)
class FeatureAttribution:
    """Single top-k feature contribution with signed direction."""

    feature: str
    attribution: float
    direction: str  # "toward_predicted" | "away_from_predicted"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def explain_neural_integrated_gradients(
    model: torch.nn.Module,
    x_scaled: np.ndarray,
    feature_names: list[str],
    *,
    target_class: int | None = None,
    steps: int = 16,
    top_k: int = 5,
) -> list[FeatureAttribution]:
    """Compute Integrated Gradients attributions relative to a zero (scaled mean) baseline."""
    model.eval()
    device = next(model.parameters()).device
    x_tensor = torch.tensor(x_scaled.reshape(1, -1), dtype=torch.float32, device=device)
    with torch.no_grad():
        logits = model(x_tensor)
        cls_idx = int(torch.argmax(logits, dim=1).item()) if target_class is None else target_class

    baseline = torch.zeros_like(x_tensor)
    alphas = torch.linspace(0.0, 1.0, steps, device=device).view(-1, 1)
    interp = baseline + alphas * (x_tensor - baseline)
    interp.requires_grad_(True)

    # cuDNN RNN backward requires flags(enabled=False) during eval() on CUDA
    with torch.backends.cudnn.flags(enabled=False):
        out = model(interp)
        score = out[:, cls_idx].sum()
        model.zero_grad()
        score.backward()

    assert interp.grad is not None
    avg_grad = interp.grad.mean(dim=0, keepdim=True)
    ig = ((x_tensor - baseline) * avg_grad).detach().cpu().numpy()[0]

    order = np.argsort(np.abs(ig))[::-1][:top_k]
    return [
        FeatureAttribution(
            feature=feature_names[i],
            attribution=round(float(ig[i]), 6),
            direction="toward_predicted" if ig[i] >= 0 else "away_from_predicted",
        )
        for i in order
    ]


def explain_tabular_instance(
    model: Any,
    x_scaled: np.ndarray,
    feature_names: list[str],
    *,
    top_k: int = 5,
) -> list[FeatureAttribution]:
    """Compute per-instance signed local occlusion attributions against zero baseline."""
    vec = x_scaled.reshape(1, -1)
    probs = model.predict_proba(vec)[0]
    cls_idx = int(np.argmax(probs))
    base_p = float(probs[cls_idx])

    deltas = np.zeros(vec.shape[1], dtype=np.float64)
    for j in range(vec.shape[1]):
        pert = vec.copy()
        pert[0, j] = 0.0
        p_pert = float(model.predict_proba(pert)[0][cls_idx])
        deltas[j] = base_p - p_pert

    order = np.argsort(np.abs(deltas))[::-1][:top_k]
    return [
        FeatureAttribution(
            feature=feature_names[i],
            attribution=round(float(deltas[i]), 6),
            direction="toward_predicted" if deltas[i] >= 0 else "away_from_predicted",
        )
        for i in order
    ]

"""Tests for DCNNBiLSTM model architecture and checkpoint compatibility."""
import json
from pathlib import Path

import pytest
import torch

from model import DCNNBiLSTM

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "legacy" / "artifacts"


def test_forward_pass_shape():
    model = DCNNBiLSTM(num_features=68, num_classes=2)
    x = torch.randn(4, 68)
    out = model(x)
    assert out.shape == (4, 2)
    assert torch.isfinite(out).all()


@pytest.mark.parametrize("num_features", [0, 1, 2, 3])
def test_rejects_too_few_features(num_features: int):
    with pytest.raises(ValueError, match="num_features"):
        DCNNBiLSTM(num_features=num_features, num_classes=2)


@pytest.mark.parametrize("num_classes", [0, 1])
def test_rejects_too_few_classes(num_classes: int):
    with pytest.raises(ValueError, match="num_classes"):
        DCNNBiLSTM(num_features=68, num_classes=num_classes)


def test_existing_checkpoint_loads_and_infers():
    ckpt_path = ARTIFACTS_DIR / "sf_ids_model.pth"
    meta_path = ARTIFACTS_DIR / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=True)

    assert ckpt["num_features"] == len(meta["feature_names"])
    assert ckpt["num_classes"] == len(meta["classes"])

    model = DCNNBiLSTM(ckpt["num_features"], ckpt["num_classes"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    with torch.no_grad():
        logits = model(torch.zeros(2, ckpt["num_features"]))
    assert logits.shape == (2, ckpt["num_classes"])

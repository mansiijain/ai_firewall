"""PyTorch IDS models implementing Paper B (Hnamte & Hussain, 2023) and ablations."""

from __future__ import annotations

from typing import cast

import torch
import torch.nn as nn


class BaseIDSNet(nn.Module):
    """Base interface shared by all FogGuard PyTorch IDS architectures."""

    model_name: str = "base"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__()
        if num_features < 4:
            raise ValueError(f"num_features must be >= 4 (got {num_features})")
        if num_classes < 2:
            raise ValueError(f"num_classes must be >= 2 (got {num_classes})")
        self.num_features = num_features
        self.num_classes = num_classes


class DNNIDS(BaseIDSNet):
    """Paper B Fig. 6 baseline: Dense(128->256->128) with ReLU and Dropout(0.1)."""

    model_name = "dnn"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__(num_features, num_classes)
        self.net = nn.Sequential(
            nn.Linear(num_features, 128),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(128, 256),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(256, 128),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(128, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return cast(torch.Tensor, self.net(x))


class CNN1DIDS(BaseIDSNet):
    """Paper B Fig. 7 baseline: Conv1D(128)->ReLU->Conv1D(256)->ReLU->Dense(256)->Output."""

    model_name = "cnn"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__(num_features, num_classes)
        self.conv = nn.Sequential(
            nn.Conv1d(1, 128, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.Conv1d(128, 256, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(4),
        )
        self.head = nn.Sequential(
            nn.Flatten(),
            nn.Linear(256 * 4, 256),
            nn.ReLU(),
            nn.Linear(256, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.conv(x.unsqueeze(1))
        return cast(torch.Tensor, self.head(z))


class AutoencoderIDS(BaseIDSNet):
    """Paper B Fig. 8 Autoencoder (128-64-32-16 ELU) + supervised classification head.

    Uses both reconstruction error (`reconstruction_error(x)`) for anomaly scoring
    and a classifier head (`Linear(16 -> num_classes)`) for multi-class prediction.
    """

    model_name = "ae"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__(num_features, num_classes)
        self.encoder = nn.Sequential(
            nn.Linear(num_features, 128),
            nn.ELU(),
            nn.Linear(128, 64),
            nn.ELU(),
            nn.Linear(64, 32),
            nn.ELU(),
            nn.Linear(32, 16),
            nn.ELU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(16, 32),
            nn.ELU(),
            nn.Linear(32, 64),
            nn.ELU(),
            nn.Linear(64, 128),
            nn.ELU(),
            nn.Linear(128, num_features),
        )
        self.classifier = nn.Linear(16, num_classes)

    def encode_and_reconstruct(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        latent = self.encoder(x)
        recon = self.decoder(latent)
        return latent, recon

    def reconstruction_error(self, x: torch.Tensor) -> torch.Tensor:
        _, recon = self.encode_and_reconstruct(x)
        return torch.mean((x - recon) ** 2, dim=1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        latent = self.encoder(x)
        return cast(torch.Tensor, self.classifier(latent))


class LSTMIDS(BaseIDSNet):
    """Paper B Section 4.3 LSTM baseline over sequence of input features."""

    model_name = "lstm"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__(num_features, num_classes)
        self.lstm = nn.LSTM(input_size=1, hidden_size=64, batch_first=True)
        self.head = nn.Sequential(
            nn.Dropout(0.1),
            nn.Linear(64, 64),
            nn.ReLU(),
            nn.Linear(64, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        seq, _ = self.lstm(x.unsqueeze(-1))
        return cast(torch.Tensor, self.head(seq[:, -1, :]))


class DCNNBiLSTM(BaseIDSNet):
    """Paper B Algorithm 1 DCNNBiLSTM architecture.

    Architecture (faithful to Algorithm 1):
    Conv1D -> ReLU -> BatchNorm1d -> BiLSTM(64) -> Reshape -> BatchNorm1d
    -> BiLSTM(128) -> Dropout(0.1) -> Dense(64, 32, 16, ReLU) -> Linear(num_classes).
    Note: Paper B Eq. 9 writes min-max normalization while naming it BatchNormalization;
    this model uses proper PyTorch BatchNorm1d layers as specified in Algorithm 1.
    """

    model_name = "dcnn_bilstm"

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        *,
        conv_channels: int = 64,
        lstm1_hidden: int = 64,
        lstm2_hidden: int = 128,
        dropout: float = 0.1,
    ) -> None:
        super().__init__(num_features, num_classes)
        self.lstm2_hidden = lstm2_hidden
        self.conv = nn.Conv1d(1, conv_channels, kernel_size=3, padding=1)
        self.relu = nn.ReLU()
        self.bn1 = nn.BatchNorm1d(conv_channels)
        self.bilstm1 = nn.LSTM(
            input_size=conv_channels,
            hidden_size=lstm1_hidden,
            batch_first=True,
            bidirectional=True,
        )
        self.bn2 = nn.BatchNorm1d(lstm1_hidden * 2)
        self.bilstm2 = nn.LSTM(
            input_size=lstm1_hidden * 2,
            hidden_size=lstm2_hidden,
            batch_first=True,
            bidirectional=True,
        )
        self.drop = nn.Dropout(dropout)
        self.head = nn.Sequential(
            nn.Linear(lstm2_hidden * 2, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: [B, F] -> [B, 1, F]
        z = self.bn1(self.relu(self.conv(x.unsqueeze(1))))  # [B, C, F]
        z = z.permute(0, 2, 1)  # [B, F, C]
        seq1, _ = self.bilstm1(z)  # [B, F, 128]
        # Reshape across feature/sequence axis to normalize channels cleanly
        z2 = self.bn2(seq1.permute(0, 2, 1)).permute(0, 2, 1)  # [B, F, 128]
        seq2, _ = self.bilstm2(z2)  # [B, F, 2 * lstm2_hidden]
        fwd_last = seq2[:, -1, : self.lstm2_hidden]
        bwd_first = seq2[:, 0, self.lstm2_hidden :]
        pooled = self.drop(torch.cat([fwd_last, bwd_first], dim=1))  # [B, 2 * lstm2_hidden]
        return cast(torch.Tensor, self.head(pooled))


class DCNNBiLSTMAttn(BaseIDSNet):
    """Ablation adding additive sequence attention after BiLSTM(128)."""

    model_name = "dcnn_bilstm_attn"

    def __init__(self, num_features: int, num_classes: int, *, dropout: float = 0.1) -> None:
        super().__init__(num_features, num_classes)
        self.conv = nn.Conv1d(1, 64, kernel_size=3, padding=1)
        self.relu = nn.ReLU()
        self.bn1 = nn.BatchNorm1d(64)
        self.bilstm1 = nn.LSTM(64, 64, batch_first=True, bidirectional=True)
        self.bn2 = nn.BatchNorm1d(128)
        self.bilstm2 = nn.LSTM(128, 128, batch_first=True, bidirectional=True)
        self.attn_proj = nn.Sequential(nn.Linear(256, 64), nn.Tanh(), nn.Linear(64, 1))
        self.drop = nn.Dropout(dropout)
        self.head = nn.Sequential(
            nn.Linear(256, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.bn1(self.relu(self.conv(x.unsqueeze(1)))).permute(0, 2, 1)
        seq1, _ = self.bilstm1(z)
        z2 = self.bn2(seq1.permute(0, 2, 1)).permute(0, 2, 1)
        seq2, _ = self.bilstm2(z2)
        weights = torch.softmax(self.attn_proj(seq2), dim=1)  # [B, F, 1]
        context = torch.sum(weights * seq2, dim=1)  # [B, 256]
        return cast(torch.Tensor, self.head(self.drop(context)))


class DCNNBiLSTMLite(DCNNBiLSTM):
    """Compact osmotic variant for resource-constrained edge Fog nodes."""

    model_name = "dcnn_bilstm_lite"

    def __init__(self, num_features: int, num_classes: int) -> None:
        super().__init__(
            num_features,
            num_classes,
            conv_channels=24,
            lstm1_hidden=24,
            lstm2_hidden=32,
            dropout=0.1,
        )


MODEL_REGISTRY: dict[str, type[BaseIDSNet]] = {
    "dnn": DNNIDS,
    "cnn": CNN1DIDS,
    "ae": AutoencoderIDS,
    "lstm": LSTMIDS,
    "dcnn_bilstm": DCNNBiLSTM,
    "dcnn_bilstm_attn": DCNNBiLSTMAttn,
    "dcnn_bilstm_lite": DCNNBiLSTMLite,
}


def build_neural_model(name: str, num_features: int, num_classes: int) -> BaseIDSNet:
    """Instantiate a registered PyTorch IDS architecture by name."""
    key = name.strip().lower()
    if key not in MODEL_REGISTRY:
        raise ValueError(f"Unknown neural model '{name}'. Options: {sorted(MODEL_REGISTRY)}")
    return MODEL_REGISTRY[key](num_features=num_features, num_classes=num_classes)

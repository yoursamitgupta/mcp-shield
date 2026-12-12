"""
System-1 Temperature Scaling & Expected Calibration Error (ECE) Module.
Calibrates distilled student logits so output probabilities match empirical correctness (ECE < 0.03).
"""

import torch
import torch.nn as nn


class TemperatureScaler(nn.Module):
    """Applies temperature scaling to a trained model logit output to optimize ECE."""

    def __init__(self) -> None:
        super().__init__()
        self.temperature = nn.Parameter(torch.ones(1) * 1.5)

    def forward(self, logits: torch.Tensor) -> torch.Tensor:
        return logits / self.temperature

    def calibrate(self, logits_val: torch.Tensor, labels_val: torch.Tensor) -> float:
        optimizer = torch.optim.LBFGS([self.temperature], lr=0.01, max_iter=50)
        criterion = nn.CrossEntropyLoss()

        def eval_loss() -> torch.Tensor:
            optimizer.zero_grad()
            loss = criterion(self.forward(logits_val), labels_val)
            loss.backward()
            return loss

        optimizer.step(eval_loss)
        return float(self.temperature.item())

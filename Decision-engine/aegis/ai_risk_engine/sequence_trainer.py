"""
sequence_trainer.py — Behavioral Sequence Model Training Pipeline
=================================================================
Production-grade training engine for deep learning XDR models.

Features:
  • Multi-class imbalance handling (weighted sampling, focal loss, class weights)
  • Comprehensive metrics (F1, ROC-AUC, Precision, Recall, confusion matrix)
  • Early stopping and model checkpointing
  • Learning rate scheduling
  • Gradient clipping and anomaly detection
"""

from __future__ import annotations

import logging
import torch
import torch.nn as nn
from torch.utils.data import DataLoader
import numpy as np
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime
import json

from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score, f1_score,
    precision_score, recall_score, roc_curve, auc
)

logger = logging.getLogger("aegis.ai_risk_engine.sequence_trainer")


class FocalLoss(nn.Module):
    """
    Focal Loss for handling class imbalance (RetinaNet paper).
    
    Downweights easy examples and focuses on hard negatives.
    Especially useful for imbalanced forensic logs.
    
    Formula: FL(p_t) = -α(1-p_t)^γ log(p_t)
    """
    
    def __init__(self, alpha: float = 0.25, gamma: float = 2.0, reduction: str = 'mean'):
        """
        Args:
            alpha: Weighting factor in range (0,1) to balance positive/negative examples
            gamma: Exponent factor to balance easy/hard examples
            reduction: 'mean', 'sum', or 'none'
        """
        super().__init__()
        self.alpha = alpha
        self.gamma = gamma
        self.reduction = reduction
    
    def forward(self, inputs: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        """
        Args:
            inputs: Logits (batch_size, num_classes)
            targets: Labels (batch_size,)
        
        Returns:
            Focal loss value
        """
        ce_loss = nn.functional.cross_entropy(inputs, targets, reduction='none')
        
        # Get probabilities
        p = torch.exp(-ce_loss)
        
        # Focal loss weight
        focal_weight = self.alpha * ((1 - p) ** self.gamma)
        
        focal_loss = focal_weight * ce_loss
        
        if self.reduction == 'mean':
            return focal_loss.mean()
        elif self.reduction == 'sum':
            return focal_loss.sum()
        else:
            return focal_loss


class SequenceModelTrainer:
    """
    Complete training engine for behavioral sequence models.
    
    Supports:
      • Multiple model architectures (LSTM, GRU, Transformer)
      • Class imbalance handling (focal loss, class weights, oversampling)
      • Metrics tracking and logging
      • Checkpointing and early stopping
    """
    
    def __init__(
        self,
        model: nn.Module,
        device: str = 'cpu',
        learning_rate: float = 1e-3,
        weight_decay: float = 1e-5,
        use_focal_loss: bool = False,
        class_weights: Optional[torch.Tensor] = None,
        gradient_clip: float = 1.0,
    ):
        """
        Args:
            model: PyTorch model (LSTM/GRU/Transformer)
            device: 'cpu' or 'cuda'
            learning_rate: Initial learning rate
            weight_decay: L2 regularization
            use_focal_loss: Use focal loss for imbalance
            class_weights: Manual class weights (sum to num_classes)
            gradient_clip: Max gradient norm for clipping
        """
        self.model = model.to(device)
        self.device = device
        self.gradient_clip = gradient_clip
        
        # Optimizer
        self.optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=learning_rate,
            weight_decay=weight_decay,
        )
        
        # Learning rate scheduler (cosine annealing)
        self.scheduler = None
        
        # Loss function
        if use_focal_loss:
            self.criterion = FocalLoss(alpha=0.25, gamma=2.0)
            logger.info("Using Focal Loss for class imbalance")
        else:
            if class_weights is not None:
                class_weights = class_weights.to(device)
            self.criterion = nn.CrossEntropyLoss(weight=class_weights)
            logger.info(f"Using CrossEntropyLoss (weights={class_weights})")
        
        # Metrics tracking
        self.history = {
            'train_loss': [],
            'train_f1': [],
            'val_loss': [],
            'val_f1': [],
            'val_roc_auc': [],
            'best_epoch': 0,
            'best_val_f1': 0.0,
        }
    
    def setup_scheduler(self, num_epochs: int, num_batches_per_epoch: int) -> None:
        """Setup learning rate scheduler."""
        total_steps = num_epochs * num_batches_per_epoch
        self.scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
            self.optimizer,
            T_max=total_steps,
        )
    
    def train_epoch(self, train_loader: DataLoader) -> Tuple[float, float]:
        """
        Train for one epoch.
        
        Returns:
            (avg_loss, avg_f1)
        """
        self.model.train()
        
        loss_sum = 0.0
        all_preds = []
        all_labels = []
        num_batches = 0
        
        for batch_idx, batch in enumerate(train_loader):
            # Extract batch
            categorical = batch['categorical']
            numeric = batch['numeric'].to(self.device)
            labels = batch['label'].to(self.device)
            mask = batch['mask'].to(self.device)
            
            # Forward pass
            logits = self.model(categorical, numeric, mask)  # (batch, num_classes)
            
            loss = self.criterion(logits, labels)
            
            # Backward pass
            self.optimizer.zero_grad()
            loss.backward()
            
            # Gradient clipping
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), self.gradient_clip)
            
            self.optimizer.step()
            if self.scheduler:
                self.scheduler.step()
            
            # Metrics
            loss_sum += loss.item()
            
            with torch.no_grad():
                preds = logits.argmax(dim=1)
                all_preds.extend(preds.cpu().numpy())
                all_labels.extend(labels.cpu().numpy())
            
            num_batches += 1
            
            if (batch_idx + 1) % 50 == 0:
                logger.info(f"  Batch {batch_idx + 1}/{len(train_loader)}, Loss: {loss.item():.4f}")
        
        avg_loss = loss_sum / num_batches
        avg_f1 = f1_score(all_labels, all_preds, average='weighted', zero_division=0)
        
        return avg_loss, avg_f1
    
    def validate_epoch(self, val_loader: DataLoader) -> Dict[str, float]:
        """
        Validate for one epoch.
        
        Returns:
            Metrics dict with loss, f1, roc_auc, precision, recall
        """
        self.model.eval()
        
        loss_sum = 0.0
        all_preds = []
        all_labels = []
        all_probs = []  # For ROC-AUC
        num_batches = 0
        
        with torch.no_grad():
            for batch in val_loader:
                categorical = batch['categorical']
                numeric = batch['numeric'].to(self.device)
                labels = batch['label'].to(self.device)
                mask = batch['mask'].to(self.device)
                
                logits = self.model(categorical, numeric, mask)
                loss = self.criterion(logits, labels)
                
                loss_sum += loss.item()
                
                preds = logits.argmax(dim=1)
                probs = torch.softmax(logits, dim=1)
                
                all_preds.extend(preds.cpu().numpy())
                all_labels.extend(labels.cpu().numpy())
                all_probs.extend(probs.cpu().numpy())
                
                num_batches += 1
        
        avg_loss = loss_sum / num_batches
        all_probs = np.array(all_probs)
        
        # Metrics
        metrics = {
            'val_loss': avg_loss,
            'val_f1': f1_score(all_labels, all_preds, average='weighted', zero_division=0),
            'val_precision': precision_score(all_labels, all_preds, average='weighted', zero_division=0),
            'val_recall': recall_score(all_labels, all_preds, average='weighted', zero_division=0),
        }
        
        # ROC-AUC (one-vs-rest for multiclass)
        try:
            metrics['val_roc_auc'] = roc_auc_score(
                all_labels,
                all_probs,
                multi_class='ovr',
                average='weighted',
            )
        except Exception as e:
            logger.warning(f"Could not compute ROC-AUC: {e}")
            metrics['val_roc_auc'] = 0.0
        
        # Confusion matrix
        cm = confusion_matrix(all_labels, all_preds)
        metrics['confusion_matrix'] = cm.tolist()
        
        # Per-class metrics
        report = classification_report(
            all_labels,
            all_preds,
            output_dict=True,
            zero_division=0,
        )
        metrics['report'] = report
        
        return metrics
    
    def train(
        self,
        train_loader: DataLoader,
        val_loader: Optional[DataLoader] = None,
        num_epochs: int = 50,
        early_stopping_patience: int = 10,
        checkpoint_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """
        Full training loop with validation and checkpointing.
        
        Args:
            train_loader: Training DataLoader
            val_loader: Validation DataLoader (optional)
            num_epochs: Maximum epochs
            early_stopping_patience: Stop if no improvement for this many epochs
            checkpoint_dir: Directory to save checkpoints
        
        Returns:
            Training history dict
        """
        checkpoint_dir = Path(checkpoint_dir) if checkpoint_dir else Path("./checkpoints")
        checkpoint_dir.mkdir(parents=True, exist_ok=True)

        # Setup scheduler
        self.setup_scheduler(num_epochs, len(train_loader))

        best_val_loss      = float("inf")  # monitor val_loss (sensitive to overfitting)
        best_val_f1        = 0.0
        epochs_no_improve  = 0
        min_delta          = 1e-4          # ignore tiny fluctuations

        for epoch in range(num_epochs):
            logger.info(f"\n{'='*70}")
            logger.info(f"Epoch {epoch + 1}/{num_epochs}")
            logger.info(f"{'='*70}")

            # Training
            train_loss, train_f1 = self.train_epoch(train_loader)
            self.history['train_loss'].append(train_loss)
            self.history['train_f1'].append(train_f1)

            logger.info(f"Train Loss: {train_loss:.4f}, Train F1: {train_f1:.4f}")

            # Validation
            if val_loader:
                val_metrics = self.validate_epoch(val_loader)

                self.history['val_loss'].append(val_metrics['val_loss'])
                self.history['val_f1'].append(val_metrics['val_f1'])
                self.history['val_roc_auc'].append(val_metrics['val_roc_auc'])

                logger.info(
                    f"Val Loss: {val_metrics['val_loss']:.4f}, "
                    f"Val F1: {val_metrics['val_f1']:.4f}, "
                    f"Val ROC-AUC: {val_metrics['val_roc_auc']:.4f}"
                )

                # ── Early Stopping on val_loss (more sensitive to overfitting) ──
                current_val_loss = val_metrics['val_loss']

                if current_val_loss < best_val_loss - min_delta:
                    best_val_loss = current_val_loss
                    best_val_f1  = max(best_val_f1, val_metrics['val_f1'])
                    epochs_no_improve = 0

                    # Save best model
                    checkpoint_path = checkpoint_dir / f"best_model_epoch{epoch+1}.pt"
                    torch.save(self.model.state_dict(), checkpoint_path)
                    # Keep a stable "best" alias for easy loading
                    best_alias = checkpoint_dir / "best_model.pt"
                    torch.save(self.model.state_dict(), best_alias)
                    logger.info(
                        f"✓ Better model (val_loss={current_val_loss:.4f}) — "
                        f"saved to {checkpoint_path}"
                    )

                    self.history['best_epoch']  = epoch
                    self.history['best_val_f1'] = best_val_f1
                else:
                    epochs_no_improve += 1
                    logger.info(
                        f"  No val_loss improvement for "
                        f"{epochs_no_improve}/{early_stopping_patience} epochs "
                        f"(best={best_val_loss:.4f}, current={current_val_loss:.4f})"
                    )

                # Check early stopping
                if epochs_no_improve >= early_stopping_patience:
                    logger.info(f"\n✓ Early stopping triggered at epoch {epoch + 1}")
                    break

        logger.info(f"\n{'='*70}")
        logger.info(
            f"Training Complete — Best Epoch: {self.history['best_epoch'] + 1}, "
            f"Best Val F1: {self.history['best_val_f1']:.4f}, "
            f"Best Val Loss: {best_val_loss:.4f}"
        )
        logger.info(f"{'='*70}")

        return self.history
    
    def save_history(self, save_path: Path) -> None:
        """Save training history to JSON."""
        save_path = Path(save_path)
        save_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Convert numpy arrays to lists for JSON serialization
        history_serializable = {
            k: v if not isinstance(v, np.ndarray) else v.tolist()
            for k, v in self.history.items()
        }
        
        with open(save_path, 'w') as f:
            json.dump(history_serializable, f, indent=2)
        
        logger.info(f"Training history saved to {save_path}")


class AnomalyDetectionTrainer:
    """Trainer for Variational Autoencoders (anomaly detection)."""
    
    def __init__(
        self,
        model: nn.Module,
        device: str = 'cpu',
        learning_rate: float = 1e-3,
        weight_decay: float = 1e-5,
    ):
        """
        Args:
            model: BehavioralAutoencoder model
            device: 'cpu' or 'cuda'
            learning_rate: Initial learning rate
            weight_decay: L2 regularization
        """
        self.model = model.to(device)
        self.device = device
        
        self.optimizer = torch.optim.Adam(
            model.parameters(),
            lr=learning_rate,
            weight_decay=weight_decay,
        )
        
        self.history = {
            'train_loss': [],
            'train_recon_loss': [],
            'train_kl_loss': [],
            'val_loss': [],
            'reconstruction_errors': [],
        }
    
    def train_epoch(self, train_loader: DataLoader) -> Tuple[float, float, float]:
        """Train one epoch, returning total_loss, recon_loss, kl_loss."""
        self.model.train()
        
        loss_sum = 0.0
        recon_loss_sum = 0.0
        kl_loss_sum = 0.0
        num_batches = 0
        
        for batch in train_loader:
            # Flatten sequences for VAE
            x = batch['numeric'].view(batch['numeric'].size(0), -1).to(self.device)
            
            reconstruction, mu, logvar = self.model(x)
            
            total_loss, recon_loss, kl_loss = self.model.compute_loss(
                x, reconstruction, mu, logvar
            )
            
            self.optimizer.zero_grad()
            total_loss.backward()
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
            self.optimizer.step()
            
            loss_sum += total_loss.item()
            recon_loss_sum += recon_loss.item()
            kl_loss_sum += kl_loss.item()
            num_batches += 1
        
        avg_loss = loss_sum / num_batches
        avg_recon = recon_loss_sum / num_batches
        avg_kl = kl_loss_sum / num_batches
        
        return avg_loss, avg_recon, avg_kl
    
    def validate_epoch(self, val_loader: DataLoader) -> Tuple[float, np.ndarray]:
        """Validate one epoch, returning loss and anomaly scores."""
        self.model.eval()
        
        loss_sum = 0.0
        anomaly_scores = []
        num_batches = 0
        
        with torch.no_grad():
            for batch in val_loader:
                x = batch['numeric'].view(batch['numeric'].size(0), -1).to(self.device)
                
                reconstruction, mu, logvar = self.model(x)
                
                total_loss, _, _ = self.model.compute_loss(
                    x, reconstruction, mu, logvar
                )
                
                loss_sum += total_loss.item()
                
                scores = self.model.anomaly_score(x)
                anomaly_scores.extend(scores.cpu().numpy())
                
                num_batches += 1
        
        avg_loss = loss_sum / num_batches
        anomaly_scores = np.array(anomaly_scores)
        
        return avg_loss, anomaly_scores


# ═══════════════════════════════════════════════════════════════════════════════
# Utility: Compute class weights from label distribution
# ═══════════════════════════════════════════════════════════════════════════════

def compute_class_weights(labels: List[int], num_classes: int) -> torch.Tensor:
    """
    Compute class weights inversely proportional to class frequency.
    
    Args:
        labels: List of class labels
        num_classes: Number of classes
    
    Returns:
        Tensor of shape (num_classes,) with class weights
    """
    from collections import Counter
    
    label_counts = Counter(labels)
    total = len(labels)
    
    weights = torch.zeros(num_classes)
    for class_idx in range(num_classes):
        count = label_counts.get(class_idx, 1)
        weights[class_idx] = total / (num_classes * count)
    
    # Normalize to sum to num_classes
    weights = weights / weights.sum() * num_classes
    
    logger.info(f"Class weights: {weights.tolist()}")
    return weights

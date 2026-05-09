"""
trainer.py — AI Risk Engine Training Script
===========================================
Complete training pipeline for the Deep Learning risk scoring model.
Suitable for enterprise deployment with validation and checkpointing.
"""

from __future__ import annotations

import logging
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
import numpy as np
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime
import json

from sklearn.metrics import roc_auc_score, f1_score, precision_score, recall_score

from aegis.ai_risk_engine.config import ModelConfig, PreprocessingConfig, DEFAULT_LOCAL_CONFIG
from aegis.ai_risk_engine.preprocessor import ArtifactPreprocessor, FeatureEncoder
from aegis.ai_risk_engine.models import RiskAutoencoder, RiskScoringMLP, save_model
from aegis.ai_risk_engine.utils import (
    create_synthetic_training_data,
    log_model_info,
    AverageMeter,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("aegis.ai_risk_engine.trainer")


class RiskModelTrainer:
    """
    Complete training engine for risk scoring model.
    Handles fittingpreprocessor, training, validation, and checkpointing.
    """
    
    def __init__(
        self,
        model: nn.Module,
        preprocessor: ArtifactPreprocessor,
        device: str = "cpu",
        learning_rate: float = 0.001,
        weight_decay: float = 1e-5,
        model_cfg = None,
        prep_cfg = None,
        mode: str = "autoencoder",
    ):
        """
        Args:
            model: PyTorch model
            preprocessor: Initialized preprocessor
            device: 'cpu' or 'cuda'
            learning_rate: Optimizer learning rate
            weight_decay: L2 regularization weight
            model_cfg: Optional ModelConfig for checkpoint metadata
            prep_cfg: Optional PreprocessingConfig for checkpoint metadata
        """
        self.model = model.to(device)
        self.preprocessor = preprocessor
        self.device = device
        self.model_cfg = model_cfg
        self.prep_cfg = prep_cfg
        self.mode = mode
        
        # Optimizer and loss
        self.optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=learning_rate,
            weight_decay=weight_decay,
        )
        
        if self.mode == "supervised":
            # Oversampling handles the bulk of imbalance, so uniform weights are fine.
            weights = torch.tensor([1.0, 1.0, 1.0]).to(device).float()
            self.criterion = nn.CrossEntropyLoss(weight=weights)
            logger.info(f"Trainer initialized in SUPERVISED mode with Balanced Oversampling.")
        else:
            self.criterion = nn.MSELoss()
            logger.info("Trainer initialized in AUTOENCODER mode using MSELoss")
        
        # Training state
        self.epoch = 0
        self.best_val_loss = float("inf")
        self.training_history = {
            "train_loss": [],
            "val_loss": [],
            "train_acc": [],
            "val_acc": [],
        }
        
        logger.info(f"Trainer initialized: model={model.__class__.__name__}, "
                   f"device={device}, lr={learning_rate}")
    
    def train_epoch(
        self,
        train_loader: DataLoader,
        epoch: int,
    ) -> Tuple[float, float]:
        """
        Train for one epoch.
        
        Returns:
            (average_loss, accuracy)
        """
        self.model.train()
        
        loss_meter = AverageMeter()
        acc_meter = AverageMeter()
        
        for batch_idx, (cat_batch, num_batch, labels) in enumerate(train_loader):
            cat_batch = cat_batch.to(self.device).long()
            num_batch = num_batch.to(self.device).float()
            labels = labels.to(self.device).long()
            
            self.optimizer.zero_grad()
            
            if self.mode == "supervised":
                # Classification Forward pass
                logits = self.model(cat_batch, num_batch)
                loss = self.criterion(logits, labels)
                
                # Accuracy
                preds = torch.argmax(logits, dim=1)
                correct = (preds == labels).sum().item()
                acc_meter.update(correct / cat_batch.size(0), cat_batch.size(0))
            else:
                # Autoencoder Forward pass
                target, reconstructed = self.model(cat_batch, num_batch)
                loss = self.criterion(reconstructed, target)
                acc_meter.update(0.0, cat_batch.size(0))
            
            # Backward pass
            loss.backward()
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
            self.optimizer.step()
            
            loss_meter.update(loss.item(), cat_batch.size(0))
            
            if (batch_idx + 1) % 50 == 0:
                logger.info(f"Epoch {epoch} [{batch_idx+1}/{len(train_loader)}] "
                             f"loss={loss_meter.avg:.4f}")
        
        return loss_meter.avg, acc_meter.avg
    
    def validate(
        self,
        val_loader: DataLoader,
        epoch: int,
    ) -> Tuple[float, float]:
        """
        Validate on validation set.
        
        Returns:
            (average_loss, accuracy)
        """
        self.model.eval()
        
        loss_meter = AverageMeter()
        acc_meter = AverageMeter()
        
        all_logits = []
        all_labels = []
        all_scores = []
        
        with torch.no_grad():
            for cat_batch, num_batch, labels in val_loader:
                cat_batch = cat_batch.to(self.device).long()
                num_batch = num_batch.to(self.device).float()
                labels = labels.to(self.device).long()
                
                if self.mode == "supervised":
                    logits = self.model(cat_batch, num_batch)
                    loss = self.criterion(logits, labels)
                    loss_meter.update(loss.item(), cat_batch.size(0))
                    
                    # Store for metrics
                    probs = torch.softmax(logits, dim=1)
                    # Use probability of Suspicious + Critical as the anomaly score
                    anomaly_scores = probs[:, 1] + probs[:, 2]
                    
                    all_scores.extend(anomaly_scores.cpu().numpy())
                    all_labels.extend(labels.cpu().numpy())
                else:
                    # Get reconstruction MSE
                    target, reconstructed = self.model(cat_batch, num_batch)
                    mse_scores = torch.mean((target - reconstructed)**2, dim=1).cpu().numpy()
                    
                    all_scores.extend(mse_scores)
                    binary_labels = (labels > 0).cpu().numpy().astype(int)
                    all_labels.extend(binary_labels)
                    loss_meter.update(np.mean(mse_scores), cat_batch.size(0))
                
        # Calculate Metrics
        val_loss = loss_meter.avg
        
        try:
            # Map labels to binary for ROC-AUC if multi-class
            binary_labels = [1 if l > 0 else 0 for l in all_labels]
            roc_auc = roc_auc_score(binary_labels, all_scores)
            
            if self.mode == "supervised":
                threshold = 0.5
                preds = [1 if s > threshold else 0 for s in all_scores]
            else:
                threshold = np.percentile(all_scores, 90)
                preds = (all_scores > threshold).astype(int)
                
            f1 = f1_score(binary_labels, preds, zero_division=0)
            prec = precision_score(binary_labels, preds, zero_division=0)
            rec = recall_score(binary_labels, preds, zero_division=0)
            
            logger.info(f"Epoch {epoch} ({self.mode}) - Val Loss={val_loss:.4f} | "
                       f"ROC-AUC={roc_auc:.4f} | F1={f1:.4f} | Prec={prec:.4f} | Rec={rec:.4f}")
        except ValueError:
            roc_auc = 0.0
            logger.info(f"Epoch {epoch} - Val Loss={val_loss:.4f} | ROC-AUC=N/A")
            
        return val_loss, roc_auc
    
    def fit(
        self,
        train_loader: DataLoader,
        val_loader: DataLoader,
        num_epochs: int = 20,
        checkpoint_dir: Optional[str | Path] = None,
        early_stopping_patience: int = 5,
    ) -> Dict[str, Any]:
        """
        Full training loop with validation and early stopping.
        
        Args:
            train_loader: Training DataLoader
            val_loader: Validation DataLoader
            num_epochs: Maximum number of epochs
            checkpoint_dir: Directory for saving checkpoints
            early_stopping_patience: Epochs to wait before early stopping
        
        Returns:
            Training results dictionary
        """
        checkpoint_dir = Path(checkpoint_dir) if checkpoint_dir else None
        if checkpoint_dir:
            checkpoint_dir.mkdir(parents=True, exist_ok=True)
        
        patience_counter = 0
        
        logger.info(f"Starting training: {num_epochs} epochs, "
                   f"train_size={len(train_loader.dataset)}, "
                   f"val_size={len(val_loader.dataset)}")
        
        for epoch in range(1, num_epochs + 1):
            self.epoch = epoch
            
            # Train
            train_loss, train_acc = self.train_epoch(train_loader, epoch)
            self.training_history["train_loss"].append(train_loss)
            self.training_history["train_acc"].append(train_acc)
            
            # Validate (we return ROC-AUC instead of accuracy)
            val_loss, val_auc = self.validate(val_loader, epoch)
            self.training_history["val_loss"].append(val_loss)
            self.training_history["val_acc"].append(val_auc)
            
            # Improve? (For autoencoder, we might want best loss on pure normal data, or best AUC on validation)
            # We track best ROC-AUC if possible, else best val_loss
            score_to_track = val_auc if val_auc > 0 else -val_loss
            best_score_to_track = self.best_val_loss if self.best_val_loss != float("inf") else -float("inf")
            
            if score_to_track > best_score_to_track:
                self.best_val_loss = score_to_track
                patience_counter = 0
                
                # Save checkpoint
                if checkpoint_dir:
                    ckpt_path = checkpoint_dir / f"best_model.pt"
                    
                    # Build complete metadata
                    metadata = {
                        "epoch": epoch,
                        "val_loss": float(val_loss),
                        "val_auc": float(val_auc),
                        "training_date": datetime.utcnow().isoformat(),
                    }
                    
                    # Add config if available
                    if self.model_cfg is not None and self.prep_cfg is not None:
                        metadata["config"] = {
                            "model": {
                                "hidden_dim": 64,  # Autoencoder params
                                "bottleneck_dim": 16,
                            },
                            "preprocessing": {k: v for k, v in vars(self.prep_cfg).items() if not k.startswith("_")},
                        }
                    
                    save_model(self.model, ckpt_path, metadata=metadata)
                    logger.info(f"Saved best AE checkpoint to {ckpt_path}")
            else:
                patience_counter += 1
                if patience_counter >= early_stopping_patience:
                    logger.info(f"Early stopping at epoch {epoch} "
                               f"(no improvement for {early_stopping_patience} epochs)")
                    break
            
            logger.info(f"Epoch {epoch}: train_mse={train_loss:.4f}, val_mse={val_loss:.4f}, val_auc={val_auc:.4f}")
        
        return {
            "epochs_trained": epoch,
            "best_val_loss": float(self.best_val_loss),
            "training_history": self.training_history,
        }


def create_dataloaders(
    artifacts: List[Dict[str, Any]],
    preprocessor: ArtifactPreprocessor,
    train_split: float = 0.8,
    batch_size: int = 32,
    shuffle_train: bool = True,
    mode: str = "autoencoder",
) -> Tuple[DataLoader, DataLoader]:
    """
    Create training and validation dataloaders from artifacts.
    """
    
    # Preprocess all data
    categorical, numeric = preprocessor.preprocess(artifacts)
    
    # Extract labels
    labels = np.array([artifact.get("label", 0) for artifact in artifacts])
    
    # Convert to tensors
    cat_tensor = torch.from_numpy(categorical).long()
    num_tensor = torch.from_numpy(numeric).float()
    labels_tensor = torch.from_numpy(labels).long()
    
    if mode == "supervised":
        # Balanced/Oversampled split for supervised learning
        normal_idx = np.where(labels == 0)[0]
        anomaly_idx = np.where(labels > 0)[0]
        
        np.random.shuffle(normal_idx)
        np.random.shuffle(anomaly_idx)
        
        # Split normals (80/20)
        n_train_normal = int(len(normal_idx) * train_split)
        train_norm = normal_idx[:n_train_normal]
        val_norm = normal_idx[n_train_normal:]
        
        # Split anomalies (80/20)
        n_train_anom = int(len(anomaly_idx) * train_split)
        train_anom = anomaly_idx[:n_train_anom]
        val_anom = anomaly_idx[n_train_anom:]
        
        # OVERSAMPLE anomalies in training to match normals
        multiplier = len(train_norm) // len(train_anom) if len(train_anom) > 0 else 1
        oversampled_anom = np.tile(train_anom, multiplier)
        
        train_indices = np.concatenate([train_norm, oversampled_anom])
        val_indices = np.concatenate([val_norm, val_anom])
        
        np.random.shuffle(train_indices)
        np.random.shuffle(val_indices)
        
        logger.info(f"Supervised Oversampling: Anomalies multiplied {multiplier}x to match {len(train_norm)} normals")
    else:
        # AE: Train on normals only
        normal_idx = np.where(labels == 0)[0]
        anomaly_idx = np.where(labels > 0)[0]
        
        np.random.shuffle(normal_idx)
        n_train_normal = int(len(normal_idx) * train_split)
        
        train_indices = normal_idx[:n_train_normal]
        # Val set gets the rest of normal + ALL anomalies
        val_indices = np.concatenate([normal_idx[n_train_normal:], anomaly_idx])
        np.random.shuffle(val_indices)
    
    # Create datasets
    train_dataset = TensorDataset(
        cat_tensor[train_indices],
        num_tensor[train_indices],
        labels_tensor[train_indices],
    )
    val_dataset = TensorDataset(
        cat_tensor[val_indices],
        num_tensor[val_indices],
        labels_tensor[val_indices],
    )
    
    # Create loaders
    train_loader = DataLoader(
        train_dataset,
        batch_size=batch_size,
        shuffle=shuffle_train,
        num_workers=0,
    )
    val_loader = DataLoader(
        val_dataset,
        batch_size=batch_size,
        shuffle=False,
        num_workers=0,
    )
    
    logger.info(f"Created dataloaders: train={len(train_dataset)}, "
               f"val={len(val_dataset)}, batch_size={batch_size}")
    
    return train_loader, val_loader


def train_risk_model(
    training_data: List[Dict[str, Any]],
    output_dir: str | Path = "models/risk_models",
    config: Optional[Dict[str, Any]] = None,
    num_epochs: int = 20,
    bottleneck_dim: int = 16,
    mode: str = "autoencoder",
) -> Dict[str, Any]:
    """
    Complete training pipeline (high-level).
    
    Args:
        training_data: List of artifacts with 'label' field
        output_dir: Where to save model and metadata
        config: Configuration dict (or use default)
        num_epochs: Number of training epochs
    
    Returns:
        Training results
    """
    
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Use default config if not provided
    if config is None:
        config = DEFAULT_LOCAL_CONFIG
    
    model_cfg = config["model"]
    prep_cfg = config["preprocessing"]
    
    logger.info(f"Starting training pipeline: {len(training_data)} samples, "
               f"{num_epochs} epochs")
    
    # Create and fit preprocessor
    encoder = FeatureEncoder(prep_cfg.categorical_features, prep_cfg.numeric_features)
    encoder.fit(training_data, scaler_type=prep_cfg.normalization)
    
    preprocessor = ArtifactPreprocessor(encoder)
    
    # Save encoder
    encoder_path = output_dir / "encoder.pkl"
    encoder.save(encoder_path)
    
    # Create Model Based on Mode
    if mode == "supervised":
        model = RiskScoringMLP(
            num_categorical_features=len(prep_cfg.categorical_features),
            num_numeric_features=len(prep_cfg.numeric_features),
            categorical_vocab_sizes={i: sz for i, sz in enumerate(encoder.vocab_sizes.values())},
            embedding_dims={i: prep_cfg.embedding_dim for i in range(len(prep_cfg.categorical_features))},
            hidden_layers=[128, 64, 32],
            num_classes=3,
            dropout_rate=model_cfg.dropout_rate,
        )
    else:
        model = RiskAutoencoder(
            num_categorical_features=len(prep_cfg.categorical_features),
            num_numeric_features=len(prep_cfg.numeric_features),
            categorical_vocab_sizes={i: sz for i, sz in enumerate(encoder.vocab_sizes.values())},
            embedding_dims={i: prep_cfg.embedding_dim for i in range(len(prep_cfg.categorical_features))},
            hidden_dim=64,
            bottleneck_dim=bottleneck_dim,
            dropout_rate=model_cfg.dropout_rate,
        )
    
    # Log model info
    log_model_info(model)
    
    # Create dataloaders
    train_loader, val_loader = create_dataloaders(
        training_data,
        preprocessor,
        train_split=0.8,
        batch_size=model_cfg.batch_size,
        mode=mode,
    )
    
    # Train
    trainer = RiskModelTrainer(
        model,
        preprocessor,
        device=model_cfg.device,
        learning_rate=model_cfg.learning_rate,
        weight_decay=model_cfg.weight_decay,
        model_cfg=model_cfg,
        prep_cfg=prep_cfg,
        mode=mode,
    )
    
    results = trainer.fit(
        train_loader,
        val_loader,
        num_epochs=num_epochs,
        checkpoint_dir=output_dir,
    )
    
    # Save final model
    final_model_path = output_dir / "final_model.pt"
    save_model(model, final_model_path, metadata={
        "config": {
            "model": {k: v for k, v in vars(model_cfg).items() if not k.startswith("_")},
            "preprocessing": {k: v for k, v in vars(prep_cfg).items() if not k.startswith("_")},
        },
        "training_info": results,
        "num_classes": model_cfg.num_classes,
        "class_names": model_cfg.class_names,
    })
    
    # Save training results
    results_path = output_dir / "training_results.json"
    with open(results_path, "w") as f:
        json.dump(results, f, indent=2)
    
    logger.info(f"Training complete. Model saved to {final_model_path}")
    
    return results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="AEGIS AI Risk Engine — Training CLI")
    parser.add_argument("--data", type=str, required=True, help="Path to training data JSON")
    parser.add_argument("--output", type=str, default="models/risk_models", help="Output directory")
    parser.add_argument("--epochs", type=int, default=20, help="Number of training epochs")
    parser.add_argument("--batch-size", type=int, default=32, help="Batch size")
    parser.add_argument("--lr", type=float, default=0.001, help="Learning rate")
    parser.add_argument("--bottleneck", type=int, default=16, help="Bottleneck dimension (AE mode)")
    parser.add_argument("--mode", type=str, choices=["autoencoder", "supervised"], default="autoencoder", help="Training mode")
    
    args = parser.parse_args()
    
    print("\n" + "="*60)
    print("AEGIS AI Risk Engine — XDR Model Training")
    print("="*60 + "\n")
    
    data_path = Path(args.data)
    if not data_path.exists():
        print(f"Error: Data file not found at {data_path}")
        exit(1)
        
    print(f"Loading dataset from {data_path}...")
    with open(data_path, "r") as f:
        training_data = json.load(f)
    print(f"Loaded {len(training_data)} events.")
    
    # Update default config with CLI overrides if needed
    config = DEFAULT_LOCAL_CONFIG
    config["model"].batch_size = args.batch_size
    config["model"].learning_rate = args.lr
    
    # Train model
    results = train_risk_model(
        training_data=training_data,
        output_dir=args.output,
        num_epochs=args.epochs,
        bottleneck_dim=args.bottleneck,
        mode=args.mode,
        config=config,
    )
    
    print(f"\nTraining Results:")
    print(f"  Epochs trained: {results['epochs_trained']}")
    print(f"  Avg Loss: {results['best_val_loss']:.4f}")
    print(f"\nModel saved to: {args.output}/final_model.pt")

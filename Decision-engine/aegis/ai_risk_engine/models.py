"""
models.py — AI Risk Engine Neural Network Architectures
=========================================================
PyTorch implementations for lightweight risk scoring models.
Designed for local deployment on forensic machines.
"""

from __future__ import annotations

import logging
import torch
import torch.nn as nn
from typing import Dict, List, Optional, Tuple
from pathlib import Path

logger = logging.getLogger("aegis.ai_risk_engine.models")


class RiskScoringMLP(nn.Module):
    """
    Multi-Layer Perceptron for forensic risk scoring.
    
    Input:
      - Categorical features (encoded integers) -> Embedding layers
      - Numeric features (normalized floats) -> Direct input
    
    Output:
      - Logits for classification (3 classes: Normal, Suspicious, Critical)
    
    Architecture:
      - Embedding layers for categorical features
      - Concatenate embeddings + numeric features
      - Dense layers with batch normalization + dropout
      - Output layer with softmax
    """
    
    def __init__(
        self,
        num_categorical_features: int,
        num_numeric_features: int,
        categorical_vocab_sizes: Dict[int, int],  # {feature_idx: vocab_size}
        embedding_dims: Dict[int, int],  # {feature_idx: embedding_dim}
        hidden_layers: List[int],
        num_classes: int = 3,
        dropout_rate: float = 0.3,
        use_batch_norm: bool = True,
        activation: str = "relu",
    ):
        """
        Args:
            num_categorical_features: Number of categorical features
            num_numeric_features: Number of numeric features
            categorical_vocab_sizes: Dict mapping feature index to vocabulary size
            embedding_dims: Dict mapping feature index to embedding dimension
            hidden_layers: List of hidden layer sizes (e.g., [128, 64, 32])
            num_classes: Number of output classes (2 or 3)
            dropout_rate: Dropout probability
            use_batch_norm: Whether to use batch normalization
            activation: Activation function ('relu', 'elu', 'gelu')
        """
        super().__init__()
        
        self.num_categorical_features = num_categorical_features
        self.num_numeric_features = num_numeric_features
        self.num_classes = num_classes
        self.use_batch_norm = use_batch_norm
        
        # Embedding layers for categorical features
        self.embeddings = nn.ModuleList()
        embedding_output_size = 0
        
        for feat_idx in range(num_categorical_features):
            vocab_size = categorical_vocab_sizes.get(feat_idx, 64)
            embed_dim = embedding_dims.get(feat_idx, 8)
            
            # Handle unseen categories by reserving vocab_size + 1
            self.embeddings.append(nn.Embedding(vocab_size + 1, embed_dim, padding_idx=0))
            embedding_output_size += embed_dim
        
        logger.info(f"Embedding output size: {embedding_output_size}")
        
        # Input to first hidden layer
        input_size = embedding_output_size + num_numeric_features
        
        # Build dense layers
        self.dense_layers = nn.ModuleList()
        self.batch_norms = nn.ModuleList()
        self.dropouts = nn.ModuleList()
        
        current_size = input_size
        
        for hidden_size in hidden_layers:
            # Linear layer
            self.dense_layers.append(nn.Linear(current_size, hidden_size))
            
            # Batch norm
            if use_batch_norm:
                self.batch_norms.append(nn.BatchNorm1d(hidden_size))
            else:
                self.batch_norms.append(nn.Identity())
            
            # Dropout
            self.dropouts.append(nn.Dropout(dropout_rate))
            
            current_size = hidden_size
        
        # Output layer
        self.output_layer = nn.Linear(current_size, num_classes)
        
        # Activation function
        if activation == "relu":
            self.activation = nn.ReLU()
        elif activation == "elu":
            self.activation = nn.ELU()
        elif activation == "gelu":
            self.activation = nn.GELU()
        else:
            raise ValueError(f"Unknown activation: {activation}")
        
        logger.info(f"RiskScoringMLP created: {num_categorical_features} cat features, "
                   f"{num_numeric_features} num features, hidden={hidden_layers}, "
                   f"num_classes={num_classes}")
    
    def forward(
        self,
        categorical: torch.Tensor,
        numeric: torch.Tensor,
    ) -> torch.Tensor:
        """
        Forward pass.
        
        Args:
            categorical: Shape (batch_size, num_categorical_features) - integer IDs
            numeric: Shape (batch_size, num_numeric_features) - float values
        
        Returns:
            logits: Shape (batch_size, num_classes) - raw output scores
        """
        # Embedding lookup for categorical features
        embedded_list = []
        for i, embedding_layer in enumerate(self.embeddings):
            embedded = embedding_layer(categorical[:, i])  # (batch_size, embed_dim)
            embedded_list.append(embedded)
        
        # Concatenate embeddings and numeric features
        embedded = torch.cat(embedded_list, dim=1) if embedded_list else torch.empty(
            (categorical.shape[0], 0), device=categorical.device, dtype=numeric.dtype
        )
        x = torch.cat([embedded, numeric], dim=1)  # (batch_size, total_features)
        
        # Pass through dense layers
        for dense, bn, dropout in zip(self.dense_layers, self.batch_norms, self.dropouts):
            x = dense(x)
            x = bn(x)
            x = self.activation(x)
            x = dropout(x)
        
        # Output layer (no activation - will use softmax in loss)
        logits = self.output_layer(x)  # (batch_size, num_classes)
        
        return logits
    
    def predict_proba(self, categorical: torch.Tensor, numeric: torch.Tensor) -> torch.Tensor:
        """
        Get probability distribution over classes.
        
        Returns:
            probabilities: Shape (batch_size, num_classes), summing to 1
        """
        logits = self(categorical, numeric)
        probabilities = torch.softmax(logits, dim=1)
        return probabilities
    
    def predict(self, categorical: torch.Tensor, numeric: torch.Tensor) -> Tuple[
        torch.Tensor, torch.Tensor, torch.Tensor
    ]:
        """
        Get class predictions and confidence scores.
        
        Returns:
            Tuple of (class_ids, class_names, max_probabilities)
                class_ids: Shape (batch_size,) - class indices
                max_probabilities: Shape (batch_size,) - max probability for each sample
        """
        with torch.no_grad():
            proba = self.predict_proba(categorical, numeric)
            max_proba, class_ids = torch.max(proba, dim=1)
        
        return class_ids, max_proba


class TabularRiskTransformer(nn.Module):
    """
    Transformer-based architecture for tabular risk scoring.
    More sophisticated than MLP - suitable for GPU deployment.
    """
    
    def __init__(
        self,
        num_categorical_features: int,
        num_numeric_features: int,
        categorical_vocab_sizes: Dict[int, int],
        embedding_dims: Dict[int, int],
        num_classes: int = 3,
        hidden_size: int = 64,
        num_heads: int = 4,
        num_layers: int = 2,
        dropout_rate: float = 0.2,
    ):
        """
        Args:
            Similar to RiskScoringMLP
            hidden_size: Size of transformer hidden dimension
            num_heads: Number of attention heads
            num_layers: Number of transformer layers
        """
        super().__init__()
        
        self.num_categorical_features = num_categorical_features
        self.num_numeric_features = num_numeric_features
        self.num_classes = num_classes
        self.hidden_size = hidden_size
        
        # Embeddings for categorical features
        self.embeddings = nn.ModuleList()
        total_embed_size = 0
        
        for feat_idx in range(num_categorical_features):
            vocab_size = categorical_vocab_sizes.get(feat_idx, 64)
            embed_dim = embedding_dims.get(feat_idx, 8)
            self.embeddings.append(nn.Embedding(vocab_size + 1, embed_dim, padding_idx=0))
            total_embed_size += embed_dim
        
        # Project embeddings & numeric to hidden_size
        input_size = total_embed_size + num_numeric_features
        self.input_projection = nn.Linear(input_size, hidden_size)
        
        # Transformer encoder
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=hidden_size,
            nhead=num_heads,
            dim_feedforward=hidden_size * 2,
            dropout=dropout_rate,
            batch_first=True,
        )
        self.transformer_encoder = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        
        # Output head
        self.output_head = nn.Sequential(
            nn.Linear(hidden_size, hidden_size // 2),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(hidden_size // 2, num_classes),
        )
        
        logger.info(f"TabularRiskTransformer created: hidden_size={hidden_size}, "
                   f"num_heads={num_heads}, num_layers={num_layers}")
    
    def forward(self, categorical: torch.Tensor, numeric: torch.Tensor) -> torch.Tensor:
        """Forward pass for transformer model."""
        
        # Embed categorical features
        embedded_list = []
        for i, embedding_layer in enumerate(self.embeddings):
            embedded = embedding_layer(categorical[:, i])
            embedded_list.append(embedded)
        
        # Concatenate and project
        embedded = torch.cat(embedded_list, dim=1) if embedded_list else torch.empty(
            (categorical.shape[0], 0), device=categorical.device, dtype=numeric.dtype
        )
        x = torch.cat([embedded, numeric], dim=1)
        x = self.input_projection(x)  # (batch_size, hidden_size)
        
        # Add sequence dimension for transformer
        x = x.unsqueeze(1)  # (batch_size, 1, hidden_size)
        
        # Apply transformer
        x = self.transformer_encoder(x)  # (batch_size, 1, hidden_size)
        
        # Global average pooling / take [CLS] token equivalent
        x = x[:, 0, :]  # (batch_size, hidden_size)
        
        # Output
        logits = self.output_head(x)
        
        return logits
    
    def predict_proba(self, categorical: torch.Tensor, numeric: torch.Tensor) -> torch.Tensor:
        """Get probability distribution."""
        logits = self(categorical, numeric)
        return torch.softmax(logits, dim=1)
    
    def predict(self, categorical: torch.Tensor, numeric: torch.Tensor) -> Tuple[
        torch.Tensor, torch.Tensor
    ]:
        """Get class predictions and confidence scores."""
        with torch.no_grad():
            proba = self.predict_proba(categorical, numeric)
            max_proba, class_ids = torch.max(proba, dim=1)
        return class_ids, max_proba


class RiskAutoencoder(nn.Module):
    """
    Semi-Supervised Deep Autoencoder for XDR Anomaly Detection.
    Trains only on NORMAL traffic to learn expected sequences/features.
    Anomalies (Threats) will yield high Reconstruction Error (MSE).
    """

    def __init__(
        self,
        num_categorical_features: int,
        num_numeric_features: int,
        categorical_vocab_sizes: Dict[int, int],
        embedding_dims: Dict[int, int],
        hidden_dim: int = 64,
        bottleneck_dim: int = 16,
        dropout_rate: float = 0.2,
    ):
        super().__init__()
        
        self.num_categorical_features = num_categorical_features
        self.num_numeric_features = num_numeric_features
        
        # Categorical Embeddings
        self.embeddings = nn.ModuleList()
        total_embed_size = 0
        for feat_idx in range(num_categorical_features):
            vocab_size = categorical_vocab_sizes.get(feat_idx, 64)
            embed_dim = embedding_dims.get(feat_idx, 8)
            self.embeddings.append(nn.Embedding(vocab_size + 1, embed_dim, padding_idx=0))
            total_embed_size += embed_dim
            
        input_size = total_embed_size + num_numeric_features
        
        # Encoder (Compression)
        self.encoder = nn.Sequential(
            nn.Linear(input_size, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Linear(hidden_dim // 2, bottleneck_dim) # Bottleneck
        )
        
        # Decoder (Reconstruction) - Output only numeric features
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Linear(hidden_dim // 2, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(hidden_dim, num_numeric_features) # Reconstruct ONLY numeric
        )
        
        logger.info(f"RiskAutoencoder created: input_size={input_size}, bottleneck={bottleneck_dim}")

    def get_input_features(self, categorical: torch.Tensor, numeric: torch.Tensor) -> torch.Tensor:
        embedded_list = []
        for i, embedding_layer in enumerate(self.embeddings):
            embedded = embedding_layer(categorical[:, i])
            embedded_list.append(embedded)
            
        embedded = torch.cat(embedded_list, dim=1) if embedded_list else torch.empty(
            (categorical.shape[0], 0), device=categorical.device, dtype=numeric.dtype
        )
        return torch.cat([embedded, numeric], dim=1)

    def forward(self, categorical: torch.Tensor, numeric: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        """
        Returns:
            (original_numeric, reconstructed_numeric)
        """
        x = self.get_input_features(categorical, numeric)
        latent = self.encoder(x)
        reconstructed = self.decoder(latent)
        return numeric, reconstructed

    def predict_anomaly_score(self, categorical: torch.Tensor, numeric: torch.Tensor) -> torch.Tensor:
        """
        Higher score = more anomalous (higher risk).
        """
        self.eval()
        with torch.no_grad():
            original_num, reconstructed_num = self(categorical, numeric)
            mse = torch.mean((original_num - reconstructed_num) ** 2, dim=1)
        return mse


def save_model(
    model: nn.Module,
    path: str | Path,
    metadata: Optional[Dict] = None,
) -> None:
    """
    Save model checkpoint with metadata.
    
    Args:
        model: PyTorch model
        path: Save path
        metadata: Optional dict with model configuration
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    checkpoint = {
        "model_state_dict": model.state_dict(),
        "model_class": model.__class__.__name__,
        "metadata": metadata or {},
    }
    
    torch.save(checkpoint, path)
    logger.info(f"Model saved to {path}")


def load_model(
    path: str | Path,
    model_class: type,
    **kwargs,
) -> nn.Module:
    """
    Load model checkpoint.
    
    Args:
        path: Checkpoint path
        model_class: Model class (RiskScoringMLP or TabularRiskTransformer)
        kwargs: Arguments to pass to model constructor
    
    Returns:
        Loaded model
    """
    path = Path(path)
    
    checkpoint = torch.load(path, map_location=torch.device("cpu"))
    model = model_class(**kwargs)
    model.load_state_dict(checkpoint["model_state_dict"])
    
    logger.info(f"Model loaded from {path}")
    return model

"""
sequence_models.py — Behavioral Deep Learning Models for AEGIS XDR
====================================================================
Production-grade PyTorch implementations for sequence learning:
  • LSTM-based Risk Encoder
  • GRU-based Risk Encoder
  • Transformer-based Risk Encoder
  • Anomaly Detection Autoencoder

Designed for attack chain detection and behavioral pattern learning.
"""

from __future__ import annotations

import logging
import math
import torch
import torch.nn as nn
from typing import Dict, List, Optional, Tuple
from pathlib import Path

logger = logging.getLogger("aegis.ai_risk_engine.sequence_models")


# ═══════════════════════════════════════════════════════════════════════════════
# 1. EMBEDDING & ENCODING LAYERS
# ═══════════════════════════════════════════════════════════════════════════════

class PositionalEncoding(nn.Module):
    """
    Positional encoding for Transformer (Vaswani et al. 2017).
    Provides sequence position information to transformer layers.
    """
    
    def __init__(self, d_model: int, max_seq_length: int = 512, dropout: float = 0.1):
        super().__init__()
        self.dropout = nn.Dropout(p=dropout)
        
        # Create positional encoding matrix
        pe = torch.zeros(max_seq_length, d_model)
        position = torch.arange(0, max_seq_length, dtype=torch.float).unsqueeze(1)
        
        div_term = torch.exp(
            torch.arange(0, d_model, 2, dtype=torch.float) * 
            -(math.log(10000.0) / d_model)
        )
        
        pe[:, 0::2] = torch.sin(position * div_term)
        if d_model % 2 == 1:
            pe[:, 1::2] = torch.cos(position * div_term[:-1])
        else:
            pe[:, 1::2] = torch.cos(position * div_term)
        
        pe = pe.unsqueeze(0)  # (1, max_seq_length, d_model)
        self.register_buffer('pe', pe)
    
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """
        Args:
            x: (batch_size, seq_length, d_model)
        
        Returns:
            x + positional encoding: (batch_size, seq_length, d_model)
        """
        x = x + self.pe[:, :x.size(1), :]
        return self.dropout(x)


class EmbeddingLayer(nn.Module):
    """
    Multi-field embedding layer for categorical features.
    Handles: process_name, event_id, command_line, parent_process, etc.
    """
    
    def __init__(
        self,
        vocab_sizes: Dict[str, int],
        embedding_dims: Dict[str, int] | int = 32,
        padding_idx: int = 0,
    ):
        """
        Args:
            vocab_sizes: {field_name: vocab_size}
            embedding_dims: {field_name: embedding_dim} or shared embedding_dim
            padding_idx: Padding token index (typically 0)
        """
        super().__init__()
        
        self.field_names = list(vocab_sizes.keys())
        self.embeddings = nn.ModuleDict()
        self.embedding_output_size = 0
        
        for field_name, vocab_size in vocab_sizes.items():
            if isinstance(embedding_dims, dict):
                embed_dim = embedding_dims.get(field_name, 32)
            else:
                embed_dim = embedding_dims
            
            # Reserve +1 for OOV (out-of-vocabulary)
            emb = nn.Embedding(vocab_size + 1, embed_dim, padding_idx=padding_idx)
            self.embeddings[field_name] = emb
            self.embedding_output_size += embed_dim
            
            logger.debug(f"Embedding {field_name}: vocab_size={vocab_size}, embed_dim={embed_dim}")
    
    def forward(self, features: Dict[str, torch.Tensor]) -> torch.Tensor:
        """
        Args:
            features: {field_name: (batch_size, seq_length)}
        
        Returns:
            Concatenated embeddings: (batch_size, seq_length, total_embedding_dim)
        """
        embeddings_list = []
        
        for field_name in self.field_names:
            if field_name in features:
                emb = self.embeddings[field_name](features[field_name])  # (batch, seq, embed_dim)
                embeddings_list.append(emb)
        
        # Concatenate all embeddings along embedding dimension
        return torch.cat(embeddings_list, dim=-1)  # (batch, seq, total_embedding_dim)


# ═══════════════════════════════════════════════════════════════════════════════
# 2. SEQUENCE MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class LSTMRiskSequenceEncoder(nn.Module):
    """
    LSTM-based sequence encoder for behavioral risk detection.
    
    Architecture:
      Input → Embedding → LSTM (bidirectional) → Attention → Dense → Output
    
    Example:
        model = LSTMRiskSequenceEncoder(
            vocab_sizes={'event_id': 256, 'process_name': 512},
            embedding_dims={'event_id': 16, 'process_name': 32},
            num_numeric_features=8,
            lstm_hidden_size=128,
            num_classes=3
        )
        
        batch = {
            'categorical': {
                'event_id': torch.randint(0, 256, (32, 50)),      # (batch, seq)
                'process_name': torch.randint(0, 512, (32, 50))
            },
            'numeric': torch.randn(32, 50, 8),                    # (batch, seq, features)
            'mask': torch.ones(32, 50)                            # (batch, seq)
        }
        logits = model(batch)  # (32, 3)
    """
    
    def __init__(
        self,
        vocab_sizes: Dict[str, int],
        embedding_dims: Dict[str, int] | int = 32,
        num_numeric_features: int = 8,
        lstm_hidden_size: int = 128,
        num_lstm_layers: int = 2,
        num_classes: int = 3,
        dropout_rate: float = 0.3,
        use_attention: bool = True,
        use_bidirectional: bool = True,
        padding_idx: int = 0,
    ):
        """
        Args:
            vocab_sizes: Categories vocab sizes {field: size}
            embedding_dims: Embedding dimensions for each category
            num_numeric_features: Number of numeric features per timestep
            lstm_hidden_size: LSTM hidden state dimension
            num_lstm_layers: Number of stacked LSTM layers
            num_classes: Number of output classes
            dropout_rate: Dropout probability
            use_attention: Whether to use attention mechanism
            use_bidirectional: Whether to use bidirectional LSTM
            padding_idx: Padding token index
        """
        super().__init__()
        
        self.vocab_sizes = vocab_sizes
        self.num_classes = num_classes
        self.use_attention = use_attention
        self.lstm_hidden_size = lstm_hidden_size
        self.padding_idx = padding_idx
        
        # Embedding layer
        self.embedding = EmbeddingLayer(vocab_sizes, embedding_dims, padding_idx)
        embedding_output_size = self.embedding.embedding_output_size
        
        # Input to LSTM: concatenate embeddings + numeric features
        lstm_input_size = embedding_output_size + num_numeric_features
        
        # Bidirectional LSTM
        self.lstm = nn.LSTM(
            input_size=lstm_input_size,
            hidden_size=lstm_hidden_size,
            num_layers=num_lstm_layers,
            batch_first=True,
            dropout=dropout_rate if num_lstm_layers > 1 else 0,
            bidirectional=use_bidirectional,
        )
        
        lstm_output_size = lstm_hidden_size * (2 if use_bidirectional else 1)
        
        # Attention layer (optional)
        if use_attention:
            self.attention = nn.MultiheadAttention(
                embed_dim=lstm_output_size,
                num_heads=4,
                dropout=dropout_rate,
                batch_first=True,
            )
            attention_output_size = lstm_output_size
        else:
            attention_output_size = lstm_output_size
        
        # Classification head
        self.fc_layers = nn.Sequential(
            nn.Linear(attention_output_size, lstm_hidden_size),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(lstm_hidden_size, lstm_hidden_size // 2),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(lstm_hidden_size // 2, num_classes),
        )
        
        logger.info(
            f"LSTMRiskSequenceEncoder: embedding_out={embedding_output_size}, "
            f"lstm_input={lstm_input_size}, lstm_hidden={lstm_hidden_size}, "
            f"use_attention={use_attention}"
        )
    
    def forward(
        self,
        categorical_features: Dict[str, torch.Tensor],
        numeric_features: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """
        Args:
            categorical_features: {field: (batch_size, seq_length)}
            numeric_features: (batch_size, seq_length, num_numeric)
            mask: (batch_size, seq_length) - 1 for valid, 0 for padding
        
        Returns:
            logits: (batch_size, num_classes)
        """
        # Embed categorical features: (batch, seq, embedding_dim)
        cat_emb = self.embedding(categorical_features)
        
        # Concatenate embeddings with numeric features
        # (batch, seq, embedding_dim + num_numeric)
        x = torch.cat([cat_emb, numeric_features], dim=-1)
        
        # LSTM forward: (batch, seq, lstm_output_size)
        lstm_out, (h_n, c_n) = self.lstm(x)
        
        # Apply attention if enabled
        if self.use_attention:
            if mask is not None:
                # Create attention mask (False for invalid, True for valid)
                attn_mask = (mask == 0)  # (batch, seq)
            else:
                attn_mask = None
            
            attn_out, _ = self.attention(
                lstm_out, lstm_out, lstm_out,
                key_padding_mask=attn_mask,
            )
            lstm_out = attn_out
        
        # Get sequence representation (mean pooling over time)
        if mask is not None:
            # Masked mean pooling
            mask_expanded = mask.unsqueeze(-1)  # (batch, seq, 1)
            sum_out = (lstm_out * mask_expanded).sum(dim=1)  # (batch, lstm_output_size)
            count = mask_expanded.sum(dim=1)  # (batch, 1)
            seq_repr = sum_out / (count + 1e-9)  # (batch, lstm_output_size)
        else:
            seq_repr = lstm_out.mean(dim=1)  # (batch, lstm_output_size)
        
        # Classification head
        logits = self.fc_layers(seq_repr)  # (batch, num_classes)
        
        return logits


class GRURiskSequenceEncoder(nn.Module):
    """
    GRU-based alternative to LSTM with fewer parameters.
    More efficient for resource-constrained environments.
    """
    
    def __init__(
        self,
        vocab_sizes: Dict[str, int],
        embedding_dims: Dict[str, int] | int = 32,
        num_numeric_features: int = 8,
        gru_hidden_size: int = 128,
        num_gru_layers: int = 2,
        num_classes: int = 3,
        dropout_rate: float = 0.3,
        use_bidirectional: bool = True,
        padding_idx: int = 0,
    ):
        """Similar to LSTM but uses GRU cells."""
        super().__init__()
        
        self.vocab_sizes = vocab_sizes
        self.num_classes = num_classes
        self.gru_hidden_size = gru_hidden_size
        self.padding_idx = padding_idx
        
        # Embedding layer
        self.embedding = EmbeddingLayer(vocab_sizes, embedding_dims, padding_idx)
        embedding_output_size = self.embedding.embedding_output_size
        
        gru_input_size = embedding_output_size + num_numeric_features
        
        # Bidirectional GRU
        self.gru = nn.GRU(
            input_size=gru_input_size,
            hidden_size=gru_hidden_size,
            num_layers=num_gru_layers,
            batch_first=True,
            dropout=dropout_rate if num_gru_layers > 1 else 0,
            bidirectional=use_bidirectional,
        )
        
        gru_output_size = gru_hidden_size * (2 if use_bidirectional else 1)
        
        # Classification head
        self.fc_layers = nn.Sequential(
            nn.Linear(gru_output_size, gru_hidden_size),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(gru_hidden_size, gru_hidden_size // 2),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(gru_hidden_size // 2, num_classes),
        )
        
        logger.info(
            f"GRURiskSequenceEncoder: embedding_out={embedding_output_size}, "
            f"gru_hidden={gru_hidden_size}"
        )
    
    def forward(
        self,
        categorical_features: Dict[str, torch.Tensor],
        numeric_features: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """Similar interface to LSTMRiskSequenceEncoder."""
        cat_emb = self.embedding(categorical_features)
        x = torch.cat([cat_emb, numeric_features], dim=-1)
        
        gru_out, h_n = self.gru(x)
        
        # Mean pooling
        if mask is not None:
            mask_expanded = mask.unsqueeze(-1)
            sum_out = (gru_out * mask_expanded).sum(dim=1)
            count = mask_expanded.sum(dim=1)
            seq_repr = sum_out / (count + 1e-9)
        else:
            seq_repr = gru_out.mean(dim=1)
        
        logits = self.fc_layers(seq_repr)
        return logits


class TransformerRiskSequenceEncoder(nn.Module):
    """
    Transformer-based sequence encoder for parallel sequence processing.
    
    Advantages over RNN:
      • Better at capturing long-range dependencies
      • Fully parallelizable (better GPU utilization)
      • Attention weights are interpretable (forensics!)
    
    Architecture:
      Input → Embedding → Positional Encoding → Transformer Stack → Head
    """
    
    def __init__(
        self,
        vocab_sizes: Dict[str, int],
        embedding_dims: Dict[str, int] | int = 32,
        num_numeric_features: int = 8,
        d_model: int = 128,
        num_heads: int = 8,
        num_layers: int = 4,
        feedforward_dim: int = 256,
        num_classes: int = 3,
        dropout_rate: float = 0.3,
        padding_idx: int = 0,
        max_seq_length: int = 512,
    ):
        """
        Args:
            vocab_sizes: Categories vocab sizes
            embedding_dims: Embedding dimensions
            num_numeric_features: Numeric features per timestep
            d_model: Model dimension (must be divisible by num_heads)
            num_heads: Number of attention heads
            num_layers: Number of transformer encoder layers
            feedforward_dim: FFN hidden dimension
            num_classes: Output classes
            dropout_rate: Dropout probability
            padding_idx: Padding token index
            max_seq_length: Maximum sequence length for positional encoding
        """
        super().__init__()
        
        self.vocab_sizes = vocab_sizes
        self.num_classes = num_classes
        self.d_model = d_model
        
        # Embedding layer
        self.embedding = EmbeddingLayer(vocab_sizes, embedding_dims, padding_idx)
        embedding_output_size = self.embedding.embedding_output_size
        
        # Project concatenated embeddings + numeric to d_model
        input_size = embedding_output_size + num_numeric_features
        self.input_projection = nn.Linear(input_size, d_model)
        
        # Positional encoding
        self.positional_encoding = PositionalEncoding(d_model, max_seq_length, dropout_rate)
        
        # Transformer encoder
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=num_heads,
            dim_feedforward=feedforward_dim,
            dropout=dropout_rate,
            batch_first=True,
            activation='gelu',
        )
        
        self.transformer_encoder = nn.TransformerEncoder(
            encoder_layer,
            num_layers=num_layers,
        )
        
        # Classification head
        self.fc_layers = nn.Sequential(
            nn.Linear(d_model, d_model // 2),
            nn.ReLU(),
            nn.Dropout(dropout_rate),
            nn.Linear(d_model // 2, num_classes),
        )
        
        logger.info(
            f"TransformerRiskSequenceEncoder: d_model={d_model}, "
            f"num_heads={num_heads}, num_layers={num_layers}"
        )
    
    def forward(
        self,
        categorical_features: Dict[str, torch.Tensor],
        numeric_features: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """
        Args:
            categorical_features: {field: (batch_size, seq_length)}
            numeric_features: (batch_size, seq_length, num_numeric)
            mask: (batch_size, seq_length) - 1 for valid, 0 for padding
        
        Returns:
            logits: (batch_size, num_classes)
        """
        # Embed and concatenate
        cat_emb = self.embedding(categorical_features)
        x = torch.cat([cat_emb, numeric_features], dim=-1)  # (batch, seq, input_size)
        
        # Project to model dimension
        x = self.input_projection(x)  # (batch, seq, d_model)
        
        # Add positional encoding
        x = self.positional_encoding(x)
        
        # Transformer encoder with mask
        if mask is not None:
            src_key_padding_mask = (mask == 0)  # (batch, seq)
        else:
            src_key_padding_mask = None
        
        x = self.transformer_encoder(x, src_key_padding_mask=src_key_padding_mask)
        
        # Mean pooling
        if mask is not None:
            mask_expanded = mask.unsqueeze(-1)
            sum_out = (x * mask_expanded).sum(dim=1)
            count = mask_expanded.sum(dim=1)
            seq_repr = sum_out / (count + 1e-9)
        else:
            seq_repr = x.mean(dim=1)
        
        logits = self.fc_layers(seq_repr)
        return logits


# ═══════════════════════════════════════════════════════════════════════════════
# 3. ANOMALY DETECTION AUTOENCODER
# ═══════════════════════════════════════════════════════════════════════════════

class BehavioralAutoencoder(nn.Module):
    """
    Variational Autoencoder (VAE) for unsupervised anomaly detection.
    Learns normal behavior patterns, flags deviations as anomalies.
    
    Uses:
      • Dimensionality reduction for behavior representation
      • Reconstruction error as anomaly score
      • Generative modeling for synthetic attack scenarios
    """
    
    def __init__(
        self,
        input_size: int,
        latent_dim: int = 32,
        hidden_layers: List[int] = None,
        dropout_rate: float = 0.2,
        kl_weight: float = 0.001,
    ):
        """
        Args:
            input_size: Input feature dimension (flattened sequence)
            latent_dim: Latent space dimension
            hidden_layers: Encoder hidden layer sizes
            dropout_rate: Dropout probability
            kl_weight: Weight for KL divergence in ELBO loss
        """
        super().__init__()
        
        if hidden_layers is None:
            hidden_layers = [256, 128]
        
        self.latent_dim = latent_dim
        self.input_size = input_size
        self.kl_weight = kl_weight
        
        # Encoder
        encoder_layers = []
        prev_size = input_size
        
        for hidden_size in hidden_layers:
            encoder_layers.append(nn.Linear(prev_size, hidden_size))
            encoder_layers.append(nn.ReLU())
            encoder_layers.append(nn.Dropout(dropout_rate))
            prev_size = hidden_size
        
        self.encoder = nn.Sequential(*encoder_layers)
        
        # Latent distribution (mean and log-variance)
        self.fc_mu = nn.Linear(prev_size, latent_dim)
        self.fc_logvar = nn.Linear(prev_size, latent_dim)
        
        # Decoder
        decoder_layers = []
        hidden_layers_reversed = list(reversed(hidden_layers))
        prev_size = latent_dim
        
        for hidden_size in hidden_layers_reversed:
            decoder_layers.append(nn.Linear(prev_size, hidden_size))
            decoder_layers.append(nn.ReLU())
            decoder_layers.append(nn.Dropout(dropout_rate))
            prev_size = hidden_size
        
        decoder_layers.append(nn.Linear(prev_size, input_size))
        self.decoder = nn.Sequential(*decoder_layers)
        
        logger.info(
            f"BehavioralAutoencoder: input_size={input_size}, "
            f"latent_dim={latent_dim}, kl_weight={kl_weight}"
        )
    
    def encode(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        """Returns mean and log-variance of latent distribution."""
        h = self.encoder(x)
        mu = self.fc_mu(h)
        logvar = self.fc_logvar(h)
        return mu, logvar
    
    def sample_latent(self, mu: torch.Tensor, logvar: torch.Tensor) -> torch.Tensor:
        """Reparameterization trick for backprop through sampling."""
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        z = mu + eps * std
        return z
    
    def decode(self, z: torch.Tensor) -> torch.Tensor:
        """Reconstruct from latent code."""
        return self.decoder(z)
    
    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """
        Args:
            x: (batch_size, input_size)
        
        Returns:
            reconstruction: (batch_size, input_size)
            mu: (batch_size, latent_dim)
            logvar: (batch_size, latent_dim)
        """
        mu, logvar = self.encode(x)
        z = self.sample_latent(mu, logvar)
        reconstruction = self.decode(z)
        return reconstruction, mu, logvar
    
    def compute_loss(
        self,
        x: torch.Tensor,
        reconstruction: torch.Tensor,
        mu: torch.Tensor,
        logvar: torch.Tensor,
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """
        ELBO Loss = Reconstruction Loss + KL Divergence
        
        Returns:
            total_loss, reconstruction_loss, kl_loss
        """
        # Reconstruction loss (MSE)
        recon_loss = nn.functional.mse_loss(reconstruction, x, reduction='mean')
        
        # KL divergence (Kullback-Leibler divergence from N(0,1))
        kl_loss = -0.5 * torch.sum(1 + logvar - mu.pow(2) - logvar.exp()) / x.size(0)
        
        total_loss = recon_loss + self.kl_weight * kl_loss
        
        return total_loss, recon_loss, kl_loss
    
    def anomaly_score(self, x: torch.Tensor) -> torch.Tensor:
        """
        Compute reconstruction error as anomaly score.
        Higher score = more anomalous.
        
        Returns:
            anomaly_scores: (batch_size,) - reconstruction MSE per sample
        """
        reconstruction, _, _ = self.forward(x)
        mse = torch.mean((x - reconstruction) ** 2, dim=1)
        return mse


# ═══════════════════════════════════════════════════════════════════════════════
# 4. UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def count_parameters(model: nn.Module) -> int:
    """Count trainable parameters in model."""
    return sum(p.numel() for p in model.parameters() if p.requires_grad)


def save_model(model: nn.Module, save_path: str | Path) -> None:
    """Save model state dict."""
    save_path = Path(save_path)
    save_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), save_path)
    logger.info(f"Model saved to {save_path}")


def load_model(model: nn.Module, load_path: str | Path) -> nn.Module:
    """Load model state dict."""
    model.load_state_dict(torch.load(load_path, map_location='cpu'))
    logger.info(f"Model loaded from {load_path}")
    return model


def print_model_summary(model: nn.Module) -> None:
    """Print model architecture and parameter count."""
    total_params = count_parameters(model)
    logger.info(f"Model: {model.__class__.__name__}")
    logger.info(f"Total Parameters: {total_params:,}")
    logger.info(f"Model Architecture:\n{model}")

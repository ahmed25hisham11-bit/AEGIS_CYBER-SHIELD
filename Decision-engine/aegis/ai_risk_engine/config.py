"""
config.py — AI Risk Engine Configuration
=========================================
Centralized configuration for Deep Learning risk scoring model.
Supports lightweight local deployment on forensic machines.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class ModelConfig:
    """Neural network architecture configuration."""
    
    # Input dimensions
    input_features: int = 32  # After preprocessing/embedding
    
    # Architecture (MLP - lightweight for local deployment)
    hidden_layers: List[int] = None
    dropout_rate: float = 0.3
    batch_norm: bool = True
    activation: str = "relu"  # 'relu', 'elu', 'gelu'
    
    # Output: 3 classes (Normal, Suspicious, Critical) or binary (Benign, Malicious)
    num_classes: int = 3
    class_names: List[str] = None
    
    # Training parameters
    learning_rate: float = 0.001
    weight_decay: float = 1e-5
    
    # Inference
    model_path: Optional[str] = None  # Path to saved model weights
    device: str = "cpu"  # 'cpu' or 'cuda' (lightweight assumes CPU)
    batch_size: int = 64
    confidence_threshold: float = 0.65
    
    def __post_init__(self):
        if self.hidden_layers is None:
            # Lightweight MLP for local deployment
            self.hidden_layers = [128, 64, 32]
        
        if self.class_names is None:
            if self.num_classes == 2:
                self.class_names = ["Benign", "Malicious"]
            else:
                self.class_names = ["Normal", "Suspicious", "Critical"]


@dataclass
class PreprocessingConfig:
    """Data preprocessing configuration."""
    
    # Categorical feature encoding
    encode_method: str = "label"  # 'label' (lightweight) or 'onehot' (more memory)
    embedding_dim: int = 16  # For categorical embeddings
    
    # Numeric feature normalization
    normalization: str = "zscore"  # 'zscore', 'minmax', 'robust'
    
    # Feature sources (from Phase 4/5 JSON)
    categorical_features: List[str] = None
    numeric_features: List[str] = None
    
    # Windows Event Log specific
    event_id_embedding_dim: int = 8
    process_name_embedding_dim: int = 16
    mitre_ttp_embedding_dim: int = 12
    
    # Network features
    ip_embedding_dim: int = 8
    
    def __post_init__(self):
        if self.categorical_features is None:
            self.categorical_features = [
                "event_id",           # Windows Event Log ID
                "process_name",       # Process executable
                "operation",          # Operation type
                "access_level",       # Privilege level
                "file_type",          # File extension
                "registry_hive",      # Registry key
            ]
        
        if self.numeric_features is None:
            self.numeric_features = [
                "frequency_count",    # Event frequency
                "process_parent_id",  # Parent PID (normalized)
                "network_port",       # Network port
                "file_size",          # File size (log normalized)
                "time_delta",         # Time delta from baseline
                "is_suspicious_ip",   # Suspicious IP flag
                "is_cmd_shell",       # CMD/Shell flag
                "mitre_risk",         # Risk severity score
            ]


@dataclass
class InferenceConfig:
    """Inference-specific configuration."""
    
    # Risk score mapping
    risk_score_min: int = 0
    risk_score_max: int = 100
    
    # Classification thresholds
    normal_threshold: float = 0.35      # score < 35 = Normal
    critical_threshold: float = 0.75    # score >= 75 = Critical (else Suspicious)
    
    # Confidence penalties
    min_confidence_penalty: float = 0.85  # Reduce confidence if < this
    low_evidence_threshold: int = 3       # Minimum feature count
    
    # Ensemble smoothing (if multiple models)
    ensemble_weights: Optional[Dict[str, float]] = None
    ensemble_method: str = "mean"  # 'mean', 'max', 'weighted'
    
    # Output format
    include_feature_importance: bool = True
    include_timestamp: bool = True
    
    def __post_init__(self):
        if self.ensemble_weights is None:
            self.ensemble_weights = {}


# Default configurations for common deployment scenarios

DEFAULT_LOCAL_CONFIG = {
    "model": ModelConfig(
        hidden_layers=[128, 64, 32],
        dropout_rate=0.2,
        device="cpu",
        batch_size=32,
    ),
    "preprocessing": PreprocessingConfig(
        encode_method="label",
        normalization="zscore",
    ),
    "inference": InferenceConfig(
        risk_score_min=0,
        risk_score_max=100,
    ),
}

DEFAULT_GPU_CONFIG = {
    "model": ModelConfig(
        hidden_layers=[256, 128, 64, 32],
        dropout_rate=0.3,
        device="cuda",
        batch_size=128,
    ),
    "preprocessing": PreprocessingConfig(
        encode_method="onehot",
        normalization="robust",
    ),
    "inference": InferenceConfig(
        include_feature_importance=True,
    ),
}

DEFAULT_EDGE_CONFIG = {
    "model": ModelConfig(
        hidden_layers=[64, 32],
        dropout_rate=0.1,
        batch_norm=False,
        device="cpu",
        batch_size=16,
    ),
    "preprocessing": PreprocessingConfig(
        encode_method="label",
        normalization="zscore",
    ),
    "inference": InferenceConfig(
        include_feature_importance=False,
    ),
}

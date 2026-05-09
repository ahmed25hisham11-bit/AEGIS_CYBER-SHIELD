"""
preprocessor.py — AI Risk Engine Data Preprocessing
===================================================
Converts Phase 4/5 JSON artifacts into normalized numeric Tensors.
Handles Windows Event Logs, Process names, Network IPs, and MITRE TTPs.
"""

from __future__ import annotations

import logging
import numpy as np
from typing import Any, Dict, List, Optional, Tuple, Union
from sklearn.preprocessing import LabelEncoder, StandardScaler, RobustScaler, MinMaxScaler
import pickle
from pathlib import Path

logger = logging.getLogger("aegis.ai_risk_engine.preprocessor")


class FeatureEncoder:
    """
    Manages encoding of categorical features (events, processes, etc.)
    and normalization of numeric features.
    """
    
    def __init__(self, categorical_features: List[str], numeric_features: List[str]):
        """
        Initialize with feature lists.
        
        Args:
            categorical_features: List of keys that contain categorical data
            numeric_features: List of keys that contain numeric data
        """
        self.categorical_features = categorical_features
        self.numeric_features = numeric_features
        
        # Encoders for categorical features
        self.label_encoders: Dict[str, LabelEncoder] = {
            feat: LabelEncoder() for feat in categorical_features
        }
        
        # Scalers for numeric features
        self.scaler: Optional[Union[StandardScaler, RobustScaler, MinMaxScaler]] = None
        self.scaler_type = "zscore"
        
        # Track vocab sizes for embedding layers
        self.vocab_sizes: Dict[str, int] = {}
        
        # Track unseen values to avoid log spam
        self.unseen_values: set[Tuple[str, str]] = set()
        
        self.is_fitted = False
    
    def fit(self, data: List[Dict[str, Any]], scaler_type: str = "zscore") -> None:
        """
        Fit encoders on training data.
        
        Args:
            data: List of dictionaries with features
            scaler_type: Type of normalization ('zscore', 'robust', 'minmax')
        """
        self.scaler_type = scaler_type
        self.unseen_values = set() # Reset on fit
        
        # Fit label encoders on categorical features
        for feat in self.categorical_features:
            values = [str(record.get(feat, "unknown")) for record in data]
            # Ensure "unknown" is always the first class (index 0)
            unique_values = sorted(list(set(values + ["unknown"])))
            self.label_encoders[feat].fit(unique_values)
            self.vocab_sizes[feat] = len(self.label_encoders[feat].classes_)
            logger.debug(f"Feature '{feat}' vocab size: {self.vocab_sizes[feat]}")
        
        # Fit numeric scaler
        numeric_data = []
        for record in data:
            row = []
            for feat in self.numeric_features:
                val = record.get(feat, 0.0)
                row.append(float(val) if val is not None else 0.0)
            numeric_data.append(row)
        
        numeric_array = np.array(numeric_data, dtype=np.float32)
        
        if scaler_type == "zscore":
            self.scaler = StandardScaler()
        elif scaler_type == "robust":
            self.scaler = RobustScaler()
        elif scaler_type == "minmax":
            self.scaler = MinMaxScaler()
        else:
            raise ValueError(f"Unknown scaler type: {scaler_type}")
        
        self.scaler.fit(numeric_array)
        self.is_fitted = True
        logger.info(f"FeatureEncoder fitted on {len(data)} records with scaler={scaler_type}")
    
    def transform(self, data: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
        """
        Transform data into encoded categorical and normalized numeric arrays.
        
        Returns:
            Tuple of (categorical_encoded, numeric_normalized)
        """
        if not self.is_fitted:
            raise RuntimeError("Encoder not fitted. Call fit() first.")
        
        # Convert list of dicts to a more efficient column-wise format
        num_records = len(data)
        num_cat = len(self.categorical_features)
        num_num = len(self.numeric_features)
        
        categorical_array = np.zeros((num_records, num_cat), dtype=np.int64)
        numeric_array = np.zeros((num_records, num_num), dtype=np.float32)
        
        # Process categorical features column by column (Vectorized)
        for i, feat in enumerate(self.categorical_features):
            column_values = [str(record.get(feat, "unknown")) for record in data]
            
            # Handle potentially unseen values by mapping them to "unknown"
            known_classes = set(self.label_encoders[feat].classes_)
            safe_values = []
            for val in column_values:
                if val in known_classes:
                    safe_values.append(val)
                else:
                    if (feat, val) not in self.unseen_values:
                        logger.warning(f"Unseen value '{val}' in feature '{feat}', using unknown. (Suppressed)")
                        self.unseen_values.add((feat, val))
                    safe_values.append("unknown")
            
            categorical_array[:, i] = self.label_encoders[feat].transform(safe_values)
            
        # Process numeric features (Bulk)
        for i, feat in enumerate(self.numeric_features):
            column_values = [float(record.get(feat, 0.0) or 0.0) for record in data]
            numeric_array[:, i] = column_values
            
        # Global normalization
        numeric_array = self.scaler.transform(numeric_array)
        
        return categorical_array, numeric_array
    
    def save(self, path: Union[str, Path]) -> None:
        """Save encoder state to disk."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        state = {
            "label_encoders": self.label_encoders,
            "scaler": self.scaler,
            "scaler_type": self.scaler_type,
            "categorical_features": self.categorical_features,
            "numeric_features": self.numeric_features,
            "vocab_sizes": self.vocab_sizes,
        }
        
        with open(path, "wb") as f:
            pickle.dump(state, f)
        logger.info(f"FeatureEncoder saved to {path}")
    
    @classmethod
    def load(cls, path: Union[str, Path]) -> FeatureEncoder:
        """Load encoder state from disk."""
        path = Path(path)
        
        with open(path, "rb") as f:
            state = pickle.load(f)
        
        encoder = cls(
            state["categorical_features"],
            state["numeric_features"],
        )
        encoder.label_encoders = state["label_encoders"]
        encoder.scaler = state["scaler"]
        encoder.scaler_type = state["scaler_type"]
        encoder.vocab_sizes = state["vocab_sizes"]
        encoder.is_fitted = True
        
        logger.info(f"FeatureEncoder loaded from {path}")
        return encoder


class ArtifactPreprocessor:
    """
    High-level preprocessor that converts Phase 4/5 JSON artifacts
    into tensors suitable for neural network inference.
    """
    
    def __init__(self, encoder: FeatureEncoder, embedding_config: Dict[str, int] = None):
        """
        Args:
            encoder: FeatureEncoder instance
            embedding_config: Dict of feature_name -> embedding_dim
        """
        self.encoder = encoder
        self.embedding_config = embedding_config or {}
    
    def extract_features_from_artifact(self, artifact: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract relevant features from a raw JSON artifact.
        Handles Windows Event Log, Process, Network, and MITRE data.
        
        Args:
            artifact: Raw JSON artifact from Phase 4/5
        
        Returns:
            Dict with normalized features
        """
        features = {}
        
        # Extract from event logs
        if "event_log" in artifact:
            event = artifact["event_log"]
            features["event_id"] = str(event.get("event_id", 0))
            features["frequency_count"] = int(event.get("count", 1))
        
        # Extract from process data
        if "process" in artifact:
            proc = artifact["process"]
            features["process_name"] = str(proc.get("name", "unknown"))
            features["access_level"] = str(proc.get("access_level", "low"))
            features["process_parent_id"] = int(proc.get("parent_pid", 0))
        
        # Extract from network data
        if "network" in artifact:
            net = artifact["network"]
            features["network_port"] = int(net.get("port", 0))
        
        # Extract from file data
        if "file" in artifact:
            file_data = artifact["file"]
            features["file_type"] = str(file_data.get("type", "unknown"))
            features["file_size"] = float(file_data.get("size", 0.0))
        
        # Extract from registry data
        if "registry" in artifact:
            reg = artifact["registry"]
            features["registry_hive"] = str(reg.get("hive", "unknown"))
        
        # Extract MITRE TTPs
        if "mitre_ttps" in artifact:
            ttps = artifact["mitre_ttps"]
            if isinstance(ttps, list) and len(ttps) > 0:
                features["operation"] = str(ttps[0].get("technique", "unknown"))
            else:
                features["operation"] = "unknown"
        
        # Time delta from baseline
        features["time_delta"] = float(artifact.get("time_delta_seconds", 0.0))
        
        # Fill in any missing features with defaults
        for feat in self.encoder.categorical_features:
            if feat not in features:
                features[feat] = "unknown"
        
        for feat in self.encoder.numeric_features:
            if feat not in features:
                features[feat] = 0.0
        
        return features
    
    def preprocess(self, artifacts: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
        """
        Convert list of JSON artifacts to tensor format.
        
        Args:
            artifacts: List of JSON artifact dictionaries
        
        Returns:
            Tuple of (categorical_tensor, numeric_tensor)
        """
        # Extract features from each artifact
        extracted = [self.extract_features_from_artifact(a) for a in artifacts]
        
        # Transform using encoder
        categorical, numeric = self.encoder.transform(extracted)
        
        logger.debug(f"Preprocessed {len(artifacts)} artifacts -> "
                    f"categorical shape {categorical.shape}, numeric shape {numeric.shape}")
        
        return categorical, numeric
    
    def preprocess_single(self, artifact: Dict[str, Any]) -> Tuple[np.ndarray, np.ndarray]:
        """
        Preprocess a single artifact (convenience method).
        
        Returns:
            Tuple of (categorical, numeric) as 1-row arrays
        """
        return self.preprocess([artifact])


def create_preprocessor_from_config(
    config: Any,
    training_data: Optional[List[Dict[str, Any]]] = None,
    encoder_path: Optional[Union[str, Path]] = None,
) -> ArtifactPreprocessor:
    """
    Factory function to create a preprocessor from config.
    
    Args:
        config: PreprocessingConfig instance
        training_data: Training data for fitting encoder (if encoder_path not provided)
        encoder_path: Path to saved encoder (load if exists)
    
    Returns:
        Initialized ArtifactPreprocessor
    """
    
    # Load or create encoder
    if encoder_path and Path(encoder_path).exists():
        encoder = FeatureEncoder.load(encoder_path)
        logger.info(f"Loaded encoder from {encoder_path}")
    elif training_data:
        encoder = FeatureEncoder(
            config.categorical_features,
            config.numeric_features,
        )
        encoder.fit(training_data, scaler_type=config.normalization)
        if encoder_path:
            encoder.save(encoder_path)
    else:
        raise ValueError("Either encoder_path or training_data must be provided")
    
    # Create embedding config
    embedding_config = {
        "event_id": config.event_id_embedding_dim,
        "process_name": config.process_name_embedding_dim,
        "mitre_ttp": config.mitre_ttp_embedding_dim,
        "ip": config.ip_embedding_dim,
    }
    
    preprocessor = ArtifactPreprocessor(encoder, embedding_config)
    return preprocessor

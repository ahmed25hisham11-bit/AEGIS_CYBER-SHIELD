"""
inference.py — AI Risk Engine Inference
========================================
Main inference engine for risk scoring on forensic artifacts.
Integrates preprocessing, model loading, and result formatting.
"""

from __future__ import annotations

import logging
import torch
import numpy as np
from typing import Any, Dict, List, Optional, Tuple, Union
from pathlib import Path
from datetime import datetime

from aegis.ai_risk_engine.models import RiskScoringMLP, TabularRiskTransformer
from aegis.ai_risk_engine.preprocessor import ArtifactPreprocessor

logger = logging.getLogger("aegis.ai_risk_engine.inference")


class RiskScore:
    """Result object for a single inference."""
    
    def __init__(
        self,
        score: int,
        threat_level: str,
        confidence: float,
        class_label: str,
        probabilities: Dict[str, float],
        artifact_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        Args:
            score: Risk score 0-100
            threat_level: 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
            confidence: 0.0-1.0
            class_label: Predicted class name
            probabilities: Dict of class -> probability
            artifact_id: ID of the artifact analyzed
            metadata: Additional metadata
        """
        self.score = score
        self.threat_level = threat_level
        self.confidence = confidence
        self.class_label = class_label
        self.probabilities = probabilities
        self.artifact_id = artifact_id
        self.metadata = metadata or {}
        self.timestamp = datetime.utcnow().isoformat()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "score": self.score,
            "threat_level": self.threat_level,
            "confidence": round(self.confidence, 4),
            "class_label": self.class_label,
            "probabilities": {k: round(v, 4) for k, v in self.probabilities.items()},
            "artifact_id": self.artifact_id,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }
    
    def __repr__(self) -> str:
        return (f"RiskScore(score={self.score}, threat_level={self.threat_level}, "
                f"confidence={self.confidence:.2f}, class={self.class_label})")


class RiskInference:
    """
    Main inference engine for forensic risk scoring.
    Loads model, preprocessor, and performs batch predictions.
    """
    
    def __init__(
        self,
        model: Union[RiskScoringMLP, TabularRiskTransformer],
        preprocessor: ArtifactPreprocessor,
        class_names: List[str],
        device: str = "cpu",
        risk_thresholds: Optional[Dict[str, float]] = None,
    ):
        """
        Args:
            model: Loaded PyTorch model
            preprocessor: Initialized ArtifactPreprocessor
            class_names: List of class names (e.g., ["Normal", "Suspicious", "Critical"])
            device: 'cpu' or 'cuda'
            risk_thresholds: Dict mapping threat levels to score thresholds
        """
        self.model = model.to(device).eval()
        self.preprocessor = preprocessor
        self.class_names = class_names
        self.device = device
        self.num_classes = len(class_names)
        
        # Default risk thresholds
        if risk_thresholds is None:
            if self.num_classes == 2:
                risk_thresholds = {
                    "LOW": 0.0,
                    "HIGH": 0.5,  # Malicious
                }
            else:
                risk_thresholds = {
                    "LOW": 0.0,
                    "MEDIUM": 0.35,
                    "HIGH": 0.65,
                    "CRITICAL": 0.85,
                }
        
        self.risk_thresholds = risk_thresholds
        self.threat_levels = sorted(risk_thresholds.keys(), key=lambda x: risk_thresholds[x])
        
        logger.info(f"RiskInference initialized: model={model.__class__.__name__}, "
                   f"device={device}, classes={class_names}")
    
    def score_to_threat_level(self, normalized_score: float) -> str:
        """
        Map normalized score (0.0-1.0) to threat level.
        
        Args:
            normalized_score: Score in range [0.0, 1.0]
        
        Returns:
            Threat level string
        """
        for i, level in enumerate(self.threat_levels):
            threshold = self.risk_thresholds[level]
            if i == len(self.threat_levels) - 1:
                # Last threshold - if above, return it
                if normalized_score >= threshold:
                    return level
            else:
                next_threshold = self.risk_thresholds[self.threat_levels[i + 1]]
                if threshold <= normalized_score < next_threshold:
                    return level
        
        return self.threat_levels[-1]
    
    def normalize_score(self, prob_class: float) -> int:
        """
        Convert class probability to 0-100 risk score.
        
        For 3-class classification:
          - Class 0 (Normal): score = prob_class_2 * 10
          - Class 1 (Suspicious): score = 35 + prob_class_1 * 40
          - Class 2 (Critical): score = 65 + prob_class_2 * 35
        
        For 2-class (binary):
          - Score = prob_malicious * 100
        """
        if self.num_classes == 2:
            # Binary: map malicious probability to 0-100
            return int(prob_class * 100)
        else:
            # 3-class: score based on max class probability
            # Crude approach: class_id * 33 + margin
            # Better: use model confidence
            return int(prob_class * 100)
    
    def predict_single(
        self,
        artifact: Dict[str, Any],
        artifact_id: Optional[str] = None,
    ) -> RiskScore:
        """
        Predict risk score for a single artifact.
        
        Args:
            artifact: JSON artifact dictionary
            artifact_id: Optional ID for tracking
        
        Returns:
            RiskScore object
        """
        # Preprocess
        categorical, numeric = self.preprocessor.preprocess_single(artifact)
        
        # Convert to tensors
        cat_tensor = torch.from_numpy(categorical).to(self.device).long()
        num_tensor = torch.from_numpy(numeric).to(self.device).float()
        
        # Inference
        with torch.no_grad():
            proba = self.model.predict_proba(cat_tensor, num_tensor)
            proba_np = proba.cpu().numpy()[0]  # Shape (num_classes,)
        
        # Get predicted class
        class_idx = int(np.argmax(proba_np))
        class_label = self.class_names[class_idx]
        confidence = float(proba_np[class_idx])
        
        # Convert to 0-100 risk score
        risk_score = self.normalize_score(confidence)
        
        # Map to threat level
        threat_level = self.score_to_threat_level(float(class_idx) / (self.num_classes - 1))
        
        # Build probabilities dict
        probabilities = {
            self.class_names[i]: float(proba_np[i])
            for i in range(self.num_classes)
        }
        
        return RiskScore(
            score=risk_score,
            threat_level=threat_level,
            confidence=confidence,
            class_label=class_label,
            probabilities=probabilities,
            artifact_id=artifact_id,
            metadata={"artifact_keys": list(artifact.keys())},
        )
    
    def predict_batch(
        self,
        artifacts: List[Dict[str, Any]],
        artifact_ids: Optional[List[str]] = None,
        batch_size: int = 32,
    ) -> List[RiskScore]:
        """
        Predict risk scores for multiple artifacts.
        
        Args:
            artifacts: List of JSON artifacts
            artifact_ids: Optional IDs for each artifact
            batch_size: Number of artifacts to process at once
        
        Returns:
            List of RiskScore objects
        """
        if artifact_ids is None:
            artifact_ids = [None] * len(artifacts)
        
        all_scores = []
        
        for i in range(0, len(artifacts), batch_size):
            batch_artifacts = artifacts[i:i+batch_size]
            batch_ids = artifact_ids[i:i+batch_size]
            
            # Preprocess batch
            categorical, numeric = self.preprocessor.preprocess(batch_artifacts)
            
            # Convert to tensors
            cat_tensor = torch.from_numpy(categorical).to(self.device).long()
            num_tensor = torch.from_numpy(numeric).to(self.device).float()
            
            # Inference
            with torch.no_grad():
                proba = self.model.predict_proba(cat_tensor, num_tensor)
                proba_np = proba.cpu().numpy()  # Shape (batch_size, num_classes)
            
            # Process each sample in batch
            for j, (artifact, artifact_id) in enumerate(zip(batch_artifacts, batch_ids)):
                proba_sample = proba_np[j]
                
                class_idx = int(np.argmax(proba_sample))
                class_label = self.class_names[class_idx]
                confidence = float(proba_sample[class_idx])
                
                risk_score = self.normalize_score(confidence)
                threat_level = self.score_to_threat_level(float(class_idx) / (self.num_classes - 1))
                
                probabilities = {
                    self.class_names[k]: float(proba_sample[k])
                    for k in range(self.num_classes)
                }
                
                score_obj = RiskScore(
                    score=risk_score,
                    threat_level=threat_level,
                    confidence=confidence,
                    class_label=class_label,
                    probabilities=probabilities,
                    artifact_id=artifact_id,
                )
                
                all_scores.append(score_obj)
        
        return all_scores
    
    def update_artifacts_with_scores(
        self,
        artifacts: List[Dict[str, Any]],
        artifact_ids: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Predict scores and inject back into artifacts (Phase 7 integration).
        
        Args:
            artifacts: List of artifacts from Phase 4/5
            artifact_ids: Optional artifact IDs
        
        Returns:
            Updated artifacts with 'ai_risk_score', 'ai_threat_level', etc.
        """
        scores = self.predict_batch(artifacts, artifact_ids)
        
        # Inject scores back into artifacts
        updated_artifacts = []
        for artifact, score in zip(artifacts, scores):
            artifact_copy = artifact.copy()
            artifact_copy.update({
                "ai_risk_score": score.score,
                "ai_threat_level": score.threat_level,
                "ai_confidence": score.confidence,
                "ai_class": score.class_label,
                "ai_probabilities": score.probabilities,
                "ai_inference_timestamp": score.timestamp,
            })
            updated_artifacts.append(artifact_copy)
        
        logger.info(f"Updated {len(updated_artifacts)} artifacts with AI risk scores")
        return updated_artifacts


def create_inference_engine(
    model_path: Union[str, Path],
    preprocessor: ArtifactPreprocessor,
    model_config: Dict[str, Any],
    class_names: List[str],
    device: str = "cpu",
) -> RiskInference:
    """
    Factory function to create a complete inference engine.
    
    Args:
        model_path: Path to saved model checkpoint
        preprocessor: Initialized preprocessor
        model_config: Model configuration (architecture params)
        class_names: List of class names
        device: 'cpu' or 'cuda'
    
    Returns:
        Initialized RiskInference engine
    """
    
    model_path = Path(model_path)
    
    # Load checkpoint
    checkpoint = torch.load(model_path, map_location=torch.device("cpu"))
    metadata = checkpoint.get("metadata", {})
    model_class_name = checkpoint.get("model_class", "RiskScoringMLP")
    
    # Determine model class
    if model_class_name == "TabularRiskTransformer":
        model_class = TabularRiskTransformer
    else:
        model_class = RiskScoringMLP
    
    # Instantiate model
    model = model_class(**model_config)
    model.load_state_dict(checkpoint["model_state_dict"])
    
    logger.info(f"Loaded model: {model_class_name} from {model_path}")
    
    # Create inference engine
    engine = RiskInference(
        model=model,
        preprocessor=preprocessor,
        class_names=class_names,
        device=device,
    )
    
    return engine

"""
integration.py — AEGIS Phase 7 Integration
==========================================
Integration layer between AI Risk Engine and existing AEGIS Decision Engine.
Provides functions to inject AI risk scoring into the Phase 7 Risk Fusion Engine.
"""

from __future__ import annotations

import logging
import torch
from typing import Any, Dict, List, Optional
from pathlib import Path

from aegis.ai_risk_engine.inference import RiskInference, RiskScore
from aegis.ai_risk_engine.preprocessor import ArtifactPreprocessor

logger = logging.getLogger("aegis.ai_risk_engine.integration")


class Phase7AIRiskFusion:
    """
    Integrates Deep Learning risk scoring into AEGIS Phase 7 (Risk Fusion Engine).
    
    This class acts as a bridge between:
    - Phase 4/5: JSON artifacts (events, processes, network, files, registry)
    - Phase 7: Risk Fusion Engine
    
    It uses the trained Deep Learning model to compute an AI_Risk_Score
    and inject it into the artifact processing pipeline.
    """
    
    def __init__(
        self,
        inference_engine: RiskInference,
        weight_in_fusion: float = 0.25,
    ):
        """
        Args:
            inference_engine: Initialized RiskInference engine
            weight_in_fusion: Weight of AI score in final risk computation (0.0-1.0)
        """
        self.inference_engine = inference_engine
        self.weight_in_fusion = weight_in_fusion
        
        logger.info(f"Phase 7 AI Risk Fusion initialized: weight={weight_in_fusion}")
    
    def compute_ai_risk_score(
        self,
        artifact: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Compute AI risk score for a single artifact.
        
        Args:
            artifact: JSON artifact from Phase 4/5
        
        Returns:
            Dict with 'ai_risk_score', 'ai_threat_level', 'ai_confidence', etc.
        """
        risk_score = self.inference_engine.predict_single(artifact)
        
        return {
            "ai_risk_score": risk_score.score,
            "ai_threat_level": risk_score.threat_level,
            "ai_confidence": risk_score.confidence,
            "ai_class": risk_score.class_label,
            "ai_probabilities": risk_score.probabilities,
        }
    
    def fuse_with_traditional_score(
        self,
        traditional_score: int,
        ai_score: int,
    ) -> int:
        """
        Fuse traditional risk score with AI score.
        Weighted average approach.
        
        Args:
            traditional_score: Score from traditional engine (0-100)
            ai_score: Score from AI engine (0-100)
        
        Returns:
            Fused risk score (0-100)
        """
        fused = (
            (1 - self.weight_in_fusion) * traditional_score +
            self.weight_in_fusion * ai_score
        )
        return int(fused)
    
    def process_artifacts_with_ai(
        self,
        artifacts: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Add AI risk scores to a list of artifacts.
        
        Args:
            artifacts: List of artifacts from Phase 4/5
        
        Returns:
            Updated artifacts with AI scoring fields
        """
        updated_artifacts = []
        
        # Batch inference
        scores = self.inference_engine.predict_batch(artifacts)
        
        for artifact, risk_score in zip(artifacts, scores):
            artifact_copy = artifact.copy()
            
            # Inject AI scores
            artifact_copy.update({
                "ai_risk_score": risk_score.score,
                "ai_threat_level": risk_score.threat_level,
                "ai_confidence": risk_score.confidence,
                "ai_class": risk_score.class_label,
                "ai_probabilities": risk_score.probabilities,
                "ai_timestamp": risk_score.timestamp,
            })
            
            # If artifact already has a traditional risk score, fuse them
            if "risk_score" in artifact:
                traditional_score = artifact["risk_score"]
                fused_score = self.fuse_with_traditional_score(
                    traditional_score,
                    risk_score.score
                )
                artifact_copy["fused_risk_score"] = fused_score
                artifact_copy["fusion_weight_ai"] = self.weight_in_fusion
            
            updated_artifacts.append(artifact_copy)
        
        logger.info(f"Processed {len(updated_artifacts)} artifacts with AI scoring")
        return updated_artifacts


class DecisionEngineAIBridge:
    """
    Bridge to integrate AI Risk Engine with existing AEGIS Decision Engine.
    
    Usage:
        # In decision_engine.py or risk_engine.py:
        
        bridge = DecisionEngineAIBridge.from_checkpoint(
            model_path="models/risk_models/best_model.pt",
            encoder_path="models/risk_models/encoder.pkl",
        )
        
        # Then in your scoring function:
        ai_scores = bridge.score_artifacts(artifacts)
        
        # Optionally fuse with existing scores:
        fused = bridge.fuse_scores(traditional_scores, ai_scores)
    """
    
    def __init__(
        self,
        inference_engine: RiskInference,
        fusion_weight: float = 0.25,
    ):
        self.phase7_fuser = Phase7AIRiskFusion(inference_engine, fusion_weight)
    
    @classmethod
    def from_checkpoint(
        cls,
        model_path: str | Path,
        encoder_path: str | Path,
        class_names: List[str] = None,
        device: str = "cpu",
        fusion_weight: float = 0.25,
    ) -> DecisionEngineAIBridge:
        """
        Load from saved checkpoint files.
        
        Args:
            model_path: Path to saved model.pt
            encoder_path: Path to saved encoder.pkl
            class_names: List of class names
            device: 'cpu' or 'cuda'
            fusion_weight: Weight of AI score in fusion
        
        Returns:
            Initialized bridge
        """
        from aegis.ai_risk_engine.models import load_model, RiskScoringMLP
        from aegis.ai_risk_engine.preprocessor import FeatureEncoder
        from aegis.ai_risk_engine.inference import RiskInference
        
        # Load encoder
        encoder = FeatureEncoder.load(encoder_path)
        preprocessor = ArtifactPreprocessor(encoder)
        
        # Load model checkpoint
        model_path = Path(model_path)
        checkpoint = torch.load(model_path, map_location=device)
        model_metadata = checkpoint.get("metadata", {})
        model_class_name = checkpoint.get("model_class", "RiskScoringMLP")
        
        # Determine model class
        if model_class_name == "TabularRiskTransformer":
            from aegis.ai_risk_engine.models import TabularRiskTransformer
            model_class = TabularRiskTransformer
        else:
            model_class = RiskScoringMLP
        
        # Get config from metadata
        if "config" in model_metadata:
            config = model_metadata["config"]
            model_config = config.get("model", {})
            prep_config = config.get("preprocessing", {})
            num_classes = model_metadata.get("num_classes", 3)
            if class_names is None:
                class_names = model_metadata.get("class_names", ["Normal", "Suspicious", "Critical"])
        else:
            raise ValueError("Model metadata missing. Checkpoint format may be incompatible.")
        
        # For RiskScoringMLP, add feature dimensions from encoder
        if model_class_name != "TabularRiskTransformer":
            # Get dimensions from encoder
            num_cat_features = len(encoder.categorical_features)
            num_num_features = len(encoder.numeric_features)
            
            # Build categorical vocab sizes and embedding dims
            categorical_vocab_sizes = {
                i: encoder.vocab_sizes.get(feat, 64)
                for i, feat in enumerate(encoder.categorical_features)
            }
            embedding_dim = prep_config.get("embedding_dim", 16)
            embedding_dims = {i: embedding_dim for i in range(num_cat_features)}
            
            # Add these to model config
            model_config = {
                "num_categorical_features": num_cat_features,
                "num_numeric_features": num_num_features,
                "categorical_vocab_sizes": categorical_vocab_sizes,
                "embedding_dims": embedding_dims,
                **model_config,  # Include other params like hidden_layers, num_classes, etc.
            }
        
        # Instantiate and load model
        model = model_class(**model_config)
        model.load_state_dict(checkpoint["model_state_dict"])
        
        # Create inference engine
        inference_engine = RiskInference(
            model=model,
            preprocessor=preprocessor,
            class_names=class_names,
            device=device,
        )
        
        logger.info(f"Loaded AI Risk Engine from checkpoint: model={model_class_name}, "
                   f"classes={class_names}")
        
        return cls(inference_engine, fusion_weight)
    
    def score_artifacts(
        self,
        artifacts: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Score artifacts using AI engine.
        
        Returns artifacts with AI scoring fields injected.
        """
        return self.phase7_fuser.process_artifacts_with_ai(artifacts)
    
    def score_single(self, artifact: Dict[str, Any]) -> Dict[str, Any]:
        """Score a single artifact."""
        return self.phase7_fuser.compute_ai_risk_score(artifact)
    
    def fuse_scores(
        self,
        traditional_scores: List[int],
        ai_scores: List[int],
    ) -> List[int]:
        """
        Fuse traditional and AI scores.
        
        Args:
            traditional_scores: Scores from traditional engine
            ai_scores: Scores from AI engine
        
        Returns:
            Fused scores
        """
        return [
            self.phase7_fuser.fuse_with_traditional_score(trad, ai)
            for trad, ai in zip(traditional_scores, ai_scores)
        ]


def integrate_into_decision_engine():
    """
    Example: How to integrate into the existing decision_engine.py
    
    In your decision_engine.py, add:
    
    ```python
    from aegis.ai_risk_engine.integration import DecisionEngineAIBridge
    
    class EnhancedDecisionEngine(DecisionEngine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.ai_bridge = DecisionEngineAIBridge.from_checkpoint(
                model_path="models/risk_models/best_model.pt",
                encoder_path="models/risk_models/encoder.pkl",
                fusion_weight=0.25,
            )
        
        def process_with_ai(self, artifacts: List[Dict[str, Any]]):
            # Add AI scores to artifacts
            artifacts_with_ai = self.ai_bridge.score_artifacts(artifacts)
            
            # Continue with normal processing
            return self.process_events(artifacts_with_ai)
    ```
    """
    pass

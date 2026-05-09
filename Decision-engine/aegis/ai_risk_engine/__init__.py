"""
__init__.py — AI Risk Engine Module Initialization
==================================================
Public API for the Deep Learning Risk Scoring Engine.
"""

from aegis.ai_risk_engine.config import (
    ModelConfig,
    PreprocessingConfig,
    InferenceConfig,
    DEFAULT_LOCAL_CONFIG,
    DEFAULT_GPU_CONFIG,
    DEFAULT_EDGE_CONFIG,
)

from aegis.ai_risk_engine.preprocessor import (
    FeatureEncoder,
    ArtifactPreprocessor,
    create_preprocessor_from_config,
)

from aegis.ai_risk_engine.models import (
    RiskScoringMLP,
    TabularRiskTransformer,
    save_model,
    load_model,
)

from aegis.ai_risk_engine.inference import (
    RiskScore,
    RiskInference,
    create_inference_engine,
)

from aegis.ai_risk_engine.utils import (
    load_training_data,
    save_results,
    compute_metrics,
    create_synthetic_training_data,
    log_model_info,
    print_inference_summary,
)

__version__ = "1.0.0"
__all__ = [
    # Config
    "ModelConfig",
    "PreprocessingConfig",
    "InferenceConfig",
    "DEFAULT_LOCAL_CONFIG",
    "DEFAULT_GPU_CONFIG",
    "DEFAULT_EDGE_CONFIG",
    # Preprocessing
    "FeatureEncoder",
    "ArtifactPreprocessor",
    "create_preprocessor_from_config",
    # Models
    "RiskScoringMLP",
    "TabularRiskTransformer",
    "save_model",
    "load_model",
    # Inference
    "RiskScore",
    "RiskInference",
    "create_inference_engine",
    # Utils
    "load_training_data",
    "save_results",
    "compute_metrics",
    "create_synthetic_training_data",
    "log_model_info",
    "print_inference_summary",
]

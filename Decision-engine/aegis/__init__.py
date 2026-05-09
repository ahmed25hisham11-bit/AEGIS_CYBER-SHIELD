"""
AEGIS — AI-Driven XDR & DFIR Platform
Risk Fusion Engine + Decision Engine + Response Engine Package

Modules:
  event_processor    → Input validation, normalization, history tracking
  mitre_mapper       → MITRE ATT&CK knowledge layer & technique mapping
  risk_engine        → Multi-factor dynamic scoring engine
  intelligence_layer → Business rules & asset-aware overrides
  playbook_engine    → SOAR playbook selector & action resolver
  decision_engine    → Orchestrator & final structured decision output
  correlation_engine → Multi-dimensional event correlation & attack chain detection
  response_engine    → Action execution, feedback loops, ML ready
  anomaly_detector   → Statistical & ML-ready anomaly detection
  feedback_learning_loop → Self-improving feedback system (detects what works/fails)

Pipeline:
  Raw Event → Processor → Mapper → [Correlator] → Risk Engine → Intelligence Layer 
    → Playbook → Decision → Response → Feedback → Learn

Full featured:
  ✓ Multi-factor risk scoring (5 independent dimensions)
  ✓ Event correlation with attack chain detection
  ✓ APT campaign detection (multi-host/multi-user)
  ✓ Business-aware intelligence layer with override rules
  ✓ MITRE ATT&CK technique-based playbook mapping
  ✓ Mock SOAR action execution with deduplication
  ✓ Feedback loops for attack recurrence detection
  ✓ Adaptive learning system (reinforce successes, avoid failures)
  ✓ Anomaly detection (statistical + ML placeholders)
  ✓ Full explainability & risk component breakdown
  ✓ Action audit trail & forensic logging
  ✓ Self-improving architecture (detect → respond → learn → improve)
"""

__version__ = "3.0.0"
__author__  = "AEGIS Core Team"

# Main exports
from .decision_engine import DecisionEngine, DecisionOutput, create_engine
from .response_engine import ResponseEngine, ActionExecution, ResponseReport
from .anomaly_detector import AnomalyDetector, AnomalyScore
from .feedback_learning_loop import (
    FeedbackLearningLoop, ActionFeedback, LearningSignal, ModelUpdate,
    create_feedback_learning_loop
)

# Optional: Correlation engine (if available)
try:
    from .correlation_engine import (
        CorrelationEngine, CorrelationResult, EventRelationship,
        create_correlation_engine
    )
    __all__ = [
        "DecisionEngine",
        "DecisionOutput",
        "create_engine",
        "ResponseEngine",
        "ActionExecution",
        "ResponseReport",
        "AnomalyDetector",
        "AnomalyScore",
        "FeedbackLearningLoop",
        "ActionFeedback",
        "LearningSignal",
        "ModelUpdate",
        "create_feedback_learning_loop",
        "CorrelationEngine",
        "CorrelationResult",
        "EventRelationship",
        "create_correlation_engine",
    ]
except ImportError:
    __all__ = [
        "DecisionEngine",
        "DecisionOutput",
        "create_engine",
        "ResponseEngine",
        "ActionExecution",
        "ResponseReport",
        "AnomalyDetector",
        "AnomalyScore",
        "FeedbackLearningLoop",
        "ActionFeedback",
        "LearningSignal",
        "ModelUpdate",
        "create_feedback_learning_loop",
    ]

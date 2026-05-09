"""
feedback_learning_loop.py — AEGIS Adaptive Learning System
===========================================================
Responsibility:
  Implement a self-improving feedback loop that:
  1. Tracks action outcomes (success/failure)
  2. Learns from successes (reinforce effective responses)
  3. Learns from failures (penalize ineffective responses)
  4. Adapts risk scoring based on feedback
  5. Improves decision-making over time
  6. Resists attacker adaptation

Pipeline:
  Detect → Respond → Observe Outcome → Learn → Improve

Key Concept:
  The system isn't static. It continuously adapts based on what works.

Learning Mechanisms:
  - Success Reinforcement (increase confidence in similar actions)
  - Failure Analysis (understand why actions failed)
  - Risk Adjustment (update risk scores based on feedback)
  - Model Retraining (periodic ML model update)
  - Attacker Profile Learning (adapt to attacker behavior)
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

logger = logging.getLogger("aegis.feedback_learning_loop")


# ── Status Enums ──────────────────────────────────────────────────────────────

class ActionOutcomeType(Enum):
    """Type of action outcome."""
    SUCCESS = "success"              # Action had desired effect
    PARTIAL_SUCCESS = "partial_success"  # Some effect achieved
    FAILURE = "failure"              # Action had no effect
    COUNTERPRODUCTIVE = "counterproductive"  # Action made things worse
    UNKNOWN = "unknown"              # Outcome not yet determined


class LearningSignalType(Enum):
    """Type of learning signal from feedback."""
    POSITIVE = "positive"            # Success: reinforce this
    NEGATIVE = "negative"            # Failure: avoid this
    NEUTRAL = "neutral"              # No clear outcome
    ADAPTIVE = "adaptive"            # Attacker adapted (need new strategy)


# ── Models ────────────────────────────────────────────────────────────────────

@dataclass
class ActionFeedback:
    """
    Feedback on a specific action outcome.
    """
    action_id: str
    decision_id: str
    action_name: str
    
    # Outcome
    outcome_type: ActionOutcomeType
    effectiveness: float  # 0.0–1.0 (how effective was this action?)
    
    # Context
    attack_type: str      # Type of attack (ransomware, lateral_movement, etc.)
    threat_level: str     # CRITICAL/HIGH/MEDIUM/LOW
    target_host: str
    
    # Temporal
    time_to_outcome: float  # Seconds from action to observable outcome
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Detailed insights
    incident_resolved: bool = False     # Was attack fully contained?
    residual_risk: float = 0.0          # Risk remaining after action (0.0–1.0)
    collateral_damage: float = 0.0      # Side effects (0.0–1.0)
    
    # Narrative
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "decision_id": self.decision_id,
            "action_name": self.action_name,
            "outcome_type": self.outcome_type.value,
            "effectiveness": round(self.effectiveness, 3),
            "attack_type": self.attack_type,
            "threat_level": self.threat_level,
            "target_host": self.target_host,
            "time_to_outcome": self.time_to_outcome,
            "timestamp": self.timestamp.isoformat(),
            "incident_resolved": self.incident_resolved,
            "residual_risk": round(self.residual_risk, 3),
            "collateral_damage": round(self.collateral_damage, 3),
            "notes": self.notes,
        }


@dataclass
class LearningSignal:
    """
    Converted feedback into actionable learning signal.
    """
    # What to learn (required)
    action_pattern: str     # What to reinforce/avoid (action name or rule)
    context_pattern: str    # Context where this applies (attack_type, threat_level)
    
    # Signal details (with defaults)
    signal_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    signal_type: LearningSignalType = LearningSignalType.NEUTRAL
    confidence: float = 0.8 # How confident we are in this signal
    weight: float = 1.0     # How much to adjust models (0.0–2.0)
    
    # Metadata
    source_feedback: List[ActionFeedback] = field(default_factory=list)
    discovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "signal_type": self.signal_type.value,
            "action_pattern": self.action_pattern,
            "context_pattern": self.context_pattern,
            "confidence": round(self.confidence, 3),
            "weight": round(self.weight, 3),
            "discovered_at": self.discovered_at.isoformat(),
        }


@dataclass
class ModelUpdate:
    """
    Aggregated model update from learning signals.
    """
    # What changed (required)
    component_name: str     # "risk_engine", "playbook_engine", "anomaly_detector"
    update_type: str       # "score_adjustment", "weight_update", "rule_addition"
    
    # Changes (with defaults)
    old_value: float = 0.0
    new_value: float = 0.0
    delta: float = 0.0
    update_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    
    # Metadata
    learning_signals_count: int = 0
    applied_at: Optional[datetime] = None
    reverted: bool = False  # Was this update reverted?

    def to_dict(self) -> Dict[str, Any]:
        return {
            "update_id": self.update_id,
            "component_name": self.component_name,
            "update_type": self.update_type,
            "old_value": round(self.old_value, 4),
            "new_value": round(self.new_value, 4),
            "delta": round(self.delta, 4),
            "learning_signals_count": self.learning_signals_count,
            "applied_at": self.applied_at.isoformat() if self.applied_at else None,
            "reverted": self.reverted,
        }


# ── Feedback Learning Loop ────────────────────────────────────────────────────

class FeedbackLearningLoop:
    """
    Self-improving system that learns from action outcomes.
    
    Key Features:
      1. Tracks action effectiveness
      2. Identifies successful patterns (reinforce)
      3. Identifies failing patterns (avoid)
      4. Adapts risk scoring
      5. Updates decision logic
      6. Detects attacker counteradaptation
    
    Usage:
        loop = FeedbackLearningLoop()
        
        # Record action outcome after incident resolution
        loop.record_feedback(ActionFeedback(...))
        
        # Get learning signals
        signals = loop.generate_learning_signals()
        
        # Apply model updates
        updates = loop.compute_model_updates(signals)
    """
    
    def __init__(
        self,
        enable_auto_learning: bool = True,
        min_feedback_samples: int = 10,
        adaptation_threshold: float = 0.7,
    ):
        """
        Initialize feedback learning loop.
        
        Args:
            enable_auto_learning: Automatically apply learning updates
            min_feedback_samples: Min feedback before generating signals
            adaptation_threshold: Threshold for detecting attacker adaptation
        """
        self.enable_auto_learning = enable_auto_learning
        self.min_samples = min_feedback_samples
        self.adapt_threshold = adaptation_threshold
        
        # Feedback collection
        self.feedback_history: List[ActionFeedback] = []
        
        # Learning signals
        self.learning_signals: List[LearningSignal] = []
        
        # Model updates
        self.model_updates: List[ModelUpdate] = []
        self.applied_updates: List[ModelUpdate] = []
        
        # Action effectiveness tracking (action_name → effectiveness scores)
        self.action_effectiveness: Dict[str, List[float]] = {}
        
        # Attack type effectiveness (attack_type → action_name → effectiveness)
        self.attack_specific_effectiveness: Dict[str, Dict[str, List[float]]] = {}
        
        # Threat level effectiveness
        self.threat_level_effectiveness: Dict[str, Dict[str, List[float]]] = {}
        
        logger.info(
            "FeedbackLearningLoop initialized | auto_learning=%s "
            "min_samples=%d adapt_threshold=%.2f",
            enable_auto_learning, min_feedback_samples, adaptation_threshold
        )
    
    def record_feedback(self, feedback: ActionFeedback) -> None:
        """
        Record action outcome feedback.
        
        Call this after an attack is resolved or action outcome becomes clear.
        """
        self.feedback_history.append(feedback)
        
        # Update effectiveness tracking
        action = feedback.action_name
        effectiveness = feedback.effectiveness
        
        if action not in self.action_effectiveness:
            self.action_effectiveness[action] = []
        self.action_effectiveness[action].append(effectiveness)
        
        # Track by attack type
        attack_type = feedback.attack_type
        if attack_type not in self.attack_specific_effectiveness:
            self.attack_specific_effectiveness[attack_type] = {}
        if action not in self.attack_specific_effectiveness[attack_type]:
            self.attack_specific_effectiveness[attack_type][action] = []
        self.attack_specific_effectiveness[attack_type][action].append(effectiveness)
        
        # Track by threat level
        threat_level = feedback.threat_level
        if threat_level not in self.threat_level_effectiveness:
            self.threat_level_effectiveness[threat_level] = {}
        if action not in self.threat_level_effectiveness[threat_level]:
            self.threat_level_effectiveness[threat_level][action] = []
        self.threat_level_effectiveness[threat_level][action].append(effectiveness)
        
        logger.info(
            "Feedback recorded | action=%s effectiveness=%.2f outcome=%s "
            "resolved=%s",
            action, effectiveness, feedback.outcome_type.value, feedback.incident_resolved
        )
    
    def generate_learning_signals(self) -> List[LearningSignal]:
        """
        Convert accumulated feedback into learning signals.
        
        Analyzes patterns and generates actionable signals for model updates.
        """
        if len(self.feedback_history) < self.min_samples:
            return []  # Need more data before generating signals
        
        signals: List[LearningSignal] = []
        
        # ── Signal 1: Highly effective actions (reinforce) ────────────────
        for action, effectiveness_scores in self.action_effectiveness.items():
            if len(effectiveness_scores) >= 3:
                avg_effectiveness = sum(effectiveness_scores) / len(effectiveness_scores)
                
                if avg_effectiveness > 0.85:
                    # Strong success pattern
                    signal = LearningSignal(
                        signal_type=LearningSignalType.POSITIVE,
                        action_pattern=action,
                        context_pattern="all",
                        confidence=min(0.7 + len(effectiveness_scores) * 0.05, 0.95),
                        weight=1.5,  # Reinforce strongly
                    )
                    signal.source_feedback = [
                        f for f in self.feedback_history if f.action_name == action
                    ]
                    signals.append(signal)
                    logger.info(
                        "LEARNING SIGNAL [POSITIVE] | action=%s avg_effectiveness=%.2f",
                        action, avg_effectiveness
                    )
                
                elif avg_effectiveness < 0.3:
                    # Consistent failure
                    signal = LearningSignal(
                        signal_type=LearningSignalType.NEGATIVE,
                        action_pattern=action,
                        context_pattern="all",
                        confidence=min(0.7 + len(effectiveness_scores) * 0.05, 0.95),
                        weight=1.0,  # Avoid
                    )
                    signal.source_feedback = [
                        f for f in self.feedback_history if f.action_name == action
                    ]
                    signals.append(signal)
                    logger.warning(
                        "LEARNING SIGNAL [NEGATIVE] | action=%s avg_effectiveness=%.2f",
                        action, avg_effectiveness
                    )
        
        # ── Signal 2: Attack-specific patterns ────────────────────────────
        for attack_type, action_map in self.attack_specific_effectiveness.items():
            for action, effectiveness_scores in action_map.items():
                if len(effectiveness_scores) >= 2:
                    avg_eff = sum(effectiveness_scores) / len(effectiveness_scores)
                    
                    if avg_eff > 0.8:
                        signal = LearningSignal(
                            signal_type=LearningSignalType.POSITIVE,
                            action_pattern=action,
                            context_pattern=f"attack:{attack_type}",
                            confidence=0.75,
                            weight=1.3,
                        )
                        signals.append(signal)
                        logger.info(
                            "CONTEXT-SPECIFIC LEARNING | action=%s attack=%s "
                            "effectiveness=%.2f",
                            action, attack_type, avg_eff
                        )
        
        # ── Signal 3: Threat-level adaptations ────────────────────────────
        for threat_level, action_map in self.threat_level_effectiveness.items():
            for action, effectiveness_scores in action_map.items():
                if len(effectiveness_scores) >= 3 and threat_level == "CRITICAL":
                    avg_eff = sum(effectiveness_scores) / len(effectiveness_scores)
                    
                    if avg_eff > 0.9:
                        # This action is critical for CRITICAL threats
                        signal = LearningSignal(
                            signal_type=LearningSignalType.POSITIVE,
                            action_pattern=action,
                            context_pattern=f"threat:{threat_level}",
                            confidence=0.85,
                            weight=2.0,  # High weight for critical threats
                        )
                        signals.append(signal)
        
        # ── Signal 4: Attacker adaptation detection ──────────────────────
        recent_failures = [
            f for f in self.feedback_history[-20:]  # Last 20 events
            if f.outcome_type == ActionOutcomeType.FAILURE
        ]
        
        if len(recent_failures) > len(self.feedback_history[-20:]) * 0.5:
            # High failure rate recently → attacker adapted
            signal = LearningSignal(
                signal_type=LearningSignalType.ADAPTIVE,
                action_pattern="all",
                context_pattern="attacker_adapted",
                confidence=self.adapt_threshold,
                weight=1.5,
            )
            signals.append(signal)
            logger.warning(
                "ATTACKER ADAPTATION DETECTED | failure_rate=%.0f%%",
                100 * len(recent_failures) / len(self.feedback_history[-20:])
            )
        
        self.learning_signals.extend(signals)
        
        logger.info(
            "Generated %d learning signals from %d feedback samples",
            len(signals), len(self.feedback_history)
        )
        
        return signals
    
    def compute_model_updates(self, signals: List[LearningSignal]) -> List[ModelUpdate]:
        """
        Convert learning signals into model updates.
        
        Specifies what changes should be made to the system.
        """
        updates: List[ModelUpdate] = []
        
        for signal in signals:
            if signal.signal_type == LearningSignalType.POSITIVE:
                # Increase confidence in this action
                update = ModelUpdate(
                    component_name="playbook_engine",
                    update_type="priority_boost",
                    old_value=1.0,
                    new_value=1.0 + (signal.weight * 0.1),
                )
                update.delta = update.new_value - update.old_value
                updates.append(update)
            
            elif signal.signal_type == LearningSignalType.NEGATIVE:
                # Decrease confidence / demote action
                update = ModelUpdate(
                    component_name="playbook_engine",
                    update_type="priority_reduce",
                    old_value=1.0,
                    new_value=max(0.1, 1.0 - (signal.weight * 0.2)),
                )
                update.delta = update.new_value - update.old_value
                updates.append(update)
            
            elif signal.signal_type == LearningSignalType.ADAPTIVE:
                # Attacker adapted → increase risk scoring
                update = ModelUpdate(
                    component_name="risk_engine",
                    update_type="weight_increase",
                    old_value=1.0,
                    new_value=1.2,
                )
                update.delta = update.new_value - update.old_value
                updates.append(update)
        
        self.model_updates.extend(updates)
        
        logger.info(
            "Computed %d model updates from learning signals",
            len(updates)
        )
        
        return updates
    
    def apply_model_updates(self, updates: List[ModelUpdate]) -> None:
        """
        Apply model updates to the system.
        
        In a real system, this would:
        - Update risk equation weights
        - Reorder playbook actions
        - Retrain ML models
        - Update business rules
        """
        for update in updates:
            update.applied_at = datetime.now(timezone.utc)
            self.applied_updates.append(update)
            
            logger.info(
                "Applied model update | component=%s type=%s delta=%.3f",
                update.component_name, update.update_type, update.delta
            )
    
    def get_effectiveness_report(self) -> Dict[str, Any]:
        """
        Generate a report on action effectiveness.
        """
        action_stats: Dict[str, Any] = {}
        
        for action, scores in self.action_effectiveness.items():
            if scores:
                action_stats[action] = {
                    "samples": len(scores),
                    "avg_effectiveness": round(sum(scores) / len(scores), 3),
                    "min": round(min(scores), 3),
                    "max": round(max(scores), 3),
                    "variance": round(
                        sum((s - sum(scores)/len(scores))**2 for s in scores) / len(scores),
                        3
                    ),
                }
        
        return {
            "total_feedback_samples": len(self.feedback_history),
            "total_learning_signals": len(self.learning_signals),
            "total_model_updates": len(self.model_updates),
            "applied_updates": len(self.applied_updates),
            "action_effectiveness": action_stats,
        }
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable format."""
        return {
            "total_feedback": len(self.feedback_history),
            "total_signals": len(self.learning_signals),
            "total_updates": len(self.model_updates),
            "applied_updates": len(self.applied_updates),
            "effectiveness_report": self.get_effectiveness_report(),
            "learning_signals": [s.to_dict() for s in self.learning_signals[-10:]],
            "model_updates": [u.to_dict() for u in self.model_updates[-10:]],
        }


# ── Factory ───────────────────────────────────────────────────────────────────

def create_feedback_learning_loop(
    enable_auto_learning: bool = True,
    min_feedback_samples: int = 10,
) -> FeedbackLearningLoop:
    """Factory for creating a FeedbackLearningLoop."""
    return FeedbackLearningLoop(
        enable_auto_learning=enable_auto_learning,
        min_feedback_samples=min_feedback_samples,
    )

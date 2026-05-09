"""
scoring_engine.py — Dynamic confidence scoring loaded entirely from config/scoring.json.

Scoring formula:
    raw_score = base_score
              + sum(indicator_weight × occurrence_count)
              × multi_indicator_bonus_multiplier
              × recency_decay_multiplier

    confidence_score = clamp(raw_score, 0, 100)
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from dataclasses import dataclass

from core.indicator_engine import Indicator
from core.threat_classifier import ClassifiedThreat

logger = logging.getLogger(__name__)

@dataclass
class ScoredThreat:
    """A threat that has been classified and scored, ready for alerting."""
    threat_id:          str
    host:               str
    user:               str
    category:           str
    severity:           str
    confidence_score:   float
    mitre_techniques:   List[dict]
    attacker_profile:   dict
    timeline:           List[dict]
    correlated_events:  List[dict]
    kill_chain_phase:   str
    recommended_action: str
    rule_id:            str
    rule_name:          str
    priority:           int
    ai_malware_type:    Optional[str] = None
    ai_confidence:      Optional[float] = None


class ScoringEngine:
    """
    Computes a 0-100 confidence score for a classified threat.

    All weights and multipliers are loaded from *scoring_config_path*.
    """

    def __init__(self, scoring_config_path: str, thresholds_config_path: str):
        self._weights:      dict = {}
        self._bonus_steps:  list = []
        self._decay_steps:  list = []
        self._context_scenarios: list = []
        self._decay_default: float = 1.0
        self._cap:          float = 100.0
        self._min:          float = 0.0
        self._severity_bands: list = []
        self._min_alert:    float = 20.0

        self._load_scoring(scoring_config_path)
        self._load_thresholds(thresholds_config_path)

    # ──────────────────────────────────────────────────────────────
    # Config loading
    # ──────────────────────────────────────────────────────────────

    def _load_scoring(self, path: str) -> None:
        cfg_path = Path(path)
        if not cfg_path.exists():
            raise FileNotFoundError(f"Scoring config not found: {path}")
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)

        self._weights     = cfg.get("indicator_weights", {})
        
        # Context weights
        self._context_scenarios = cfg.get("context_weights", {}).get("scenarios", [])

        bonus             = cfg.get("multi_indicator_bonus", {})
        self._bonus_steps = sorted(
            bonus.get("thresholds", []),
            key=lambda x: x["min_distinct_types"],
            reverse=True,           # check largest threshold first
        )
        decay             = cfg.get("recency_decay", {})
        self._decay_steps = sorted(
            decay.get("decay_steps", []),
            key=lambda x: x["max_age_seconds"],
        )
        self._decay_default = decay.get("default_multiplier", 0.70)

        norm = cfg.get("confidence_normalization", {})
        self._cap = float(norm.get("cap", 100))
        self._min = float(norm.get("min", 0))

        logger.info(
            "Scoring config loaded: %d weights, %d context scenarios, %d bonus tiers, %d decay steps",
            len(self._weights), len(self._context_scenarios), len(self._bonus_steps), len(self._decay_steps),
        )

    def _load_thresholds(self, path: str) -> None:
        cfg_path = Path(path)
        if not cfg_path.exists():
            raise FileNotFoundError(f"Thresholds config not found: {path}")
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)

        self._severity_bands = sorted(
            cfg.get("severity_bands", []),
            key=lambda b: b["min_score"],
            reverse=True,           # check highest band first
        )
        self._min_alert = float(cfg.get("minimum_confidence_to_alert", 40))
        logger.info("Thresholds loaded: %d severity bands", len(self._severity_bands))

    # ──────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────
    
    def score_threats(self, classified_threats: List[ClassifiedThreat], reference_time: Optional[datetime] = None) -> List[ScoredThreat]:
        """Score a list of classified threats and return only those meeting the alert threshold."""
        scored_threats = []
        for threat in classified_threats:
            score = self.compute_score(
                base_score=threat.base_score,
                indicators=threat.matched_indicators,
                reference_time=reference_time
            )
            
            if not self.should_alert(score):
                continue

            severity_band = self.resolve_severity(score)
            
            scored_threats.append(
                ScoredThreat(
                    threat_id=threat.threat_id,
                    host=threat.host,
                    user=threat.user,
                    category=threat.category,
                    severity=severity_band.get("label", "UNKNOWN"),
                    confidence_score=score,
                    mitre_techniques=threat.mitre_techniques,
                    attacker_profile=threat.attacker_profile,
                    timeline=threat.timeline,
                    correlated_events=threat.correlated_events,
                    kill_chain_phase=threat.kill_chain_phase,
                    recommended_action=threat.recommended_action,
                    rule_id=threat.rule_id,
                    rule_name=threat.rule_name,
                    priority=threat.priority,
                    ai_malware_type=getattr(threat, "ai_malware_type", None),
                    ai_confidence=getattr(threat, "ai_confidence", None)
                )
            )
        return scored_threats

    def compute_score(
        self,
        base_score: float,
        indicators: List[Indicator],
        reference_time: Optional[datetime] = None,
    ) -> float:
        """
        Compute a 0-100 confidence score.

        Args:
            base_score:      Base score from the matched correlation rule.
            indicators:      Indicators that triggered the rule.
            reference_time:  Optional reference timestamp for recency decay.
                             Pass the IndicatorStore replay time for historic
                             log batches; defaults to wall-clock if None.
        """
        if not indicators:
            return self._clamp(base_score)

        # 1. Weighted sum of indicator scores
        indicator_score = 0.0
        for ind in indicators:
            weight = self._weights.get(ind.indicator_type, 5)   # default weight = 5
            indicator_score += float(weight)

        # 2. Context-aware bonus
        context_bonus = self._calculate_context_bonus(indicators)

        # 3. Multi-indicator diversity bonus
        distinct_types = len({ind.indicator_type for ind in indicators})
        bonus_mult = self._multi_bonus(distinct_types)

        # 4. Recency decay — use replay reference time when provided
        decay_mult = self._recency_decay(indicators, reference_time=reference_time)

        # 5. AI Confidence multiplier
        ai_confidence_mult = 1.0
        for ind in indicators:
            if ind.indicator_type == "ai_malware_detected":
                conf = ind.metadata.get("confidence", 1.0)
                if conf > 0:
                    # If multiple AI detections, use the highest confidence
                    ai_confidence_mult = max(ai_confidence_mult, float(conf))
                    
        # Apply AI confidence modifier only if an AI detection was present.
        # Otherwise, the ai_confidence_mult remains 1.0 (no effect).
        # We also treat the base score differently for AI. If the rule heavily relies on AI, 
        # its base score scales with the confidence.
        raw = (base_score + indicator_score + context_bonus) * bonus_mult * decay_mult * ai_confidence_mult
        score = self._clamp(raw)

        logger.debug(
            "Score: base=%.1f + indicators=%.1f + context=%.1f × bonus=%.2f × decay=%.2f × ai_conf=%.2f = %.1f (clamped=%.1f)",
            base_score, indicator_score, context_bonus, bonus_mult, decay_mult, ai_confidence_mult, raw, score,
        )
        return score

    def resolve_severity(self, confidence_score: float) -> dict:
        """
        Map a confidence score to a severity band dict from thresholds.json.

        Returns:
            Severity band dict with at least 'label', 'min_score', 'max_score'.
        """
        for band in self._severity_bands:
            if band["min_score"] <= confidence_score <= band["max_score"]:
                return band
        # Fallback
        return {"label": "INFO", "min_score": 0, "max_score": 19, "escalate": False, "notify_channels": []}

    def should_alert(self, confidence_score: float) -> bool:
        """Return True if this score meets the minimum alert threshold."""
        return confidence_score >= self._min_alert

    # ──────────────────────────────────────────────────────────────
    # Internal helpers
    # ──────────────────────────────────────────────────────────────

    def _calculate_context_bonus(self, indicators: List[Indicator]) -> float:
        """Find matching context scenarios and sum their bonuses."""
        bonus = 0.0
        if not self._context_scenarios:
            return 0.0

        types = {ind.indicator_type for ind in indicators}
        for scenario in self._context_scenarios:
            req_types = set(scenario.get("indicators", []))
            if req_types and req_types.issubset(types):
                bonus += float(scenario.get("bonus", 0))
        return bonus

    def _multi_bonus(self, distinct_types: int) -> float:
        for step in self._bonus_steps:
            if distinct_types >= step["min_distinct_types"]:
                return float(step["multiplier"])
        return 1.0

    def _recency_decay(
        self,
        indicators: List[Indicator],
        reference_time: Optional[datetime] = None,
    ) -> float:
        """Find oldest indicator and look up the decay multiplier.

        Args:
            indicators:      List of indicators to evaluate.
            reference_time:  Optional reference time (e.g. store replay time).
                             Falls back to wall-clock if None.
        """
        now = reference_time if reference_time else datetime.now(timezone.utc)
        max_age = 0.0
        for ind in indicators:
            try:
                ts = datetime.fromisoformat(ind.timestamp.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                age = (now - ts).total_seconds()
                max_age = max(max_age, age)
            except (ValueError, AttributeError):
                continue

        for step in self._decay_steps:
            if max_age <= step["max_age_seconds"]:
                return float(step["multiplier"])
        return self._decay_default

    def _clamp(self, value: float) -> float:
        return max(self._min, min(self._cap, round(value, 2)))

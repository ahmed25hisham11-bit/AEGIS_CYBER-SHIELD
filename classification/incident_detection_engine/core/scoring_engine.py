"""
scoring_engine.py — Dynamic threat scoring engine.

Score formula:
  raw_score = base_score
            + sum(indicator_weights for each matched indicator type)
            + correlated_event_count * per_event_bonus (capped)
            + scenario_completion_ratio * completion_weight
  multiplier = multi_indicator_bonus * recency_decay
  confidence_score = min(raw_score * multiplier, 100)

Severity is derived from configurable thresholds (thresholds.json).
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional

from .classification_engine import ThreatClassification

logger = logging.getLogger(__name__)


@dataclass
class ScoredThreat:
    """A classified threat with a computed confidence score and severity label."""
    classification:  ThreatClassification
    confidence_score: float
    severity:        str          # final severity, may override classification.severity
    raw_score:       float
    score_breakdown: dict
    ai_malware_type: Optional[str] = None
    ai_confidence:   float = 0.0

    def to_dict(self) -> dict:
        base = self.classification.to_dict()
        base.update({
            "confidence_score":  round(self.confidence_score, 1),
            "severity":          self.severity,
            "raw_score":         round(self.raw_score, 1),
            "score_breakdown":   self.score_breakdown,
            "ai_malware_type":   self.ai_malware_type,
            "ai_confidence":     self.ai_confidence,
        })
        return base


class ScoringEngine:
    """
    Computes dynamic threat scores from ThreatClassification objects.

    Config-driven: scoring.json and thresholds.json control all weights
    and bands. No scoring logic is hardcoded.
    """

    def __init__(self, scoring_config_path: str, thresholds_config_path: str) -> None:
        self._weights: Dict[str, float] = {}
        self._scenario_completion_weight = 0.4
        self._per_event_bonus = 3.0
        self._event_bonus_cap = 20.0
        self._per_extra_stage_bonus = 10.0
        self._multi_indicator_thresholds: List[dict] = []
        self._recency_decay_steps: List[dict] = []
        self._recency_default = 0.65
        self._score_cap = 100.0
        self._score_min = 0.0
        self._severity_bands: List[dict] = []
        self._min_confidence_to_alert = 40

        self._load_scoring(scoring_config_path)
        self._load_thresholds(thresholds_config_path)

    def _load_scoring(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            logger.warning("Scoring config not found: %s — using defaults", path)
            return
        with open(p, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)

        self._weights = {k: float(v) for k, v in cfg.get("indicator_weights", {}).items()}
        sc = cfg.get("scenario_completion_weight", {})
        self._scenario_completion_weight = float(sc.get("weight", 0.4))

        sc_bonus = cfg.get("scenario_completion_bonus", {})
        self._per_extra_stage_bonus = float(sc_bonus.get("per_extra_stage", 10))

        ev_bonus = cfg.get("correlated_event_bonus", {})
        self._per_event_bonus  = float(ev_bonus.get("per_event", 3))
        self._event_bonus_cap  = float(ev_bonus.get("cap", 20))

        self._multi_indicator_thresholds = cfg.get("multi_indicator_bonus", {}).get("thresholds", [])
        decay = cfg.get("recency_decay", {})
        self._recency_decay_steps   = decay.get("decay_steps", [])
        self._recency_default       = float(decay.get("default_multiplier", 0.65))

        norm = cfg.get("confidence_normalization", {})
        self._score_cap = float(norm.get("cap", 100))
        self._score_min = float(norm.get("min", 0))
        logger.info("Scoring config loaded: %d indicator weights", len(self._weights))

    def _load_thresholds(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            logger.warning("Thresholds config not found: %s — using defaults", path)
            return
        with open(p, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        self._severity_bands = sorted(
            cfg.get("severity_bands", []),
            key=lambda b: b.get("min_score", 0),
            reverse=True,
        )
        self._min_confidence_to_alert = int(cfg.get("minimum_confidence_to_alert", 40))
        logger.info("Thresholds config loaded: %d severity bands", len(self._severity_bands))

    # ── Public API ────────────────────────────────────────────────────────────

    def score_threats(
        self, classifications: List[ThreatClassification]
    ) -> List[ScoredThreat]:
        """
        Score all threat classifications.

        Returns:
            List of ScoredThreat objects (all classifications, not filtered by threshold).
        """
        scored = []
        for tc in classifications:
            st = self._score(tc)
            scored.append(st)

        # Sort by confidence_score descending
        scored.sort(key=lambda s: s.confidence_score, reverse=True)
        return scored

    def meets_alert_threshold(self, scored: ScoredThreat) -> bool:
        return scored.confidence_score >= self._min_confidence_to_alert

    # ── Private scoring ───────────────────────────────────────────────────────

    def _score(self, tc: ThreatClassification) -> ScoredThreat:
        breakdown: dict = {}

        # 1. Base score
        raw = tc.base_score
        breakdown["base_score"] = raw

        # 2. Indicator weights
        ind_bonus = sum(self._weights.get(ind, 0.0) for ind in tc.matched_indicators)
        raw += ind_bonus
        breakdown["indicator_weight_bonus"] = round(ind_bonus, 1)

        # 3. Correlated event bonus
        n_events = len(tc.matched_indicators)
        ev_bonus = min(n_events * self._per_event_bonus, self._event_bonus_cap)
        raw += ev_bonus
        breakdown["event_correlation_bonus"] = round(ev_bonus, 1)

        # 4. Scenario completion bonus
        sc_bonus = tc.completion_ratio * self._scenario_completion_weight * tc.base_score
        raw += sc_bonus
        breakdown["scenario_completion_bonus"] = round(sc_bonus, 1)

        # 5. Multi-indicator multiplier
        n_types = len(set(tc.matched_indicators))
        multi_mult = 1.0
        for band in sorted(self._multi_indicator_thresholds,
                           key=lambda b: b["min_distinct_types"], reverse=True):
            if n_types >= band["min_distinct_types"]:
                multi_mult = float(band["multiplier"])
                break
        breakdown["multi_indicator_multiplier"] = multi_mult

        # 6. Recency decay
        age_seconds = self._compute_age(tc.earliest_ts)
        recency_mult = self._recency_default
        for step in sorted(self._recency_decay_steps,
                            key=lambda s: s["max_age_seconds"]):
            if age_seconds <= step["max_age_seconds"]:
                recency_mult = float(step["multiplier"])
                break
        breakdown["recency_decay_multiplier"] = recency_mult
        breakdown["age_seconds"] = round(age_seconds)

        # 7. Apply multipliers
        raw_final = raw * multi_mult * recency_mult
        
        # Apply AI confidence multiplier if present
        ai_meta = getattr(tc, "ai_metadata", {}) or {}
        ai_malware_type = ai_meta.get("malware_type")
        ai_confidence = float(ai_meta.get("confidence", 0.0))
        
        if ai_confidence > 0:
            ai_mult = 1.0 + ai_confidence
            raw_final *= ai_mult
            breakdown["ai_confidence_multiplier"] = round(ai_mult, 2)
            
        breakdown["raw_score_before_cap"] = round(raw_final, 1)

        # 8. Cap
        confidence = max(self._score_min, min(self._score_cap, raw_final))
        breakdown["confidence_score"] = round(confidence, 1)

        # 9. Determine severity from thresholds
        severity = self._compute_severity(confidence)

        return ScoredThreat(
            classification   = tc,
            confidence_score = round(confidence, 1),
            severity         = severity,
            raw_score        = round(raw_final, 1),
            score_breakdown  = breakdown,
            ai_malware_type  = ai_malware_type,
            ai_confidence    = ai_confidence,
        )

    def _compute_severity(self, score: float) -> str:
        for band in self._severity_bands:
            if band.get("min_score", 0) <= score <= band.get("max_score", 100):
                return band["label"]
        return "INFO"

    def _compute_age(self, earliest_ts: str) -> float:
        """Return age in seconds relative to the most recent time reference."""
        if not earliest_ts:
            return 0.0
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                from datetime import datetime, timezone
                dt = datetime.strptime(earliest_ts[:26], fmt)
                epoch = dt.replace(tzinfo=timezone.utc).timestamp()
                return max(0.0, time.time() - epoch)
            except ValueError:
                continue
        return 0.0

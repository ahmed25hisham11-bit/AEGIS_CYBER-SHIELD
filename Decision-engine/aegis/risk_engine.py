"""
risk_engine.py — AEGIS Multi-Factor Dynamic Risk Scoring Engine
================================================================
Responsibility:
  Compute a dynamic, explainable risk score for a security event
  by fusing five independent analytical dimensions into a single
  normalized score in the range [0, 100].

Scoring Formula (conceptual):
  raw = w_sev   * severity_factor(event_type)
      + w_freq  * frequency_factor(count, window)
      + w_corr  * correlation_factor(chain_detected, chain_length)
      + w_ctx   * context_factor(asset_tier)
      + w_mitre * mitre_factor(technique_weight)

  final_score = sigmoid_normalize(raw + time_decay(timestamp))
                * allowlist_penalty(if applicable)

Each factor is:
  - Independently computed and bounded [0, 1]
  - Annotated with an explanation string
  - Configurable via the WeightsConfig dataclass

The output RiskResult contains:
  - score           : final 0–100 integer
  - threat_level    : LOW / MEDIUM / HIGH / CRITICAL
  - confidence      : 0.0 – 1.0
  - factor_breakdown: per-factor contribution for explainability
  - explanation     : ordered list of human-readable reasons
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from aegis.event_processor import EventContext
from aegis.mitre_mapper import MitreTechnique, MitreMapper

logger = logging.getLogger("aegis.risk_engine")


# ── Configurable Weights ──────────────────────────────────────────────────────

@dataclass
class WeightsConfig:
    """
    All scoring weights in one place for easy tuning.
    All five factor weights must sum to 1.0.
    """
    # Factor weights (must sum to 1.0)
    w_severity:    float = 0.25
    w_frequency:   float = 0.20
    w_correlation: float = 0.20
    w_context:     float = 0.15
    w_mitre:       float = 0.20

    # Frequency: events per window before score reaches plateau
    freq_scale:    float = 10.0

    # Sigmoid shape parameter (steepness of the S-curve)
    sigmoid_k:     float = 10.0

    # Midpoint of sigmoid normalizer (raw score at which output = 50)
    sigmoid_mid:   float = 0.50

    # Temporal decay half-life by severity (hours)
    decay_half_lives: Dict[str, float] = field(default_factory=lambda: {
        "CRITICAL": 72.0,
        "HIGH":     48.0,
        "MEDIUM":   24.0,
        "LOW":      12.0,
    })

    # Allowlist penalty multiplier (applied when benign process detected)
    allowlist_penalty: float = 0.50

    # Minimum decay floor (prevents score from decaying to zero)
    decay_floor: float = 0.20

    def validate(self) -> None:
        """Raise ValueError if weights don't sum to 1.0 (within tolerance)."""
        total = (self.w_severity + self.w_frequency + self.w_correlation
                 + self.w_context + self.w_mitre)
        if not (0.99 <= total <= 1.01):
            raise ValueError(
                f"Factor weights must sum to 1.0, got {total:.3f}"
            )


# ── Output Models ─────────────────────────────────────────────────────────────

@dataclass
class FactorBreakdown:
    """
    Per-factor score contribution — enables full explainability.
    """
    severity:    float  # 0.0 – 1.0 raw factor value
    frequency:   float
    correlation: float
    context:     float
    mitre:       float

    weighted_severity:    float  # after applying factor weight
    weighted_frequency:   float
    weighted_correlation: float
    weighted_context:     float
    weighted_mitre:       float

    raw_fused:   float  # sum of weighted factors before normalization
    decay:       float  # time decay multiplier applied
    final_raw:   float  # raw_fused * decay (before sigmoid)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "factors": {
                "severity":    round(self.severity,    3),
                "frequency":   round(self.frequency,   3),
                "correlation": round(self.correlation, 3),
                "context":     round(self.context,     3),
                "mitre":       round(self.mitre,       3),
            },
            "weighted_contributions": {
                "weighted_severity":    round(self.weighted_severity,    3),
                "weighted_frequency":   round(self.weighted_frequency,   3),
                "weighted_correlation": round(self.weighted_correlation, 3),
                "weighted_context":     round(self.weighted_context,     3),
                "weighted_mitre":       round(self.weighted_mitre,       3),
            },
            "raw_fused":  round(self.raw_fused,  3),
            "decay":      round(self.decay,      3),
            "final_raw":  round(self.final_raw,  3),
        }


@dataclass
class RiskResult:
    """
    Complete risk assessment output returned by RiskEngine.score().
    This is the primary output consumed by the PlaybookEngine and
    DecisionEngine.
    """
    # Core decision outputs
    score:        int             # 0 – 100  (rounded integer)
    threat_level: str             # LOW / MEDIUM / HIGH / CRITICAL
    confidence:   float           # 0.0 – 1.0

    # Dominant MITRE technique (highest weight)
    primary_technique: Optional[MitreTechnique]
    all_techniques:    List[MitreTechnique]

    # Explainability
    explanation:       List[str]   # Ordered by impact (most significant first)
    factor_breakdown:  FactorBreakdown

    # Metadata
    event_host:   str
    event_type:   str
    timestamp:    str             # ISO 8601

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score":        self.score,
            "threat_level": self.threat_level,
            "confidence":   round(self.confidence, 3),
            "technique":    self.primary_technique.id if self.primary_technique else None,
            "tactic":       self.primary_technique.tactic if self.primary_technique else None,
            "all_techniques": [t.to_dict() for t in self.all_techniques],
            "explanation":  self.explanation,
            "factor_breakdown": self.factor_breakdown.to_dict(),
            "event_host":   self.event_host,
            "event_type":   self.event_type,
            "timestamp":    self.timestamp,
        }


# ── Risk Engine ───────────────────────────────────────────────────────────────

class RiskEngine:
    """
    Multi-factor dynamic scoring engine.

    Usage:
        engine = RiskEngine()
        result = engine.score(event_context, techniques)

    The engine is stateless — it does not maintain history.
    All history/frequency data arrives via the EventContext.
    """

    def __init__(
        self,
        weights: Optional[WeightsConfig] = None,
        mapper:  Optional[MitreMapper]   = None,
    ):
        self.weights = weights or WeightsConfig()
        self.weights.validate()
        self.mapper  = mapper or MitreMapper()
        logger.info(
            "RiskEngine initialized | weights=(%s=%.2f %s=%.2f %s=%.2f %s=%.2f %s=%.2f)",
            "sev", self.weights.w_severity,
            "freq", self.weights.w_frequency,
            "corr", self.weights.w_correlation,
            "ctx", self.weights.w_context,
            "mitre", self.weights.w_mitre,
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def score(
        self,
        ctx: EventContext,
        techniques: Optional[List[MitreTechnique]] = None,
    ) -> RiskResult:
        """
        Compute the full multi-factor risk score for an event context.

        Args:
            ctx:        Enriched EventContext from EventProcessor
            techniques: Pre-mapped MITRE techniques. If None, the engine
                        calls MitreMapper internally.

        Returns:
            RiskResult with score, threat_level, explanation, etc.
        """
        event      = ctx.event
        explanation: List[Tuple[float, str]] = []  # (impact_weight, reason)

        # ── Resolve MITRE techniques ───────────────────────────────────────
        if techniques is None:
            techniques = self.mapper.map(event.event_type)

        primary_technique = techniques[0] if techniques else None

        # ── Factor 1: Severity ─────────────────────────────────────────────
        f_severity, sev_reasons = self._factor_severity(ctx)
        explanation.extend(sev_reasons)

        # ── Factor 2: Frequency ────────────────────────────────────────────
        f_frequency, freq_reasons = self._factor_frequency(ctx)
        explanation.extend(freq_reasons)

        # ── Factor 3: Behavioral Correlation ──────────────────────────────
        f_correlation, corr_reasons = self._factor_correlation(ctx)
        explanation.extend(corr_reasons)

        # ── Factor 4: Context (asset criticality) ─────────────────────────
        f_context, ctx_reasons = self._factor_context(ctx)
        explanation.extend(ctx_reasons)

        # ── Factor 5: MITRE weight ────────────────────────────────────────
        f_mitre, mitre_reasons = self._factor_mitre(techniques)
        explanation.extend(mitre_reasons)

        # ── Allowlist penalty ─────────────────────────────────────────────
        allowlist_applied = False
        if event.is_allowlisted:
            f_severity *= self.weights.allowlist_penalty
            explanation.append(
                (-20.0,
                 f"Allowlist penalty applied: process '{event.process}' is "
                 f"known-benign for this event type (score halved).")
            )
            allowlist_applied = True

        # ── Weighted fusion ───────────────────────────────────────────────
        w  = self.weights
        ws = f_severity    * w.w_severity
        wf = f_frequency   * w.w_frequency
        wc = f_correlation * w.w_correlation
        wt = f_context     * w.w_context
        wm = f_mitre       * w.w_mitre
        raw_fused = ws + wf + wc + wt + wm

        # ── Temporal decay ────────────────────────────────────────────────
        severity_hint = self._threat_level_from_raw(raw_fused)
        decay = self._compute_decay(event.timestamp, severity_hint)
        if decay < 0.95:
            elapsed_h = self._elapsed_hours(event.timestamp)
            explanation.append(
                (-5.0,
                 f"Temporal decay applied (decay={decay:.2f}): event is "
                 f"{elapsed_h:.1f}h old — risk reduced for aged events.")
            )

        final_raw = raw_fused * decay

        # ── Sigmoid normalization → 0–100 ─────────────────────────────────
        score_100 = self._sigmoid_normalize(final_raw)

        # ── Duplicate suppression ─────────────────────────────────────────
        if ctx.is_duplicate:
            original = score_100
            score_100 = max(score_100 * 0.70, 5.0)
            explanation.append(
                (-10.0,
                 f"Duplicate suppression: identical event seen {ctx.duplicate_count}× "
                 f"recently (score reduced from {original:.1f} to {score_100:.1f}).")
            )

        # ── Clamp and round ───────────────────────────────────────────────
        score_100 = min(max(score_100, 0.0), 100.0)
        score_int = round(score_100)

        # ── Threat level ──────────────────────────────────────────────────
        threat_level = self._threat_level(score_int)

        # ── Confidence ────────────────────────────────────────────────────
        confidence = self._compute_confidence(ctx, techniques, score_int)

        # ── Sort explanations by impact (highest impact first) ─────────────
        explanation.sort(key=lambda x: x[0], reverse=True)
        explanation_texts = [e[1] for e in explanation]

        # ── Build factor breakdown ─────────────────────────────────────────
        breakdown = FactorBreakdown(
            severity=f_severity, frequency=f_frequency,
            correlation=f_correlation, context=f_context, mitre=f_mitre,
            weighted_severity=ws, weighted_frequency=wf,
            weighted_correlation=wc, weighted_context=wt, weighted_mitre=wm,
            raw_fused=raw_fused, decay=decay, final_raw=final_raw,
        )

        logger.info(
            "Score: %d | Level: %s | Conf: %.2f | Host: %s | Type: %s",
            score_int, threat_level, confidence, event.host, event.event_type
        )

        return RiskResult(
            score=score_int,
            threat_level=threat_level,
            confidence=confidence,
            primary_technique=primary_technique,
            all_techniques=techniques,
            explanation=explanation_texts,
            factor_breakdown=breakdown,
            event_host=event.host,
            event_type=event.event_type,
            timestamp=event.timestamp.isoformat(),
        )

    # ── Factor computers ──────────────────────────────────────────────────────

    def _factor_severity(
        self, ctx: EventContext
    ) -> Tuple[float, List[Tuple[float, str]]]:
        """
        Factor 1 — Event-type inherent severity.
        Uses the pre-computed severity_weight from EventProcessor.
        Range: 0.0 – 1.0
        """
        reasons: List[Tuple[float, str]] = []
        f = ctx.event.severity_weight

        if f >= 0.90:
            reasons.append((
                90.0,
                f"Event type '{ctx.event.event_type}' carries MAXIMUM severity "
                f"weight ({f:.2f}) — immediate threat indicator."
            ))
        elif f >= 0.70:
            reasons.append((
                65.0,
                f"Event type '{ctx.event.event_type}' is HIGH severity "
                f"(weight={f:.2f})."
            ))
        elif f >= 0.40:
            reasons.append((
                35.0,
                f"Event type '{ctx.event.event_type}' has MEDIUM severity "
                f"(weight={f:.2f})."
            ))
        else:
            reasons.append((
                10.0,
                f"Event type '{ctx.event.event_type}' carries LOW severity "
                f"(weight={f:.2f}) — baseline monitoring."
            ))

        return f, reasons

    def _factor_frequency(
        self, ctx: EventContext
    ) -> Tuple[float, List[Tuple[float, str]]]:
        """
        Factor 2 — Event frequency within the sliding window.
        Uses a logarithmic scale to model brute-force and burst patterns.
        Range: 0.0 – 1.0
        """
        reasons: List[Tuple[float, str]] = []
        n = ctx.frequency

        if n == 0:
            return 0.10, []

        # Log-scale: f = log(1 + n) / log(1 + freq_scale)
        # This gives diminishing returns — first few events matter most
        f = math.log(1 + n) / math.log(1 + self.weights.freq_scale)
        f = min(f, 1.0)

        if ctx.frequency_burst:
            reasons.append((
                80.0,
                f"BURST DETECTED: {n} occurrences of '{ctx.event.event_type}' "
                f"from '{ctx.event.host}' within {ctx.burst_threshold}× threshold — "
                f"likely automated attack (brute-force / spray)."
            ))
        elif n >= 3:
            reasons.append((
                45.0,
                f"Elevated frequency: '{ctx.event.event_type}' seen {n}× from "
                f"'{ctx.event.host}' in the last 5 minutes."
            ))
        else:
            reasons.append((
                15.0,
                f"Moderate frequency: {n} recent events of same type on host."
            ))

        return f, reasons

    def _factor_correlation(
        self, ctx: EventContext
    ) -> Tuple[float, List[Tuple[float, str]]]:
        """
        Factor 3 — Behavioral correlation across the event chain.
        Detects multi-stage attack progressions (kill chains).
        Range: 0.0 – 1.0
        """
        reasons: List[Tuple[float, str]] = []

        if ctx.chain_is_attack:
            # Longer chains = higher confidence of coordinated attack
            chain_len = len(ctx.recent_chain)
            # Base factor 0.80, scaled slightly by chain length
            f = min(0.80 + (chain_len - 3) * 0.03, 1.0)
            reasons.append((
                95.0,
                f"ATTACK CHAIN DETECTED on '{ctx.event.host}': "
                f"'{ctx.chain_pattern}' — ordered kill-chain event sequence "
                f"matches {chain_len}-step pattern."
            ))
            return f, reasons

        # Partial correlation: non-matching chains still add some risk
        chain_len = len(ctx.recent_chain)
        if chain_len >= 4:
            unique_types = len(set(ctx.recent_chain))
            diversity    = unique_types / chain_len
            f = 0.30 + (diversity * 0.20)
            reasons.append((
                30.0,
                f"Behavioral diversity detected: {unique_types} distinct event "
                f"types across {chain_len} recent events on '{ctx.event.host}' — "
                f"possible multi-phase activity."
            ))
            return f, reasons

        return 0.05, []  # No correlation signal

    def _factor_context(
        self, ctx: EventContext
    ) -> Tuple[float, List[Tuple[float, str]]]:
        """
        Factor 4 — Asset criticality context.
        A credential dump on a domain controller is far more severe
        than the same event on a developer workstation.
        Range: 0.0 – 1.0
        """
        reasons: List[Tuple[float, str]] = []
        tier = ctx.asset_tier

        if tier == "CRITICAL":
            f = 1.0
            reasons.append((
                70.0,
                f"CRITICAL ASSET: Host '{ctx.event.host}' is classified as "
                f"critical infrastructure (DC/Server/DB/Gateway). "
                f"Same event on critical assets carries maximum context risk."
            ))
        elif tier == "HIGH":
            f = 0.65
            reasons.append((
                40.0,
                f"HIGH-VALUE ASSET: '{ctx.event.host}' is a significant "
                f"infrastructure target (dev/staging/ops). Context risk elevated."
            ))
        elif tier == "STANDARD":
            f = 0.30
            reasons.append((
                10.0,
                f"Standard asset: '{ctx.event.host}' — baseline context risk."
            ))
        else:
            f = 0.20
            reasons.append((
                5.0,
                "Unknown asset classification — applying conservative baseline."
            ))

        return f, reasons

    def _factor_mitre(
        self, techniques: List[MitreTechnique]
    ) -> Tuple[float, List[Tuple[float, str]]]:
        """
        Factor 5 — MITRE ATT&CK technique weight.
        Higher-impact tactics (Execution, Impact) score higher than
        low-impact tactics (Discovery).
        Range: 0.0 – 1.0
        """
        reasons: List[Tuple[float, str]] = []

        if not techniques:
            reasons.append((
                5.0,
                "No MITRE technique mapping found — applying baseline weight."
            ))
            return 0.30, reasons

        max_weight = max(t.weight for t in techniques)
        primary    = max(techniques, key=lambda t: t.weight)

        if max_weight >= 0.90:
            reasons.append((
                85.0,
                f"CRITICAL MITRE TECHNIQUE: {primary.id} ({primary.sub_tactic}) "
                f"— tactic '{primary.tactic}' carries maximum threat weight "
                f"({max_weight:.2f}). {primary.description[:100]}..."
            ))
        elif max_weight >= 0.70:
            reasons.append((
                60.0,
                f"HIGH-WEIGHT MITRE TECHNIQUE: {primary.id} ({primary.sub_tactic}) "
                f"— weight {max_weight:.2f} in tactic '{primary.tactic}'."
            ))
        elif max_weight >= 0.50:
            reasons.append((
                30.0,
                f"MITRE technique {primary.id} ({primary.tactic}) — "
                f"weight {max_weight:.2f}."
            ))
        else:
            reasons.append((
                10.0,
                f"Low-weight MITRE technique {primary.id} ({primary.tactic}) — "
                f"weight {max_weight:.2f} (discovery/recon level)."
            ))

        return max_weight, reasons

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _sigmoid_normalize(self, raw: float) -> float:
        """
        Apply sigmoid function to map an arbitrary raw [0,1] score to [0,100].
        The sigmoid creates a natural S-curve where:
          - Very low raw scores  → compressed near 0
          - Mid-range scores     → stretched to differentiate
          - Very high raw scores → compressed near 100
        """
        k   = self.weights.sigmoid_k
        mid = self.weights.sigmoid_mid
        return 100.0 / (1.0 + math.exp(-k * (raw - mid)))

    def _compute_decay(self, timestamp: datetime, severity: str) -> float:
        """
        Exponential temporal decay: older events carry less risk.
        Uses severity-specific half-lives (critical events decay slowly).

        decay = exp(-elapsed_hours / half_life)
        Floored at decay_floor to prevent complete zeroing.
        """
        elapsed_h = self._elapsed_hours(timestamp)
        if elapsed_h <= 0:
            return 1.0
        half_life = self.weights.decay_half_lives.get(severity, 24.0)
        decay = math.exp(-elapsed_h / half_life)
        return max(decay, self.weights.decay_floor)

    @staticmethod
    def _elapsed_hours(timestamp: datetime) -> float:
        """Return hours elapsed since the given timestamp (UTC-aware)."""
        now = datetime.now(timezone.utc)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        elapsed = (now - timestamp).total_seconds() / 3600.0
        return max(elapsed, 0.0)

    def _compute_confidence(
        self,
        ctx:        EventContext,
        techniques: List[MitreTechnique],
        score:      int,
    ) -> float:
        """
        Estimate confidence in the score based on:
          - Whether the event type is recognized
          - Whether MITRE mapping exists
          - Whether frequency provides evidence
          - Whether a chain was detected
        """
        conf = 0.50  # baseline confidence

        if ctx.event.is_known_type:
            conf += 0.10
        if techniques:
            conf += 0.15
        if ctx.frequency >= 3:
            conf += 0.10
        if ctx.chain_is_attack:
            conf += 0.15
        if ctx.frequency_burst:
            conf += 0.10
        if score >= 70:
            conf = max(conf, 0.75)  # high scores earn minimum confidence floor

        return min(round(conf, 2), 1.0)

    @staticmethod
    def _threat_level(score: int) -> str:
        """Convert a 0–100 score to a categorical threat level."""
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 35:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _threat_level_from_raw(raw: float) -> str:
        """
        Estimate threat level from raw fused score (before sigmoid).
        Used to select the correct decay half-life.
        """
        if raw >= 0.75:   return "CRITICAL"
        if raw >= 0.55:   return "HIGH"
        if raw >= 0.30:   return "MEDIUM"
        return "LOW"

"""
anomaly_detector.py — AEGIS Anomaly Detection Engine (Placeholder for ML)
==========================================================================
Responsibility:
  Detect behavioral anomalies using statistical methods and ML placeholders.
  This module is designed for easy integration with external ML models.

Features:
  - Statistical anomaly detection (baseline deviation)
  - Behavioral pattern recognition
  - Time-series analysis
  - ML model integration points (marked with TODO)
  - Explainable anomaly scoring

Future ML Integration:
  - Isolation Forest for multivariate anomaly detection
  - LSTM autoencoders for sequence anomalies
  - One-class SVM for outlier detection
  - Clustering for behavioral grouping
"""

from __future__ import annotations

import json
import logging
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger("aegis.anomaly_detector")


# ── Enums ─────────────────────────────────────────────────────────────────────

class AnomalyType(Enum):
    """Classification of detected anomalies."""
    BEHAVIORAL_DEVIATION = "behavioral_deviation"      # Outside normal pattern
    FREQUENCY_SPIKE = "frequency_spike"               # More events than usual
    TIMING_ANOMALY = "timing_anomaly"                # Unusual time of day
    CORRELATION_ANOMALY = "correlation_anomaly"     # Unexpected event combination
    TEMPORAL_ANOMALY = "temporal_anomaly"            # Sudden score spike
    OUTLIER = "outlier"                             # Statistical outlier


# ── Models ────────────────────────────────────────────────────────────────────

@dataclass
class AnomalyScore:
    """Result of anomaly detection for a single event."""
    event_id:        str
    host:            str
    event_type:      str
    
    anomaly_score:   float           # 0.0 – 1.0 (0=normal, 1=highly anomalous)
    anomaly_type:    Optional[AnomalyType] = None
    is_anomalous:    bool = False    # True if score > threshold
    
    explanation:     List[str] = field(default_factory=list)
    timestamp:       datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Metadata for ML training
    features:        Dict[str, Any] = field(default_factory=dict)
    baseline_metrics: Dict[str, Any] = field(default_factory=dict)
    confidence:      float = 0.8
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id":          self.event_id,
            "host":              self.host,
            "event_type":        self.event_type,
            "anomaly_score":     round(self.anomaly_score, 3),
            "anomaly_type":      self.anomaly_type.value if self.anomaly_type else None,
            "is_anomalous":      self.is_anomalous,
            "explanation":       self.explanation,
            "timestamp":         self.timestamp.isoformat(),
            "confidence":        round(self.confidence, 3),
            "features":          self.features,
            "baseline_metrics":  self.baseline_metrics,
        }


@dataclass
class BehavioralBaseline:
    """
    Statistical baseline for normal behavior per host + event type.
    Used to detect deviations from normal patterns.
    """
    host:                   str
    event_type:            str
    
    # Event frequency
    avg_events_per_hour:   float = 1.0
    max_events_per_hour:   float = 5.0
    stddev_event_count:    float = 1.0
    
    # Time-of-day patterns (hour -> avg count)
    hourly_distribution:   Dict[int, float] = field(default_factory=dict)
    
    # User patterns (user -> count)
    user_frequency:        Dict[str, float] = field(default_factory=dict)
    
    # Process patterns (process -> count)
    process_frequency:     Dict[str, float] = field(default_factory=dict)
    
    # IP patterns (IP -> count)
    ip_frequency:          Dict[str, float] = field(default_factory=dict)
    
    # Last updated
    last_updated:          datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    samples:               int = 0  # Number of events in baseline
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "host":                  self.host,
            "event_type":            self.event_type,
            "avg_events_per_hour":   round(self.avg_events_per_hour, 3),
            "max_events_per_hour":   round(self.max_events_per_hour, 3),
            "stddev_event_count":    round(self.stddev_event_count, 3),
            "hourly_distribution":   {k: round(v, 2) for k, v in self.hourly_distribution.items()},
            "samples":               self.samples,
            "last_updated":          self.last_updated.isoformat(),
        }


# ── Anomaly Detector ──────────────────────────────────────────────────────────

class AnomalyDetector:
    """
    Statistical anomaly detection engine.
    Baseline-driven approach: detect deviations from learned normal behavior.
    """
    
    def __init__(
        self,
        anomaly_threshold: float = 0.7,
        enable_ml_placeholders: bool = True,
    ):
        """
        Initialize the anomaly detector.
        
        Args:
            anomaly_threshold: Score above which an event is flagged (0.0 – 1.0)
            enable_ml_placeholders: If True, include TODO comments for ML integration
        """
        self.threshold = anomaly_threshold
        self.enable_ml = enable_ml_placeholders
        
        # In-memory baselines per (host, event_type)
        self.baselines: Dict[str, BehavioralBaseline] = {}
        
        # Historical scores for trending
        self.score_history: List[AnomalyScore] = []
        
        logger.info(
            "AnomalyDetector initialized | threshold=%.2f ml_placeholders=%s",
            anomaly_threshold, enable_ml_placeholders
        )
    
    def detect(
        self,
        event_id: str,
        host: str,
        event_type: str,
        user: Optional[str] = None,
        process: Optional[str] = None,
        ip: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        risk_score: int = 0,
        frequency: int = 1,
    ) -> AnomalyScore:
        """
        Detect anomalies in a security event.
        
        Args:
            event_id: Unique event identifier
            host: Hostname
            event_type: Type of security event
            user: Username associated with event
            process: Process name
            ip: IP address
            timestamp: Event timestamp
            risk_score: Current risk score (0-100) for context
            frequency: Frequency of this event in recent window
        
        Returns:
            AnomalyScore with detection results
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)
        
        # Get or create baseline for this host + event type
        baseline_key = f"{host}:{event_type}"
        baseline = self.baselines.get(baseline_key)
        
        if baseline is None:
            baseline = BehavioralBaseline(host=host, event_type=event_type)
            self.baselines[baseline_key] = baseline
        
        # ── Compute anomaly signals ───────────────────────────────────────
        signals = []
        features = {}
        
        # Signal 1: Frequency deviation
        freq_score, freq_reason = self._score_frequency(
            frequency, baseline, risk_score
        )
        signals.append(freq_score)
        features["frequency_score"] = freq_score
        
        # Signal 2: Timing anomaly
        timing_score, timing_reason = self._score_timing(
            timestamp, event_type, baseline
        )
        signals.append(timing_score)
        features["timing_score"] = timing_score
        
        # Signal 3: User behavior
        user_score, user_reason = self._score_user_behavior(
            user, host, event_type, baseline
        )
        signals.append(user_score)
        features["user_score"] = user_score
        
        # Signal 4: Process reputation
        process_score, process_reason = self._score_process_behavior(
            process, host, event_type, baseline
        )
        signals.append(process_score)
        features["process_score"] = process_score
        
        # Signal 5: IP reputation
        ip_score, ip_reason = self._score_ip_behavior(
            ip, host, event_type, baseline
        )
        signals.append(ip_score)
        features["ip_score"] = ip_score
        
        # ── ML placeholder: ensemble scoring ───────────────────────────────
        if self.enable_ml:
            ml_score = self._ml_ensemble_score(features)  # TODO: integrate real ML
            signals.append(ml_score * 0.3)  # Weight ML contribution
        
        # ── Aggregate signals ─────────────────────────────────────────────
        if signals:
            anomaly_score = sum(signals) / len(signals)
        else:
            anomaly_score = 0.1  # Default low score if no signals
        
        # Normalize to 0.0 – 1.0
        anomaly_score = min(max(anomaly_score, 0.0), 1.0)
        is_anomalous = anomaly_score > self.threshold
        
        # ── Determine anomaly type ────────────────────────────────────────
        anomaly_type = None
        if freq_score > 0.7:
            anomaly_type = AnomalyType.FREQUENCY_SPIKE
        elif timing_score > 0.7:
            anomaly_type = AnomalyType.TIMING_ANOMALY
        elif user_score > 0.7:
            anomaly_type = AnomalyType.BEHAVIORAL_DEVIATION
        elif anomaly_score > self.threshold:
            anomaly_type = AnomalyType.OUTLIER
        
        # ── Build explanation ─────────────────────────────────────────────
        explanation = []
        if freq_score > 0.5:
            explanation.append(freq_reason)
        if timing_score > 0.5:
            explanation.append(timing_reason)
        if user_score > 0.5:
            explanation.append(user_reason)
        if process_score > 0.5:
            explanation.append(process_reason)
        if ip_score > 0.5:
            explanation.append(ip_reason)
        
        result = AnomalyScore(
            event_id=event_id,
            host=host,
            event_type=event_type,
            anomaly_score=anomaly_score,
            anomaly_type=anomaly_type,
            is_anomalous=is_anomalous,
            explanation=explanation,
            timestamp=timestamp,
            features=features,
            baseline_metrics=baseline.to_dict(),
        )
        
        self.score_history.append(result)
        
        log_level = logging.WARNING if is_anomalous else logging.DEBUG
        logger.log(
            log_level,
            "Anomaly detection | event=%s host=%s type=%s score=%.2f anomalous=%s",
            event_id, host, event_type, anomaly_score, is_anomalous
        )
        
        return result
    
    # ── Scoring Functions ─────────────────────────────────────────────────────
    
    def _score_frequency(
        self,
        current_frequency: int,
        baseline: BehavioralBaseline,
        risk_score: int,
    ) -> tuple[float, str]:
        """
        Score frequency of events.
        Higher frequency = higher anomaly score.
        """
        if baseline.stddev_event_count == 0:
            baseline.stddev_event_count = 1.0
        
        # Z-score: how many standard deviations from mean
        z_score = (
            (current_frequency - baseline.avg_events_per_hour) /
            baseline.stddev_event_count
        )
        
        # Map z-score to 0.0 – 1.0 anomaly score
        # Expect z-score in range [-2, 5] (rough estimates)
        anom_score = min(max((z_score + 2) / 7, 0.0), 1.0)
        
        # Increase score if risk is already high
        if risk_score >= 70:
            anom_score *= 1.2
        
        anom_score = min(anom_score, 1.0)
        
        reason = (
            f"Frequency anomaly: {current_frequency} events (baseline avg: "
            f"{baseline.avg_events_per_hour:.1f}, z-score: {z_score:.2f})"
        )
        
        return (anom_score, reason)
    
    def _score_timing(
        self,
        timestamp: datetime,
        event_type: str,
        baseline: BehavioralBaseline,
    ) -> tuple[float, str]:
        """
        Score timing of events (time-of-day pattern).
        Unusual times = higher anomaly score.
        """
        hour = timestamp.hour
        
        # Get expected frequency at this hour
        expected = baseline.hourly_distribution.get(hour, 1.0)
        
        if expected == 0:
            expected = baseline.avg_events_per_hour / 24
        
        # Event outside business hours (00:00-06:00, 18:00-23:59)?
        off_hours = hour < 6 or hour >= 18
        anom_score = 0.5 if off_hours else 0.2
        
        reason = f"Timing anomaly: event at {hour:02d}:00 ({'off-hours' if off_hours else 'business hours'})"
        
        return (anom_score, reason)
    
    def _score_user_behavior(
        self,
        user: Optional[str],
        host: str,
        event_type: str,
        baseline: BehavioralBaseline,
    ) -> tuple[float, str]:
        """
        Score user behavior anomalies.
        Unusual users = higher anomaly score.
        """
        if not user:
            return (0.0, "No user context available")
        
        user_count = baseline.user_frequency.get(user, 0)
        
        # Never seen this user before, or very rare?
        if user_count == 0:
            anom_score = 0.6
            reason = f"User behavior anomaly: new user '{user}' on {host} for {event_type}"
        elif user_count < 2:
            anom_score = 0.4
            reason = f"User behavior anomaly: rare user '{user}' ({user_count} events in baseline)"
        else:
            anom_score = 0.1
            reason = f"User behavior: expected user '{user}'"
        
        return (anom_score, reason)
    
    def _score_process_behavior(
        self,
        process: Optional[str],
        host: str,
        event_type: str,
        baseline: BehavioralBaseline,
    ) -> tuple[float, str]:
        """
        Score process reputation.
        Suspicious processes = higher anomaly score.
        """
        if not process:
            return (0.0, "No process context available")
        
        # TODO: Integrate real process reputation database
        # For now, use simple heuristics
        
        suspicious_processes = {
            "mimikatz.exe": 0.95,
            "psexec.exe": 0.80,
            "powershell.exe": 0.60,
            "cmd.exe": 0.50,
        }
        
        if process in suspicious_processes:
            anom_score = suspicious_processes[process]
            reason = f"Process anomaly: suspicious process '{process}'"
        else:
            anom_score = 0.1
            reason = f"Process behavior: normal process '{process}'"
        
        return (anom_score, reason)
    
    def _score_ip_behavior(
        self,
        ip: Optional[str],
        host: str,
        event_type: str,
        baseline: BehavioralBaseline,
    ) -> tuple[float, str]:
        """
        Score IP reputation.
        Blacklisted/suspicious IPs = higher anomaly score.
        """
        if not ip:
            return (0.0, "No IP context available")
        
        # TODO: Integrate real IP reputation database
        # For now, use simple heuristics
        
        # Known threat IPs (in a real system, query threat feed)
        known_threats = {
            "192.0.2.1": 0.9,      # Reserved for examples
            "198.51.100.1": 0.85,
        }
        
        if ip in known_threats:
            anom_score = known_threats[ip]
            reason = f"IP anomaly: threat IP '{ip}' detected"
        elif ip.startswith("192.168.") or ip.startswith("10."):
            anom_score = 0.1  # Internal IPs are normal
            reason = f"IP behavior: internal IP '{ip}'"
        else:
            anom_score = 0.2  # External IPs are slightly suspicious
            reason = f"IP behavior: external IP '{ip}'"
        
        return (anom_score, reason)
    
    def _ml_ensemble_score(self, features: Dict[str, Any]) -> float:
        """
        TODO: ML Model Integration Point
        
        This is where you would call an external ML model:
        - Isolation Forest
        - LSTM Autoencoder
        - One-class SVM
        - Custom ensemble
        
        For now, returns a placeholder score.
        """
        # Placeholder: simple averaging (no ML)
        scores = list(features.values())
        if scores:
            return sum(scores) / len(scores)
        return 0.0
    
    def update_baseline(
        self,
        host: str,
        event_type: str,
        frequency: int,
        user: Optional[str] = None,
        process: Optional[str] = None,
        ip: Optional[str] = None,
    ) -> None:
        """
        Update behavioral baseline after event observation.
        This is incremental learning.
        """
        key = f"{host}:{event_type}"
        baseline = self.baselines.get(key)
        
        if baseline is None:
            baseline = BehavioralBaseline(host=host, event_type=event_type)
            self.baselines[key] = baseline
        
        # Update frequency stats (simple exponential moving average)
        alpha = 0.1  # Smoothing factor
        baseline.avg_events_per_hour = (
            alpha * frequency + (1 - alpha) * baseline.avg_events_per_hour
        )
        baseline.max_events_per_hour = max(
            baseline.max_events_per_hour, frequency
        )
        
        # Update user/process/IP frequencies
        if user:
            baseline.user_frequency[user] = baseline.user_frequency.get(user, 0) + 1
        if process:
            baseline.process_frequency[process] = baseline.process_frequency.get(process, 0) + 1
        if ip:
            baseline.ip_frequency[ip] = baseline.ip_frequency.get(ip, 0) + 1
        
        baseline.samples += 1
        baseline.last_updated = datetime.now(timezone.utc)


# ── Factory ───────────────────────────────────────────────────────────────────

def create_anomaly_detector(threshold: float = 0.7) -> AnomalyDetector:
    """Factory for creating an AnomalyDetector."""
    return AnomalyDetector(anomaly_threshold=threshold, enable_ml_placeholders=True)

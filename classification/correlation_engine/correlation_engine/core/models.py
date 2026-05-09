"""
models.py — Shared data models for the correlation engine.

Contains common data structures used across multiple modules.
"""

from dataclasses import dataclass, field
from typing import List

from core.indicator_engine import Indicator


@dataclass
class CorrelationMatch:
    """A rule that fired for a specific (host, user) context."""

    rule_id:           str
    rule_name:         str
    host:              str
    user:              str
    category:          str
    base_score:        float
    mitre_techniques:  List[str]
    kill_chain_phase:  str
    recommended_action: str
    time_window:       int
    priority:          int
    matched_indicators: List[Indicator] = field(default_factory=list)

"""
correlation_engine.py — Rule-based indicator correlation engine.

Loads correlation_rules.json and evaluates each rule against the IndicatorStore.
Supports:
  - time window correlation
  - host-based grouping
  - user-based grouping
  - source-IP grouping
  - multi-event AND conditions
  - rule priority ordering

Returns a list of CorrelationMatch objects.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional

from .indicator_store import IndicatorStore, Indicator

logger = logging.getLogger(__name__)


@dataclass
class CorrelationMatch:
    """Represents a rule that fired against the indicator store."""
    rule_id:          str
    rule_name:        str
    priority:         int
    category:         str
    base_score:       float
    mitre_techniques: List[str]
    kill_chain_phase: str
    recommended_action: str
    matched_indicators: List[Indicator]
    host:             str
    user:             str
    source_ip:        str
    time_window:      int
    group_key:        str  # the value matched on (host/user/source_ip)

    def indicator_types(self) -> List[str]:
        return [i.indicator_type for i in self.matched_indicators]

    def to_dict(self) -> dict:
        return {
            "rule_id":            self.rule_id,
            "rule_name":          self.rule_name,
            "priority":           self.priority,
            "category":           self.category,
            "base_score":         self.base_score,
            "mitre_techniques":   self.mitre_techniques,
            "kill_chain_phase":   self.kill_chain_phase,
            "recommended_action": self.recommended_action,
            "matched_indicators": [i.to_dict() for i in self.matched_indicators],
            "host":               self.host,
            "user":               self.user,
            "source_ip":          self.source_ip,
            "time_window":        self.time_window,
            "group_key":          self.group_key,
        }


class CorrelationEngine:
    """
    Evaluates correlation rules against an IndicatorStore.

    Rules are loaded from correlation_rules.json; adding new rules
    requires no code changes.
    """

    def __init__(self, rules_path: str) -> None:
        self._rules: List[Dict[str, Any]] = []
        self._load_rules(rules_path)

    def _load_rules(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Correlation rules not found: {path}")
        with open(p, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
        # Only load enabled rules, sorted by priority (lower = higher priority)
        self._rules = sorted(
            [r for r in rules if r.get("enabled", True)],
            key=lambda r: r.get("priority", 99),
        )
        logger.info("Loaded %d correlation rules from %s", len(self._rules), path)

    # ── Public API ────────────────────────────────────────────────────────────

    def evaluate(self, store: IndicatorStore) -> List[CorrelationMatch]:
        """
        Evaluate all enabled rules against the store.

        Returns:
            List of CorrelationMatch objects for every rule that fired.
        """
        matches: List[CorrelationMatch] = []

        for rule in self._rules:
            rule_matches = self._evaluate_rule(rule, store)
            matches.extend(rule_matches)

        logger.info("Correlation engine: %d match(es) across %d rule(s)",
                    len(matches), len(self._rules))
        return matches

    # ── Rule evaluation ───────────────────────────────────────────────────────

    def _evaluate_rule(self, rule: dict, store: IndicatorStore) -> List[CorrelationMatch]:
        """
        Evaluate a single rule. Returns a list of CorrelationMatch (one per
        group_by entity that satisfies all conditions).
        """
        conditions   = rule.get("conditions", [])
        time_window  = rule.get("time_window", 600)
        group_by     = rule.get("group_by", "host")
        rule_id      = rule.get("rule_id", "UNKNOWN")

        if not conditions:
            return []

        # Determine grouping keys
        group_keys = self._get_group_keys(store, group_by)
        matches = []

        for key in group_keys:
            # Get all indicators for this group within the time window
            indicators = self._get_indicators_for_group(store, group_by, key, time_window)
            if not indicators:
                continue

            # Build a lookup: indicator_type → list of matching indicators
            type_map: Dict[str, List[Indicator]] = {}
            for ind in indicators:
                type_map.setdefault(ind.indicator_type, []).append(ind)

            # Check all conditions
            matched_inds: List[Indicator] = []
            all_satisfied = True
            for cond in conditions:
                req_type  = cond.get("indicator", "")
                min_count = cond.get("min_count", 1)
                available = type_map.get(req_type, [])
                if len(available) < min_count:
                    all_satisfied = False
                    break
                matched_inds.extend(available[:min_count])

            if not all_satisfied:
                continue

            # Build the match
            # Determine host/user/source_ip from the matched indicators
            hosts      = list({i.host for i in matched_inds})
            users      = list({i.user for i in matched_inds})
            source_ips = list({i.source_ip for i in matched_inds if i.source_ip})

            match = CorrelationMatch(
                rule_id           = rule_id,
                rule_name         = rule.get("name", ""),
                priority          = rule.get("priority", 99),
                category          = rule.get("category", "Unknown"),
                base_score        = float(rule.get("base_score", 50)),
                mitre_techniques  = rule.get("mitre_techniques", []),
                kill_chain_phase  = rule.get("kill_chain_phase", "Unknown"),
                recommended_action= rule.get("recommended_action", "Investigate"),
                matched_indicators= matched_inds,
                host              = hosts[0] if hosts else "unknown",
                user              = users[0] if users else "unknown",
                source_ip         = source_ips[0] if source_ips else "",
                time_window       = time_window,
                group_key         = key,
            )
            matches.append(match)

        return matches

    # ── Grouping helpers ──────────────────────────────────────────────────────

    def _get_group_keys(self, store: IndicatorStore, group_by: str) -> List[str]:
        if group_by == "host":
            return store.get_all_hosts()
        if group_by == "user":
            return store.get_all_users()
        if group_by == "source_ip":
            return store.get_all_source_ips()
        # Default: evaluate once with all indicators (no grouping)
        return ["__all__"]

    def _get_indicators_for_group(
        self, store: IndicatorStore, group_by: str, key: str, window: int
    ) -> List[Indicator]:
        if key == "__all__":
            return store.get_recent(window_seconds=window)
        if group_by == "host":
            return store.get_by_host(key, window_seconds=window)
        if group_by == "user":
            return store.get_by_user(key, window_seconds=window)
        if group_by == "source_ip":
            return store.get_by_source_ip(key, window_seconds=window)
        return store.get_recent(window_seconds=window)

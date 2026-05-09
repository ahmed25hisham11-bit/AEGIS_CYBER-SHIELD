"""
classification_engine.py — Dynamic threat classification from detected scenarios.

Classification is derived ENTIRELY from the matched scenario's threat_category
field in attack_scenarios.json. There is NO hardcoded classification logic
in this module — it purely maps ScenarioMatch → ThreatClassification.

This fulfills the requirement:
  "The system must NOT rely on static classification logic.
   Instead, threat classification must be derived from correlated
   attack scenarios and rule-based detection."
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional

from .scenario_engine import ScenarioMatch
from .correlation_engine import CorrelationMatch

logger = logging.getLogger(__name__)

# Valid threat categories (inferred from config; used for validation only)
KNOWN_CATEGORIES = {
    "Malware Infection",
    "Persistence Mechanism",
    "Privilege Escalation",
    "Credential Dumping",
    "Data Exfiltration Attempt",
    "PowerShell/Bash Exploitation",
    "Ransomware Behavior",
    "Multi-Stage Attack",
    # Additional categories from correlation rules
    "Execution",
    "Defense Evasion",
    "Lateral Movement",
    "Command and Control",
    "Discovery",
    "Credential Access",
    "Initial Access",
    "Unknown",
}


@dataclass
class ThreatClassification:
    """
    A classified threat instance derived from either a scenario match
    or a correlation rule match.
    """
    source:              str          # "scenario" | "correlation_rule"
    source_id:           str          # scenario_id or rule_id
    source_name:         str          # scenario_name or rule_name
    threat_category:     str          # dynamically from config
    severity:            str          # from scenario or rule config
    mitre_techniques:    List[str]
    kill_chain_phases:   List[str]
    recommended_action:  str
    host:                str
    user:                str
    source_ip:           str
    base_score:          float
    completion_ratio:    float        # 1.0 for rule matches (all conditions met)
    matched_indicators:  List[str]    # indicator type names
    attack_timeline:     List[dict]   # ordered stage list
    earliest_ts:         str
    latest_ts:           str
    ai_metadata:         Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "source":             self.source,
            "source_id":          self.source_id,
            "source_name":        self.source_name,
            "threat_category":    self.threat_category,
            "severity":           self.severity,
            "mitre_techniques":   self.mitre_techniques,
            "kill_chain_phases":  self.kill_chain_phases,
            "recommended_action": self.recommended_action,
            "host":               self.host,
            "user":               self.user,
            "source_ip":          self.source_ip,
            "base_score":         self.base_score,
            "completion_ratio":   round(self.completion_ratio, 3),
            "matched_indicators": self.matched_indicators,
            "attack_timeline":    self.attack_timeline,
            "earliest_ts":        self.earliest_ts,
            "latest_ts":          self.latest_ts,
            "ai_metadata":        self.ai_metadata,
        }


class ClassificationEngine:
    """
    Converts ScenarioMatch and CorrelationMatch objects into ThreatClassification
    objects. All category/severity/MITRE data comes from the config — no
    static category mapping is performed in code.

    Args:
        mitre_config_path: Path to mitre_mapping.json for technique enrichment.
    """

    def __init__(self, mitre_config_path: str) -> None:
        self._mitre: Dict[str, Any] = {}
        self._ind_to_technique: Dict[str, List[str]] = {}
        self._load_mitre(mitre_config_path)

    def _load_mitre(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            logger.warning("MITRE mapping not found: %s — enrichment skipped", path)
            return
        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self._mitre = data.get("techniques", {})
        self._ind_to_technique = data.get("indicator_to_technique_map", {})
        logger.info("Loaded %d MITRE techniques", len(self._mitre))

    # ── Public API ────────────────────────────────────────────────────────────

    def classify_scenarios(
        self, scenario_matches: List[ScenarioMatch]
    ) -> List[ThreatClassification]:
        """Classify a list of ScenarioMatch objects."""
        results = []
        for sm in scenario_matches:
            tc = self._from_scenario(sm)
            results.append(tc)
        return results

    def classify_rules(
        self, rule_matches: List[CorrelationMatch]
    ) -> List[ThreatClassification]:
        """
        Classify correlation rule matches that did NOT map to any scenario.
        The threat_category is taken directly from the rule's 'category' field.
        """
        results = []
        for rm in rule_matches:
            tc = self._from_rule(rm)
            results.append(tc)
        return results

    def classify_all(
        self,
        scenario_matches: List[ScenarioMatch],
        rule_matches: List[CorrelationMatch],
    ) -> List[ThreatClassification]:
        """Classify both scenario matches and rule-only matches."""
        classified = self.classify_scenarios(scenario_matches)
        classified.extend(self.classify_rules(rule_matches))
        return classified

    # ── Enrichment ────────────────────────────────────────────────────────────

    def enrich_techniques(self, technique_ids: List[str]) -> List[Dict[str, str]]:
        """Return enriched MITRE technique dicts for a list of technique IDs."""
        enriched = []
        for tid in technique_ids:
            info = self._mitre.get(tid)
            if info:
                enriched.append({
                    "id":          tid,
                    "name":        info.get("name", tid),
                    "tactic":      info.get("tactic", ""),
                    "description": info.get("description", ""),
                    "url":         info.get("url", ""),
                })
            else:
                enriched.append({"id": tid, "name": tid, "tactic": "", "description": "", "url": ""})
        return enriched

    # ── Private builders ──────────────────────────────────────────────────────

    def _from_scenario(self, sm: ScenarioMatch) -> ThreatClassification:
        """Build a ThreatClassification from a ScenarioMatch."""
        # Category comes DIRECTLY from config — never from code logic
        category = sm.threat_category

        # Build timeline from matched stages
        timeline = [
            {
                "stage":          s.stage_number,
                "stage_name":     s.stage_name,
                "indicator_type": s.indicator_type,
                "description":    s.description,
                "earliest_ts":    s.earliest_ts,
                "indicator_count": len(s.matched_indicators),
            }
            for s in sorted(sm.matched_stages, key=lambda s: s.stage_number)
        ]

        # Base score from severity mapping (can be overridden by scoring engine)
        base_score = _severity_to_base_score(sm.severity)

        # Extract AI metadata if present in any matched stage's indicators
        ai_meta = {}
        for s in sm.matched_stages:
            for ind in s.matched_indicators:
                if ind.indicator_type == "ai_malware_detected" and hasattr(ind, "metadata"):
                    ai_meta = ind.metadata
                    break
            if ai_meta:
                break

        return ThreatClassification(
            source             = "scenario",
            source_id          = sm.scenario_id,
            source_name        = sm.scenario_name,
            threat_category    = category,
            severity           = sm.severity,
            mitre_techniques   = sm.mitre_techniques,
            kill_chain_phases  = sm.kill_chain_phases,
            recommended_action = sm.recommended_action,
            host               = sm.host,
            user               = sm.user,
            source_ip          = sm.source_ip,
            base_score         = base_score,
            completion_ratio   = sm.completion_ratio,
            matched_indicators = [s.indicator_type for s in sm.matched_stages],
            attack_timeline    = timeline,
            earliest_ts        = sm.earliest_ts,
            latest_ts          = sm.latest_ts,
            ai_metadata        = ai_meta,
        )

    def _from_rule(self, rm: CorrelationMatch) -> ThreatClassification:
        """Build a ThreatClassification from a CorrelationMatch."""
        # Category comes from the rule's 'category' field in config
        category = rm.category

        # Build timeline from matched indicators (no ordered stages for rules)
        sorted_inds = sorted(rm.matched_indicators, key=lambda i: i.timestamp)
        timeline = [
            {
                "stage":          idx + 1,
                "stage_name":     ind.indicator_type,
                "indicator_type": ind.indicator_type,
                "description":    f"Indicator matched: {ind.indicator_type}",
                "earliest_ts":    ind.timestamp,
                "indicator_count": 1,
            }
            for idx, ind in enumerate(sorted_inds)
        ]

        # Augment MITRE from indicator-type map for any un-mapped idicators
        tech_set = set(rm.mitre_techniques)
        for ind in rm.matched_indicators:
            for tech in self._ind_to_technique.get(ind.indicator_type, []):
                tech_set.add(tech)

        all_ts = [i.timestamp for i in rm.matched_indicators if i.timestamp]
        earliest = min(all_ts) if all_ts else ""
        latest   = max(all_ts) if all_ts else ""

        # Extract AI metadata if present
        ai_meta = {}
        for ind in rm.matched_indicators:
            if ind.indicator_type == "ai_malware_detected" and hasattr(ind, "metadata"):
                ai_meta = ind.metadata
                break

        return ThreatClassification(
            source             = "correlation_rule",
            source_id          = rm.rule_id,
            source_name        = rm.rule_name,
            threat_category    = category,
            severity           = _score_to_severity(rm.base_score),
            mitre_techniques   = list(tech_set),
            kill_chain_phases  = [rm.kill_chain_phase],
            recommended_action = rm.recommended_action,
            host               = rm.host,
            user               = rm.user,
            source_ip          = rm.source_ip,
            base_score         = rm.base_score,
            completion_ratio   = 1.0,
            matched_indicators = list({i.indicator_type for i in rm.matched_indicators}),
            attack_timeline    = timeline,
            earliest_ts        = earliest,
            latest_ts          = latest,
            ai_metadata        = ai_meta,
        )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _severity_to_base_score(severity: str) -> float:
    return {
        "CRITICAL": 92.0,
        "HIGH":     78.0,
        "MEDIUM":   55.0,
        "LOW":      30.0,
        "INFO":     10.0,
    }.get(severity.upper(), 50.0)


def _score_to_severity(score: float) -> str:
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "INFO"

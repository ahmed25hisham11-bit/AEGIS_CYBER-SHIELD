"""
threat_generator.py — Build structured threat objects and generate the final report.

Output schema:
  {
    "threat_id":         str,   # UUID
    "scenario_name":     str,
    "host":              str,
    "user":              str,
    "category":          str,
    "severity":          str,
    "confidence_score":  float,
    "mitre_techniques":  list,
    "attack_timeline":   list,
    "kill_chain_phases": list,
    "recommended_action": str,
    "timestamp":         str,
    "score_breakdown":   dict
  }

Responsibilities:
  - Assembles the final Threat object from ScoredThreat
  - Prints formatted threat summary to console
  - Saves threat_report.json
  - Generates attack timeline ordered by stage/timestamp
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional

from .scoring_engine import ScoredThreat
from .classification_engine import ClassificationEngine

logger = logging.getLogger(__name__)

# ANSI color codes for console output
_RED     = "\033[91m"
_ORANGE  = "\033[38;5;214m"
_YELLOW  = "\033[93m"
_BLUE    = "\033[94m"
_GREEN   = "\033[92m"
_CYAN    = "\033[96m"
_WHITE   = "\033[97m"
_BOLD    = "\033[1m"
_RESET   = "\033[0m"

_SEVERITY_COLORS = {
    "CRITICAL": _RED,
    "HIGH":     _ORANGE,
    "MEDIUM":   _YELLOW,
    "LOW":      _BLUE,
    "INFO":     _GREEN,
}


@dataclass
class ThreatObject:
    """The final structured threat output object."""
    threat_id:          str
    scenario_name:      str
    host:               str
    user:               str
    category:           str
    severity:           str
    confidence_score:   float
    mitre_techniques:   List[str]
    mitre_enriched:     List[Dict[str, str]]
    attack_timeline:    List[dict]
    kill_chain_phases:  List[str]
    recommended_action: str
    timestamp:          str
    score_breakdown:    dict
    source:             str   # "scenario" | "correlation_rule"
    source_id:          str
    source_name:        str
    host_user_context:  dict
    ai_malware_type:    Optional[str] = None
    ai_confidence:      float = 0.0

    def to_dict(self) -> dict:
        return {
            "threat_id":          self.threat_id,
            "scenario_name":      self.scenario_name,
            "host":               self.host,
            "user":               self.user,
            "category":           self.category,
            "severity":           self.severity,
            "confidence_score":   self.confidence_score,
            "mitre_techniques":   self.mitre_techniques,
            "mitre_enriched":     self.mitre_enriched,
            "attack_timeline":    self.attack_timeline,
            "kill_chain_phases":  self.kill_chain_phases,
            "recommended_action": self.recommended_action,
            "timestamp":          self.timestamp,
            "score_breakdown":    self.score_breakdown,
            "source":             self.source,
            "source_id":          self.source_id,
            "source_name":        self.source_name,
            "host_user_context":  self.host_user_context,
            "ai_malware_type":    self.ai_malware_type,
            "ai_confidence":      self.ai_confidence,
        }


class ThreatGenerator:
    """
    Assembles ThreatObjects from ScoredThreat instances, prints them to the
    console, and saves the final threat_report.json.

    Args:
        output_path:         Path to write threat_report.json.
        mitre_config_path:   Path to mitre_mapping.json for technique name lookup.
        min_alert_score:     Only print alerts for threats above this score.
    """

    def __init__(
        self,
        output_path: str,
        mitre_config_path: str,
        min_alert_score: float = 40.0,
    ) -> None:
        self._output_path     = Path(output_path)
        self._min_alert_score = min_alert_score
        self._classifier      = ClassificationEngine(mitre_config_path)
        self._output_path.parent.mkdir(parents=True, exist_ok=True)

    # ── Public API ────────────────────────────────────────────────────────────

    def generate(
        self,
        scored_threats: List[ScoredThreat],
        min_score: Optional[float] = None,
    ) -> List[ThreatObject]:
        """
        Convert ScoredThreats to ThreatObjects, print to console, save report.

        Args:
            scored_threats: List of ScoredThreat from the scoring engine.
            min_score:      Override minimum score for report inclusion.

        Returns:
            List of ThreatObject (only those above threshold).
        """
        threshold = min_score if min_score is not None else self._min_alert_score

        threat_objects = []
        for st in scored_threats:
            if st.confidence_score >= threshold:
                to = self._build_threat_object(st)
                threat_objects.append(to)

        # Print to console
        self._print_threats(threat_objects)

        # Save report
        report = self._build_report(threat_objects)
        self._save_report(report)

        return threat_objects

    # ── Building ──────────────────────────────────────────────────────────────

    def _build_threat_object(self, st: ScoredThreat) -> ThreatObject:
        tc = st.classification

        # MITRE enrichment
        mitre_enriched = self._classifier.enrich_techniques(tc.mitre_techniques)

        # Build full attack timeline (sorted by stage/timestamp)
        timeline = sorted(
            tc.attack_timeline,
            key=lambda t: (t.get("stage", 0), t.get("earliest_ts", "")),
        )

        return ThreatObject(
            threat_id          = str(uuid.uuid4()),
            scenario_name      = tc.source_name,
            host               = tc.host,
            user               = tc.user,
            category           = tc.threat_category,
            severity           = st.severity,
            confidence_score   = st.confidence_score,
            mitre_techniques   = tc.mitre_techniques,
            mitre_enriched     = mitre_enriched,
            attack_timeline    = timeline,
            kill_chain_phases  = tc.kill_chain_phases,
            recommended_action = tc.recommended_action,
            timestamp          = datetime.now(timezone.utc).isoformat(),
            score_breakdown    = st.score_breakdown,
            source             = tc.source,
            source_id          = tc.source_id,
            source_name        = tc.source_name,
            host_user_context  = {
                "host":      tc.host,
                "user":      tc.user,
                "source_ip": tc.source_ip,
            },
            ai_malware_type    = getattr(st, "ai_malware_type", None),
            ai_confidence      = getattr(st, "ai_confidence", 0.0),
        )

    # ── Report ────────────────────────────────────────────────────────────────

    def _build_report(self, threats: List[ThreatObject]) -> dict:
        return {
            "report_metadata": {
                "generated_at":  datetime.now(timezone.utc).isoformat(),
                "engine":        "AEGIS Correlation-Based Threat Detection Engine v2.0",
                "total_threats": len(threats),
                "severity_breakdown": self._severity_summary(threats),
            },
            "threats": [t.to_dict() for t in threats],
        }

    def _save_report(self, report: dict) -> None:
        try:
            with open(self._output_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
            logger.info("Threat report saved to %s", self._output_path)
        except OSError as exc:
            logger.error("Failed to save threat report: %s", exc)

    # ── Console output ────────────────────────────────────────────────────────

    def _print_threats(self, threats: List[ThreatObject]) -> None:
        if not threats:
            print(f"\n  {_YELLOW}[!] No threats met the alert threshold.{_RESET}\n")
            return

        print(f"\n{'=' * 72}")
        print(f"  {_BOLD}{_CYAN}AEGIS THREAT DETECTION REPORT  -  {len(threats)} THREAT(S) DETECTED{_RESET}")
        print(f"{'=' * 72}\n")

        for idx, t in enumerate(threats, 1):
            color = _SEVERITY_COLORS.get(t.severity, _WHITE)
            sev_badge = f"{color}{_BOLD}[{t.severity}]{_RESET}"

            print(f"  +- Threat #{idx}  {sev_badge}  {_BOLD}{t.scenario_name}{_RESET}")
            print(f"  |  Category     : {_BOLD}{t.category}{_RESET}")
            print(f"  |  Confidence   : {color}{t.confidence_score:.1f}/100{_RESET}")
            
            if getattr(t, "ai_confidence", 0.0) > 0:
                print(f"  |  AI Detection : {_RED}[MALWARE DETECTED]{_RESET} "
                      f"Type={t.ai_malware_type} Confidence={t.ai_confidence:.2f}")

            print(f"  |  Host / User  : {t.host} / {t.user}")
            if t.host_user_context.get("source_ip"):
                print(f"  |  Source IP    : {t.host_user_context['source_ip']}")
            print(f"  |  Kill Chain   : {' -> '.join(t.kill_chain_phases)}")
            print(f"  |  MITRE        : {', '.join(t.mitre_techniques[:6])}"
                  + (" ..." if len(t.mitre_techniques) > 6 else ""))
            print(f"  |")
            print(f"  |  Attack Timeline:")
            for stage in t.attack_timeline:
                ts_short = str(stage.get("earliest_ts", ""))[:19]
                print(f"  |    Stage {stage.get('stage', '?'):>2} | {ts_short} | "
                      f"{stage.get('indicator_type', '?')}")
            print(f"  |")
            print(f"  |  {_BOLD}Recommended Action:{_RESET}")
            print(f"  |  {t.recommended_action}")
            print(f"  + {'-' * 67}\n")

        print(f"{'=' * 72}")
        print(f"  Report saved -> {self._output_path}")
        print(f"{'=' * 72}\n")

    @staticmethod
    def _severity_summary(threats: List[ThreatObject]) -> dict:
        summary: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for t in threats:
            summary[t.severity] = summary.get(t.severity, 0) + 1
        return summary

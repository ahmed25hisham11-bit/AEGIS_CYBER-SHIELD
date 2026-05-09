"""
alert_reporter.py — Generates final threat reports and console alerts.

This module represents the final "Alert / Report" step in the pipeline.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from core.scoring_engine import ScoredThreat

logger = logging.getLogger(__name__)

class AlertReporter:
    """Formats and persists fully scored threats to JSON and stdout."""
    
    _SEVERITY_COLORS = {
        "CRITICAL": "\033[91m",   # bright red
        "HIGH":     "\033[33m",   # yellow
        "MEDIUM":   "\033[93m",   # bright yellow
        "LOW":      "\033[94m",   # blue
        "INFO":     "\033[92m",   # green
    }
    _RESET = "\033[0m"

    def __init__(self, output_path: str = "output/threat_report.json"):
        self._out_path = output_path

    def report(self, threats: List[ScoredThreat]) -> List[dict]:
        """Convert ScoredThreats to dicts, print, and save."""
        report_dicts = []
        
        for st in threats:
            threat_dict = {
                "threat_id":          st.threat_id,
                "host":               st.host,
                "user":               st.user,
                "category":           st.category,
                "severity":           st.severity,
                "confidence_score":   st.confidence_score,
                "mitre_techniques":   st.mitre_techniques,
                "attacker_profile":   st.attacker_profile,
                "timeline":           st.timeline,
                "correlated_events":  st.correlated_events,
                "ai_malware_type":    getattr(st, "ai_malware_type", None),
                "ai_confidence":      getattr(st, "ai_confidence", None),
                "kill_chain_phase":   st.kill_chain_phase,
                "recommended_action": st.recommended_action,
                "timestamp":          datetime.now(timezone.utc).isoformat(),
                "_rule_id":           st.rule_id,
                "_rule_name":         st.rule_name,
                "_priority":          st.priority,
            }
            report_dicts.append(threat_dict)
            self._print_threat(threat_dict)

        self._save(report_dicts)
        return report_dicts

    def _print_threat(self, threat: dict) -> None:
        """Pretty-print a threat to stdout with ANSI colour coding."""
        sev   = threat["severity"]
        color = self._SEVERITY_COLORS.get(sev, "")
        reset = self._RESET

        sep  = "-" * 68
        print(f"\n{color}{sep}{reset}")
        print(f"{color}  [!] THREAT DETECTED  [{sev}]  --  Rule: {threat['_rule_name']}{reset}")
        print(f"{color}{sep}{reset}")
        print(f"  Threat ID   : {threat['threat_id']}")
        print(f"  Pivot Entity: {threat['attacker_profile']['primary_ip']}")
        print(f"  Target(s)   : {', '.join(threat['attacker_profile']['targeted_hosts'])}")
        print(f"  User(s)     : {', '.join(threat['attacker_profile']['involved_users'])}")
        print(f"  Category    : {threat['category']}")
        print(f"  Kill Chain  : {threat['kill_chain_phase']}")
        print(f"  Score       : {threat['confidence_score']:.1f} / 100")
        if threat.get('ai_malware_type'):
            print(f"  AI Inference: {threat['ai_malware_type'].upper()} ({threat['ai_confidence']:.1f} conf)")
        print(f"  MITRE       : {', '.join(t['technique_id'] for t in threat['mitre_techniques'])}")
        
        print(f"\n  {color}ATTACK TIMELINE:{reset}")
        for entry in threat["timeline"]:
            ts_short = entry["timestamp"].split("T")[-1].replace("Z", "")
            print(f"    {ts_short} | {entry['event'] + ' ':.<25} {entry['summary']}")

        print(f"\n  Action      : {threat['recommended_action']}")
        print(f"  Timestamp   : {threat['timestamp']}")
        print(f"{color}{sep}{reset}")

    def _save(self, threats: List[dict]) -> None:
        """Write threat list to JSON output file."""
        out_path = Path(self._out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(threats, fh, indent=2, default=str)
        logger.info("Threat report saved to %s (%d threats)", out_path, len(threats))

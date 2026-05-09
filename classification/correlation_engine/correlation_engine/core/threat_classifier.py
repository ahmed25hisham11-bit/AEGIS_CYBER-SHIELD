"""
threat_classifier.py — Enriches CorrelationMatches with MITRE tactics and attacker profiles.

This module represents the "Threat Classification" step in the pipeline.
"""

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from dataclasses import dataclass

from core.models import CorrelationMatch

logger = logging.getLogger(__name__)

# MITRE UUID namespace — deterministic per-technique IDs
_MITRE_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


@dataclass
class ClassifiedThreat:
    """A threat that has been classified and enriched, ready for scoring."""
    threat_id:          str
    host:               str
    user:               str
    category:           str
    base_score:         float
    mitre_techniques:   List[dict]
    attacker_profile:   dict
    timeline:           List[dict]
    correlated_events:  List[dict]
    kill_chain_phase:   str
    recommended_action: str
    rule_id:            str
    rule_name:          str
    priority:           int
    matched_indicators: list  # Keep indicators for scoring engine
    ai_malware_type:    str = None
    ai_confidence:      float = None

class ThreatClassifier:
    """
    Enriches CorrelationMatch objects with specific classification details 
    (MITRE, Attacker Profiles) into ClassifiedThreat objects.
    """

    def __init__(self, mitre_config_path: str):
        self._mitre: dict = {}
        self._load_mitre(mitre_config_path)

    def _load_mitre(self, path: str) -> None:
        """Load MITRE config with validation and error handling."""
        m_path = Path(path)
        if not m_path.exists():
            logger.warning("MITRE config not found at %s - technique enrichment disabled", path)
            return
        try:
            with open(m_path, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse MITRE config: {e}")
            return
        except Exception as e:
            logger.error(f"Error reading MITRE config: {e}")
            return
            
        self._mitre = cfg.get("techniques", {})
        logger.info("MITRE catalog loaded: %d techniques", len(self._mitre))
        
        # Validate MITRE data
        if not self._mitre:
            logger.warning("MITRE techniques dictionary is empty")

    def classify(self, matches: List[CorrelationMatch]) -> List[ClassifiedThreat]:
        """Convert correlation matches into enriched ClassifiedThreat objects."""
        classified = []
        for match in matches:
            mitre_details = self._enrich_mitre(match.mitre_techniques)

            threat = ClassifiedThreat(
                threat_id=self._make_threat_id(match),
                host=match.host,
                user=match.user,
                category=match.category,
                base_score=match.base_score,
                mitre_techniques=mitre_details,
                attacker_profile=self._build_attacker_profile(match),
                timeline=self._build_timeline(match),
                correlated_events=self._build_correlated_events(match),
                kill_chain_phase=match.kill_chain_phase,
                recommended_action=match.recommended_action,
                rule_id=match.rule_id,
                rule_name=match.rule_name,
                priority=match.priority,
                matched_indicators=match.matched_indicators,
            )
            
            # Extract AI details if present
            for ind in match.matched_indicators:
                if ind.indicator_type == "ai_malware_detected":
                    threat.ai_malware_type = ind.metadata.get("malware_type")
                    threat.ai_confidence = ind.metadata.get("confidence")
                    break
                    
            classified.append(threat)
        return classified

    def _build_attacker_profile(self, match: CorrelationMatch) -> dict:
        """Aggregate info about the likely threat actor."""
        ips   = {ind.source_ip for ind in match.matched_indicators if ind.source_ip and ind.source_ip != "unknown"}
        users = {ind.user for ind in match.matched_indicators if ind.user and ind.user != "unknown"}
        hosts = {ind.host for ind in match.matched_indicators if ind.host and ind.host != "unknown"}
        
        return {
            "primary_ip":    list(ips)[0] if ips else "unknown",
            "involved_ips":  list(ips),
            "involved_users": list(users),
            "targeted_hosts": list(hosts),
            "indicator_diversity": len({ind.indicator_type for ind in match.matched_indicators})
        }

    def _build_timeline(self, match: CorrelationMatch) -> List[dict]:
        """Format a chronological timeline of events."""
        timeline = []
        sorted_inds = sorted(match.matched_indicators, key=lambda i: i.timestamp)
        
        for ind in sorted_inds:
            timeline.append({
                "timestamp": ind.timestamp,
                "event":     ind.indicator_type,
                "host":      ind.host,
                "user":      ind.user,
                "src_ip":    ind.source_ip,
                "summary":   ind.metadata.get("reason") or ind.metadata.get("evidence") or "Behavioral signal detected"
            })
        return timeline

    def _enrich_mitre(self, technique_ids: List[str]) -> List[dict]:
        """Attach full MITRE details to each technique ID with enhanced mapping."""
        enriched = []
        for tid in technique_ids:
            detail = self._mitre.get(tid, {})
            
            # Enhanced MITRE mapping
            enriched_entry = {
                "technique_id":  tid,
                "name":          detail.get("name", tid),
                "tactic":        detail.get("tactic", "Unknown"),
                "description":   detail.get("description", ""),
                "url":           detail.get("url", f"https://attack.mitre.org/techniques/{tid}"),
            }
            
            # Add sub-technique info if available
            if "." in tid:
                parent_id = tid.split(".")[0]
                parent_detail = self._mitre.get(parent_id, {})
                enriched_entry["parent_technique"] = {
                    "id": parent_id,
                    "name": parent_detail.get("name", parent_id),
                }
                
            enriched.append(enriched_entry)
            
        return enriched

    def _build_correlated_events(self, match: CorrelationMatch) -> List[dict]:
        """Build a summary list of the indicators that triggered this rule."""
        events = []
        for ind in match.matched_indicators:
            events.append({
                "indicator_id":   ind.indicator_id,
                "indicator_type": ind.indicator_type,
                "host":           ind.host,
                "user":           ind.user,
                "source_ip":      ind.source_ip,
                "dest_ip":        ind.dest_ip,
                "timestamp":      ind.timestamp,
                "metadata":       ind.metadata,
            })
        return events

    def _make_threat_id(self, match: CorrelationMatch) -> str:
        """Generate a deterministic UUID-like threat ID from rule + host + user."""
        seed = f"{match.rule_id}|{match.host}|{match.user}"
        return str(uuid.uuid5(_MITRE_NS, seed))

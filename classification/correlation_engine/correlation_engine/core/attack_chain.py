"""
attack_chain.py — Attack chain detection and timeline building.

Detects multi-stage attacks and builds comprehensive attack timelines
following the MITRE ATT&CK framework phases.
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from core.indicator_engine import Indicator
from core.models import CorrelationMatch

logger = logging.getLogger(__name__)


# MITRE ATT&CK Kill Chain Phases
KILL_CHAIN_PHASES = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


@dataclass
class AttackPhase:
    """A phase in an attack chain."""
    phase_name: str
    indicators: List[Indicator] = field(default_factory=list)
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    techniques: List[str] = field(default_factory=list)
    confidence: float = 0.0


@dataclass
class AttackChain:
    """A detected attack chain."""
    chain_id: str
    phases: List[AttackPhase] = field(default_factory=list)
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    affected_hosts: Set[str] = field(default_factory=set)
    affected_users: Set[str] = field(default_factory=set)
    source_ips: Set[str] = field(default_factory=set)
    total_score: float = 0.0
    confidence: float = 0.0


class AttackChainDetector:
    """
    Detects attack chains by correlating indicators across kill chain phases.
    
    Builds timelines showing:
    - Initial Access → Execution → Persistence → ...
    - Lateral Movement patterns
    - Multi-stage exfiltration
    """
    
    def __init__(self):
        self.chains: Dict[str, AttackChain] = {}
        self._phase_mapping: Dict[str, str] = self._build_phase_mapping()
        
    def _build_phase_mapping(self) -> Dict[str, str]:
        """Map indicator types to kill chain phases."""
        return {
            # Reconnaissance
            "port_scan": "Reconnaissance",
            "account_enumeration": "Reconnaissance",
            
            # Initial Access
            "failed_login": "Initial Access",
            "successful_login": "Initial Access",
            "suspicious_browser_search": "Initial Access",
            "suspicious_file_download_url": "Initial Access",
            
            # Execution
            "suspicious_process_execution": "Execution",
            "powershell_execution": "Execution",
            "encoded_command": "Execution",
            
            # Persistence
            "scheduled_task_creation": "Persistence",
            "startup_registry_modification": "Persistence",
            
            # Privilege Escalation
            "privilege_escalation_attempt": "Privilege Escalation",
            "admin_account_activity": "Privilege Escalation",
            
            # Defense Evasion
            "log_clearing": "Defense Evasion",
            
            # Credential Access
            "failed_login": "Credential Access",  # Can be both
            
            # Discovery
            "account_enumeration": "Discovery",
            
            # Lateral Movement
            "smb_connection": "Lateral Movement",
            "rdp_connection": "Lateral Movement",
            "new_host_access": "Lateral Movement",
            
            # Command and Control
            "periodic_outbound_connection": "Command and Control",
            "external_connection": "Command and Control",
            
            # Exfiltration
            "large_outbound_transfer": "Exfiltration",
            "rare_domain": "Exfiltration",
        }
        
    def detect_chains(
        self,
        matches: List[CorrelationMatch],
        indicators: List[Indicator],
    ) -> List[AttackChain]:
        """
        Detect attack chains from matches and indicators.
        
        Args:
            matches: List of correlation matches
            indicators: All available indicators
            
        Returns:
            List of detected attack chains
        """
        chains = []
        
        # Group matches by entity (host/user/IP)
        entity_matches: Dict[str, List[CorrelationMatch]] = defaultdict(list)
        for match in matches:
            entity_key = f"{match.host}|{match.user}"
            entity_matches[entity_key].append(match)
            
        # Build chains for each entity
        for entity_key, entity_match_list in entity_matches.items():
            chain = self._build_chain_for_entity(entity_key, entity_match_list, indicators)
            if chain and len(chain.phases) >= 2:  # At least 2 phases
                chains.append(chain)
                
        # Merge related chains (e.g., same source IP)
        merged_chains = self._merge_related_chains(chains)
        
        return merged_chains
        
    def _build_chain_for_entity(
        self,
        entity_key: str,
        matches: List[CorrelationMatch],
        all_indicators: List[Indicator],
    ) -> Optional[AttackChain]:
        """Build an attack chain for a specific entity."""
        # Collect all indicators from matches
        all_match_indicators: List[Indicator] = []
        for match in matches:
            all_match_indicators.extend(match.matched_indicators)
            
        if not all_match_indicators:
            return None
            
        # Sort by timestamp
        all_match_indicators.sort(key=lambda i: i.timestamp)
        
        # Group indicators by phase
        phase_indicators: Dict[str, List[Indicator]] = defaultdict(list)
        for ind in all_match_indicators:
            phase = self._phase_mapping.get(ind.indicator_type, "Unknown")
            phase_indicators[phase].append(ind)
            
        # Build phases
        phases: List[AttackPhase] = []
        for phase_name in KILL_CHAIN_PHASES:
            if phase_name in phase_indicators:
                phase_inds = phase_indicators[phase_name]
                phase_inds.sort(key=lambda i: i.timestamp)
                
                phase = AttackPhase(
                    phase_name=phase_name,
                    indicators=phase_inds,
                    start_time=phase_inds[0].timestamp,
                    end_time=phase_inds[-1].timestamp,
                    techniques=list(set(
                        match.mitre_techniques
                        for match in matches
                        if any(ind in match.matched_indicators for ind in phase_inds)
                    )),
                    confidence=self._calculate_phase_confidence(phase_inds),
                )
                phases.append(phase)
                
        if not phases:
            return None
            
        # Extract entities
        hosts = {ind.host for ind in all_match_indicators if ind.host != "unknown"}
        users = {ind.user for ind in all_match_indicators if ind.user != "unknown"}
        ips = {ind.source_ip for ind in all_match_indicators if ind.source_ip and ind.source_ip != "unknown"}
        
        # Calculate scores
        total_score = sum(match.base_score for match in matches)
        confidence = self._calculate_chain_confidence(phases)
        
        chain = AttackChain(
            chain_id=f"chain_{entity_key}_{phases[0].start_time}",
            phases=phases,
            start_time=phases[0].start_time,
            end_time=phases[-1].end_time,
            affected_hosts=hosts,
            affected_users=users,
            source_ips=ips,
            total_score=total_score,
            confidence=confidence,
        )
        
        return chain
        
    def _merge_related_chains(self, chains: List[AttackChain]) -> List[AttackChain]:
        """Merge chains that are related (e.g., same source IP)."""
        if len(chains) <= 1:
            return chains
            
        merged: List[AttackChain] = []
        used: Set[str] = set()
        
        for chain in chains:
            if chain.chain_id in used:
                continue
                
            # Find related chains
            related = [chain]
            for other in chains:
                if other.chain_id == chain.chain_id or other.chain_id in used:
                    continue
                    
                # Check if related (shared IP, host, or user)
                if (chain.source_ips & other.source_ips) or \
                   (chain.affected_hosts & other.affected_hosts) or \
                   (chain.affected_users & other.affected_users):
                    related.append(other)
                    used.add(other.chain_id)
                    
            # Merge related chains
            if len(related) > 1:
                merged_chain = self._merge_chains(related)
                merged.append(merged_chain)
            else:
                merged.append(chain)
                
            used.add(chain.chain_id)
            
        return merged
        
    def _merge_chains(self, chains: List[AttackChain]) -> AttackChain:
        """Merge multiple chains into one."""
        # Combine all phases
        all_phases: Dict[str, AttackPhase] = {}
        for chain in chains:
            for phase in chain.phases:
                if phase.phase_name not in all_phases:
                    all_phases[phase.phase_name] = AttackPhase(
                        phase_name=phase.phase_name,
                        indicators=[],
                        techniques=[],
                    )
                all_phases[phase.phase_name].indicators.extend(phase.indicators)
                all_phases[phase.phase_name].techniques.extend(phase.techniques)
                
        # Sort phases by earliest indicator
        sorted_phases = []
        for phase_name in KILL_CHAIN_PHASES:
            if phase_name in all_phases:
                phase = all_phases[phase_name]
                phase.indicators.sort(key=lambda i: i.timestamp)
                phase.techniques = list(set(phase.techniques))
                phase.start_time = phase.indicators[0].timestamp
                phase.end_time = phase.indicators[-1].timestamp
                phase.confidence = self._calculate_phase_confidence(phase.indicators)
                sorted_phases.append(phase)
                
        # Combine entities
        all_hosts = set()
        all_users = set()
        all_ips = set()
        for chain in chains:
            all_hosts.update(chain.affected_hosts)
            all_users.update(chain.affected_users)
            all_ips.update(chain.source_ips)
            
        total_score = sum(chain.total_score for chain in chains)
        confidence = max(chain.confidence for chain in chains)
        
        return AttackChain(
            chain_id=f"merged_{chains[0].chain_id}",
            phases=sorted_phases,
            start_time=sorted_phases[0].start_time if sorted_phases else None,
            end_time=sorted_phases[-1].end_time if sorted_phases else None,
            affected_hosts=all_hosts,
            affected_users=all_users,
            source_ips=all_ips,
            total_score=total_score,
            confidence=confidence,
        )
        
    def _calculate_phase_confidence(self, indicators: List[Indicator]) -> float:
        """Calculate confidence for a phase based on indicator count."""
        if not indicators:
            return 0.0
        # More indicators = higher confidence (capped at 1.0)
        return min(len(indicators) / 10.0, 1.0)
        
    def _calculate_chain_confidence(self, phases: List[AttackPhase]) -> float:
        """Calculate overall chain confidence."""
        if not phases:
            return 0.0
        # Average phase confidence, weighted by phase count
        avg_confidence = sum(p.confidence for p in phases) / len(phases)
        # Bonus for longer chains
        length_bonus = min(len(phases) / 10.0, 0.3)
        return min(avg_confidence + length_bonus, 1.0)
        
    def build_timeline(self, chain: AttackChain) -> List[Dict]:
        """Build a detailed timeline from an attack chain."""
        timeline = []
        
        for phase in chain.phases:
            for ind in phase.indicators:
                timeline.append({
                    "timestamp": ind.timestamp,
                    "phase": phase.phase_name,
                    "indicator_type": ind.indicator_type,
                    "host": ind.host,
                    "user": ind.user,
                    "source_ip": ind.source_ip,
                    "metadata": ind.metadata,
                })
                
        # Sort by timestamp
        timeline.sort(key=lambda x: x["timestamp"])
        return timeline

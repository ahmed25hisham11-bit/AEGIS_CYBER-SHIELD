"""
correlation_engine.py — AEGIS Event Correlation Engine
========================================================
Responsibility:
  Detect multi-event attack patterns through cross-event correlation.
  Track relationships between events across multiple dimensions:
  - Same IP address (lateral movement)
  - Same host (multi-stage on single target)
  - Same user (credential reuse)
  - Same time window (coordinated attack)
  - MITRE ATT&CK technique chaining (attack progression)

Features:
  - Sliding window event correlation (configurable window)
  - Multi-dimensional relationship tracking (IP, host, user, time)
  - Attack chain detection (technique → technique → technique)
  - Correlation score (0.0–1.0, higher = more correlated)
  - APT campaign detection (cluster related incidents)
  - Event graph generation (for visualization)

Output:
  CorrelationResult — correlation score, relationships, chain patterns
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("aegis.correlation_engine")


# ── Models ────────────────────────────────────────────────────────────────────

@dataclass
class EventRelationship:
    """
    Relationship between two events (correlation link).
    """
    event_id_1: str
    event_id_2: str
    
    # Relationship dimensions
    same_ip: bool = False
    same_host: bool = False
    same_user: bool = False
    same_time_window: bool = False
    technique_chain: bool = False  # Sequential technique
    
    # Relationship strength
    correlation_weight: float = 0.0  # 0.0–1.0
    
    # Metadata
    time_delta_seconds: float = 0.0
    relationship_type: str = ""  # "lateral_movement", "multi_stage", "credential_reuse", etc.

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id_1": self.event_id_1,
            "event_id_2": self.event_id_2,
            "same_ip": self.same_ip,
            "same_host": self.same_host,
            "same_user": self.same_user,
            "same_time_window": self.same_time_window,
            "technique_chain": self.technique_chain,
            "correlation_weight": round(self.correlation_weight, 3),
            "time_delta_seconds": self.time_delta_seconds,
            "relationship_type": self.relationship_type,
        }


@dataclass
class CorrelationResult:
    """
    Result of correlation analysis for a single event.
    """
    event_id: str
    host: str
    
    # Correlation metrics
    correlation_score: float  # 0.0–1.0 (how correlated to other events)
    is_correlated: bool       # True if correlation_score > threshold
    
    # Relationships detected
    related_events: List[EventRelationship] = field(default_factory=list)
    
    # Attack chain information
    attack_chain: Optional[List[str]] = None  # Ordered list of techniques
    chain_confidence: float = 0.0             # How confident we are in the chain
    
    # Dimensions of correlation
    ips_involved: Set[str] = field(default_factory=set)
    hosts_involved: Set[str] = field(default_factory=set)
    users_involved: Set[str] = field(default_factory=set)
    techniques_involved: Set[str] = field(default_factory=set)
    
    # APT campaign indicators
    campaign_id: Optional[str] = None  # If part of detected campaign
    campaign_confidence: float = 0.0
    
    # Explanation
    explanation: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "host": self.host,
            "correlation_score": round(self.correlation_score, 3),
            "is_correlated": self.is_correlated,
            "related_events": [r.to_dict() for r in self.related_events],
            "attack_chain": self.attack_chain,
            "chain_confidence": round(self.chain_confidence, 3),
            "ips_involved": list(self.ips_involved),
            "hosts_involved": list(self.hosts_involved),
            "users_involved": list(self.users_involved),
            "techniques_involved": list(self.techniques_involved),
            "campaign_id": self.campaign_id,
            "campaign_confidence": round(self.campaign_confidence, 3),
            "explanation": self.explanation,
        }


# ── Correlation Engine ────────────────────────────────────────────────────────

class CorrelationEngine:
    """
    Multi-dimensional event correlation engine.
    
    Detects:
    - Lateral movement (same IP across hosts)
    - Multi-stage attacks (same host, time window)
    - Credential reuse (same user across hosts)
    - Attack chains (technique progression)
    - APT campaigns (clustering related incidents)
    
    Usage:
        engine = CorrelationEngine()
        result = engine.correlate(event, recent_events)
    """
    
    def __init__(
        self,
        time_window_seconds: int = 3600,        # 1 hour window
        correlation_threshold: float = 0.5,     # Correlation score threshold
        chain_threshold: float = 0.7,           # Technique chain confidence
        memory_size: int = 1000,                # Max events to remember
    ):
        """
        Initialize correlation engine.
        
        Args:
            time_window_seconds: Time window for correlation (seconds)
            correlation_threshold: Score required to trigger correlation
            chain_threshold: Confidence required for chain detection
            memory_size: Maximum events to track
        """
        self.time_window = timedelta(seconds=time_window_seconds)
        self.threshold = correlation_threshold
        self.chain_threshold = chain_threshold
        self.memory_size = memory_size
        
        # Event history (FIFO queue)
        self.event_history: deque = deque(maxlen=memory_size)
        
        # Index for faster lookups
        self.by_ip: Dict[str, deque] = defaultdict(deque)
        self.by_host: Dict[str, deque] = defaultdict(deque)
        self.by_user: Dict[str, deque] = defaultdict(deque)
        self.by_technique: Dict[str, deque] = defaultdict(deque)
        
        # Campaign tracking
        self.campaigns: Dict[str, List[str]] = {}  # campaign_id → [event_ids]
        self.campaign_counter = 0
        
        logger.info(
            "CorrelationEngine initialized | window=%ds threshold=%.2f "
            "chain_threshold=%.2f memory=%d",
            time_window_seconds, correlation_threshold, chain_threshold, memory_size
        )
    
    def correlate(
        self,
        event_id: str,
        host: str,
        ip: Optional[str],
        user: Optional[str],
        technique_id: Optional[str],
        timestamp: datetime,
        recent_events: Optional[List[Dict[str, Any]]] = None,
    ) -> CorrelationResult:
        """
        Analyze correlation for a new event.
        
        Args:
            event_id: Unique event identifier
            host: Hostname
            ip: Source/dest IP (optional)
            user: Associated user (optional)
            technique_id: MITRE technique (optional)
            timestamp: Event timestamp
            recent_events: Optional recent event history (for stateless mode)
        
        Returns:
            CorrelationResult with correlation analysis
        """
        # Store event in history
        event_record = {
            "event_id": event_id,
            "host": host,
            "ip": ip,
            "user": user,
            "technique": technique_id,
            "timestamp": timestamp,
        }
        self.event_history.append(event_record)
        
        # Update indexes
        if ip:
            self.by_ip[ip].append(event_record)
        if user:
            self.by_user[user].append(event_record)
        self.by_host[host].append(event_record)
        if technique_id:
            self.by_technique[technique_id].append(event_record)
        
        # Use provided events or history
        history = recent_events or list(self.event_history)
        
        # ── Find related events ──────────────────────────────────────────
        related_events: List[EventRelationship] = []
        ips_involved: Set[str] = {ip} if ip else set()
        hosts_involved: Set[str] = {host}
        users_involved: Set[str] = {user} if user else set()
        techniques_involved: Set[str] = {technique_id} if technique_id else set()
        
        for prior_event in history:
            if prior_event["event_id"] == event_id:
                continue
            
            time_delta = (timestamp - prior_event["timestamp"]).total_seconds()
            
            # Skip events outside time window
            if time_delta > self.time_window.total_seconds() or time_delta < 0:
                continue
            
            # Check correlation dimensions
            relationship = self._analyze_relationship(
                event_id, host, ip, user, technique_id, timestamp,
                prior_event["event_id"], prior_event["host"],
                prior_event["ip"], prior_event["user"],
                prior_event["technique"], prior_event["timestamp"],
                time_delta
            )
            
            if relationship.correlation_weight > 0:
                related_events.append(relationship)
                
                # Accumulate dimensions
                if prior_event["ip"]:
                    ips_involved.add(prior_event["ip"])
                hosts_involved.add(prior_event["host"])
                if prior_event["user"]:
                    users_involved.add(prior_event["user"])
                if prior_event["technique"]:
                    techniques_involved.add(prior_event["technique"])
        
        # ── Compute correlation score ────────────────────────────────────
        if related_events:
            correlation_score = sum(r.correlation_weight for r in related_events) / len(related_events)
        else:
            correlation_score = 0.0
        
        correlation_score = min(max(correlation_score, 0.0), 1.0)
        is_correlated = correlation_score > self.threshold
        
        # ── Detect attack chains ─────────────────────────────────────────
        attack_chain, chain_confidence = self._detect_attack_chain(
            technique_id, history, timestamp
        )
        
        # ── Detect APT campaigns ─────────────────────────────────────────
        campaign_id, campaign_confidence = self._detect_campaign(
            event_id, hosts_involved, users_involved, ips_involved,
            techniques_involved, related_events
        )
        
        # ── Build explanation ────────────────────────────────────────────
        explanation: List[str] = []
        
        if len(hosts_involved) > 1:
            explanation.append(
                f"Multi-host incident: {len(hosts_involved)} hosts involved "
                f"({', '.join(sorted(hosts_involved)[:3])}...)"
            )
        
        if len(users_involved) > 1:
            explanation.append(
                f"Multi-user activity: {len(users_involved)} users involved "
                f"(possible credential reuse or lateral movement)"
            )
        
        if len(ips_involved) > 1:
            explanation.append(
                f"Multi-IP attack: {len(ips_involved)} IP addresses involved "
                f"(lateral movement or exfiltration detected)"
            )
        
        if attack_chain:
            explanation.append(
                f"Attack chain detected: {' → '.join(attack_chain)} "
                f"(confidence: {chain_confidence:.0%})"
            )
        
        if len(related_events) > 5:
            explanation.append(
                f"High temporal correlation: {len(related_events)} related events "
                f"in {self.time_window.total_seconds()/60:.0f} minutes"
            )
        
        logger.info(
            "Correlation analysis | event=%s host=%s score=%.2f correlated=%s "
            "rel=%d hosts=%d",
            event_id, host, correlation_score, is_correlated,
            len(related_events), len(hosts_involved)
        )
        
        result = CorrelationResult(
            event_id=event_id,
            host=host,
            correlation_score=correlation_score,
            is_correlated=is_correlated,
            related_events=related_events,
            attack_chain=attack_chain,
            chain_confidence=chain_confidence,
            ips_involved=ips_involved,
            hosts_involved=hosts_involved,
            users_involved=users_involved,
            techniques_involved=techniques_involved,
            campaign_id=campaign_id,
            campaign_confidence=campaign_confidence,
            explanation=explanation,
        )
        
        return result
    
    # ── Relationship Analysis ─────────────────────────────────────────────────
    
    def _analyze_relationship(
        self,
        event_id_1: str, host_1: str, ip_1: Optional[str], user_1: Optional[str],
        tech_1: Optional[str], ts_1: datetime,
        event_id_2: str, host_2: str, ip_2: Optional[str], user_2: Optional[str],
        tech_2: Optional[str], ts_2: datetime,
        time_delta: float,
    ) -> EventRelationship:
        """Analyze relationship between two events."""
        
        relationship = EventRelationship(
            event_id_1=event_id_1,
            event_id_2=event_id_2,
            time_delta_seconds=time_delta,
        )
        
        # Check dimensions
        weight = 0.0
        rel_types: List[str] = []
        
        # Same IP → lateral movement or internal threat
        if ip_1 and ip_1 == ip_2:
            relationship.same_ip = True
            weight += 0.3
            rel_types.append("same_ip")
        
        # Same host → multi-stage attack on single target
        if host_1 == host_2:
            relationship.same_host = True
            weight += 0.3
            rel_types.append("same_host")
        
        # Same user → credential reuse or user compromise
        if user_1 and user_1 == user_2:
            relationship.same_user = True
            weight += 0.25
            rel_types.append("same_user")
        
        # Same time window → coordinated attack
        if time_delta < 60:  # Within 1 minute
            relationship.same_time_window = True
            weight += 0.2
            rel_types.append("same_time_window")
        elif time_delta < 300:  # Within 5 minutes
            weight += 0.1
        
        # Technique chaining → attack progression
        if tech_1 and tech_2 and self._is_valid_chain(tech_1, tech_2):
            relationship.technique_chain = True
            weight += 0.25
            rel_types.append("technique_chain")
        
        relationship.correlation_weight = min(weight, 1.0)
        relationship.relationship_type = " + ".join(rel_types) or "related"
        
        return relationship
    
    def _is_valid_chain(self, tech_1: str, tech_2: str) -> bool:
        """
        Check if tech_1 → tech_2 is a valid attack chain.
        
        Valid progressions (examples):
        T1055 (Process Injection) → T1071 (C2)
        T1110 (Brute Force) → T1078 (Valid Accounts)
        T1055 → T1059 (Execution)
        """
        valid_chains = {
            ("T1110", "T1078"),  # Brute Force → Valid Accounts
            ("T1110", "T1021"),  # Brute Force → Remote Services
            ("T1055", "T1071"),  # Process Injection → C2
            ("T1055", "T1059"),  # Process Injection → Execution
            ("T1087", "T1087"),  # Account Discovery (cumulative)
            ("T1135", "T1105"),  # Network Share Discovery → C2
            ("T1518", "T1518"),  # Software Discovery (cumulative)
            ("T1046", "T1046"),  # Port Scan (cumulative)
        }
        
        # Check forward chain
        if (tech_1, tech_2) in valid_chains:
            return True
        
        # Check if both are reconnaissance (early stage)
        recon_techniques = {"T1087", "T1135", "T1046", "T1518", "T1083"}
        if tech_1 in recon_techniques and tech_2 in recon_techniques:
            return True  # Multi-stage reconnaissance
        
        return False
    
    def _detect_attack_chain(
        self,
        current_technique: Optional[str],
        history: List[Dict[str, Any]],
        current_time: datetime,
    ) -> Tuple[Optional[List[str]], float]:
        """
        Detect ordered attack chain (technique progression).
        Returns (chain, confidence).
        """
        if not current_technique:
            return (None, 0.0)
        
        # Find recent events on same host with ordered techniques
        recent_techniques: List[Tuple[str, datetime]] = []
        
        for event in reversed(history):
            if (current_time - event["timestamp"]).total_seconds() < self.time_window.total_seconds():
                if event["technique"]:
                    recent_techniques.append((event["technique"], event["timestamp"]))
        
        if len(recent_techniques) < 2:
            return (None, 0.0)
        
        # Order techniques by time
        recent_techniques.sort(key=lambda x: x[1])
        techniques_ordered = [t[0] for t in recent_techniques]
        
        # Check for valid chains
        chain_found: Optional[List[str]] = None
        chain_confidence = 0.0
        
        for i in range(len(techniques_ordered) - 1):
            if self._is_valid_chain(techniques_ordered[i], techniques_ordered[i + 1]):
                # Found a valid chain segment
                chain_found = techniques_ordered[i:i+2]
                chain_confidence = 0.8
                
                # Extend chain if possible
                j = i + 2
                while j < len(techniques_ordered):
                    if self._is_valid_chain(techniques_ordered[j-1], techniques_ordered[j]):
                        chain_found.append(techniques_ordered[j])
                        chain_confidence += 0.1
                    j += 1
                
                chain_confidence = min(chain_confidence, 1.0)
                break
        
        return (chain_found, chain_confidence)
    
    def _detect_campaign(
        self,
        event_id: str,
        hosts: Set[str],
        users: Set[str],
        ips: Set[str],
        techniques: Set[str],
        relationships: List[EventRelationship],
    ) -> Tuple[Optional[str], float]:
        """
        Detect if this event is part of an APT campaign.
        Returns (campaign_id, confidence).
        """
        if len(hosts) < 3 and len(users) < 3:
            return (None, 0.0)  # Too few indicators for campaign
        
        # Campaign detection heuristics:
        # - Multiple hosts AND multiple users → lateral movement campaign
        # - Multiple events with same technique → targeted technique campaign
        # - High correlation across multiple dimensions → coordinated campaign
        
        multi_host = len(hosts) >= 3
        multi_user = len(users) >= 2
        multi_technique = len(techniques) >= 2
        high_correlation = all(r.correlation_weight > 0.5 for r in relationships)
        
        campaign_indicators = sum([multi_host, multi_user, multi_technique, high_correlation])
        
        if campaign_indicators >= 3:
            # Create new campaign
            self.campaign_counter += 1
            campaign_id = f"campaign-{self.campaign_counter:05d}"
            confidence = min(0.6 + (0.1 * campaign_indicators), 0.95)
            
            self.campaigns[campaign_id] = [event_id]
            
            logger.warning(
                "APT CAMPAIGN DETECTED | campaign=%s events=%d hosts=%d users=%d",
                campaign_id, 1, len(hosts), len(users)
            )
            
            return (campaign_id, confidence)
        
        return (None, 0.0)


# ── Factory ───────────────────────────────────────────────────────────────────

def create_correlation_engine(
    time_window_seconds: int = 3600,
    correlation_threshold: float = 0.5,
) -> CorrelationEngine:
    """Factory for creating a CorrelationEngine."""
    return CorrelationEngine(
        time_window_seconds=time_window_seconds,
        correlation_threshold=correlation_threshold,
    )

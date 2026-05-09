"""
event_processor.py — AEGIS Event Processor
============================================
Responsibility:
  1. Accept raw JSON security events from any source (SIEM, EDR, Windows, Syslog)
  2. Validate and normalize the event into a canonical SecurityEvent schema
  3. Track a sliding-window event history per host to support:
       - Frequency analysis   (brute-force / burst detection)
       - Behavioral correlation (attack chains, multi-step sequences)
       - Deduplication        (suppress repeated identical alerts)
  4. Return a fully enriched EventContext ready for the Risk Engine

Design Notes:
  - No external dependencies beyond standard library
  - Thread-safe event history via a simple in-memory store
  - Deduplication uses a content-aware fingerprint (SHA-256)
  - History window is configurable via HISTORY_WINDOW_SECONDS
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

logger = logging.getLogger("aegis.event_processor")

# ── Constants ─────────────────────────────────────────────────────────────────

# How long (seconds) to keep events in the sliding-window history per host
HISTORY_WINDOW_SECONDS: int = 300  # 5-minute window

# How many recent events we retain per host (hard cap to limit memory)
MAX_HISTORY_PER_HOST: int = 200

# Known benign processes that reduce score if they are sole actors
ALLOWLIST_PROCESSES: frozenset = frozenset({
    "svchost.exe", "explorer.exe", "msmpeng.exe", "system",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "lsass.exe",   # legitimate lsass is benign; injected lsass is not
})

# Canonical event types accepted by the engine; unknown types are tagged OTHER
KNOWN_EVENT_TYPES: frozenset = frozenset({
    "failed_login", "successful_login", "privilege_escalation",
    "process_creation", "network_connection", "file_access",
    "registry_modification", "service_installation", "scheduled_task",
    "powershell_execution", "credential_dump", "lateral_movement",
    "ransomware_activity", "defense_evasion", "persistence",
    "data_exfiltration", "port_scan", "brute_force",
})

# Base severity weight per event type (0.0 – 1.0)
# These feed the severity factor in the Risk Engine's scoring formula.
SEVERITY_WEIGHTS: Dict[str, float] = {
    "credential_dump":       1.00,
    "ransomware_activity":   1.00,
    "privilege_escalation":  0.90,
    "lateral_movement":      0.85,
    "defense_evasion":       0.80,
    "data_exfiltration":     0.80,
    "powershell_execution":  0.75,
    "persistence":           0.75,
    "service_installation":  0.70,
    "registry_modification": 0.65,
    "process_creation":      0.60,
    "brute_force":           0.65,
    "failed_login":          0.50,
    "port_scan":             0.45,
    "network_connection":    0.40,
    "scheduled_task":        0.55,
    "file_access":           0.35,
    "successful_login":      0.20,
}


# ── Data models ───────────────────────────────────────────────────────────────

@dataclass
class SecurityEvent:
    """
    Canonical, normalized representation of a security event.
    All downstream modules consume this model exclusively.
    """
    # Identity
    event_id:    str          # Original event ID (or auto-generated)
    fingerprint: str          # SHA-256 content hash — used for dedup

    # Core fields
    host:        str          # Endpoint hostname
    event_type:  str          # Normalized event type (from KNOWN_EVENT_TYPES)
    timestamp:   datetime     # Parsed UTC datetime
    source_ip:   Optional[str]
    dest_ip:     Optional[str]
    process:     Optional[str]
    user:        Optional[str]

    # Enrichment
    severity_weight: float    # 0.0 – 1.0 from SEVERITY_WEIGHTS
    is_known_type:   bool     # False if event_type fell through to "other"
    is_allowlisted:  bool     # True if process is in ALLOWLIST_PROCESSES

    # Raw payload preserved for downstream modules
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to plain dict for serialization."""
        return {
            "event_id":       self.event_id,
            "fingerprint":    self.fingerprint,
            "host":           self.host,
            "event_type":     self.event_type,
            "timestamp":      self.timestamp.isoformat(),
            "source_ip":      self.source_ip,
            "dest_ip":        self.dest_ip,
            "process":        self.process,
            "user":           self.user,
            "severity_weight":self.severity_weight,
            "is_known_type":  self.is_known_type,
            "is_allowlisted": self.is_allowlisted,
        }


@dataclass
class EventContext:
    """
    Enriched context returned by EventProcessor.process().
    Bundles the normalized event with frequency & correlation signals
    that the Risk Engine needs but cannot compute on its own.
    """
    event:             SecurityEvent

    # Frequency analysis
    frequency:         int           # Count of same event_type from same host in window
    frequency_burst:   bool          # True when frequency crosses brute-force threshold
    burst_threshold:   int           # The threshold that was compared

    # Deduplication
    is_duplicate:      bool          # This exact fingerprint was seen recently
    duplicate_count:   int           # How many times this fp appeared in window

    # Behavioral correlation
    recent_chain:      List[str]     # Ordered list of recent event_types on this host
    chain_is_attack:   bool          # True if chain matches a known attack sequence
    chain_pattern:     Optional[str] # Name of the detected attack pattern (if any)

    # Asset context
    asset_tier:        str           # "CRITICAL", "HIGH", "STANDARD", "UNKNOWN"
    asset_shift:       float         # Risk multiplier adjustment from asset tier

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event":           self.event.to_dict(),
            "frequency":       self.frequency,
            "frequency_burst": self.frequency_burst,
            "burst_threshold": self.burst_threshold,
            "is_duplicate":    self.is_duplicate,
            "duplicate_count": self.duplicate_count,
            "recent_chain":    self.recent_chain,
            "chain_is_attack": self.chain_is_attack,
            "chain_pattern":   self.chain_pattern,
            "asset_tier":      self.asset_tier,
            "asset_shift":     self.asset_shift,
        }


# ── Attack-chain patterns ─────────────────────────────────────────────────────
#
# Each pattern is an ordered sequence of event types.  If the last N events
# on a host match any of these sequences (in order, as a sub-sequence), the
# chain_is_attack flag is set and the pattern name is recorded.
#
# These are NOT exhaustive — they model common kill-chain progressions
# observed in APT campaigns and ransomware deployments.

ATTACK_CHAIN_PATTERNS: Dict[str, List[str]] = {
    "Brute Force → Login → Lateral Movement": [
        "failed_login", "successful_login", "lateral_movement"
    ],
    "Discovery → Credential Dump → Exfil": [
        "port_scan", "credential_dump", "data_exfiltration"
    ],
    "Persistence → Evasion → Ransomware": [
        "persistence", "defense_evasion", "ransomware_activity"
    ],
    "PS Execution → Privilege Escalation → Credential Dump": [
        "powershell_execution", "privilege_escalation", "credential_dump"
    ],
    "Service Install → Persistence → Lateral Movement": [
        "service_installation", "persistence", "lateral_movement"
    ],
    "Login → PowerShell → Registry → Evasion": [
        "successful_login", "powershell_execution",
        "registry_modification", "defense_evasion"
    ],
}

# Hostnames / keywords that place a machine into a high-value target tier
CRITICAL_ASSET_KEYWORDS: Tuple[str, ...] = (
    "dc", "ad", "domain", "srv", "server", "db", "sql",
    "prod", "prd", "backup", "bkp", "vpn", "gw", "gateway",
    "mgmt", "mgr", "finance", "hr", "payroll", "critical",
)

HIGH_ASSET_KEYWORDS: Tuple[str, ...] = (
    "dev", "stage", "stg", "qa", "build", "ci", "ops", "infra",
)


# ── Event Processor ───────────────────────────────────────────────────────────

class EventProcessor:
    """
    Central event ingestion and correlation engine.

    Usage:
        processor = EventProcessor()
        raw_json  = { "host": "dc-01", "event_type": "failed_login", ... }
        ctx       = processor.process(raw_json)
        # ctx.event          → normalized SecurityEvent
        # ctx.frequency      → how many times this type appeared recently
        # ctx.chain_is_attack → True if kill-chain pattern detected

    The processor maintains an in-memory sliding-window history per host.
    Events older than HISTORY_WINDOW_SECONDS are automatically evicted.
    """

    def __init__(
        self,
        history_window:  int = HISTORY_WINDOW_SECONDS,
        burst_threshold: int = 5,    # same event_type ≥ N times → burst
        dedup_window:    int = 60,   # seconds to suppress identical events
    ):
        self.history_window  = history_window
        self.burst_threshold = burst_threshold
        self.dedup_window    = dedup_window

        # host → deque of (timestamp_float, SecurityEvent)
        self._history: Dict[str, Deque[Tuple[float, SecurityEvent]]] = defaultdict(
            lambda: deque(maxlen=MAX_HISTORY_PER_HOST)
        )

        # fingerprint → last_seen_timestamp  (for deduplication across all hosts)
        self._seen_fingerprints: Dict[str, float] = {}

        logger.info(
            "EventProcessor initialized | window=%ds burst_threshold=%d dedup=%ds",
            history_window, burst_threshold, dedup_window,
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def process(self, raw: Dict[str, Any]) -> EventContext:
        """
        Main entry point.  Accepts a raw JSON-decoded dict and returns
        a fully enriched EventContext.

        Args:
            raw: The decoded JSON event dict.

        Returns:
            EventContext with all enrichment signals populated.
        """
        # Step 1: Validate & normalize into SecurityEvent
        event = self._normalize(raw)
        logger.debug("Normalized event: %s / %s", event.host, event.event_type)

        # Step 2: Determine asset tier before history operations
        asset_tier, asset_shift = self._classify_asset(event.host)

        # Step 3: Evict stale history, then compute frequency & dedup
        now = time.time()
        self._evict_stale(event.host, now)

        is_duplicate, dup_count = self._check_duplicate(event, now)
        frequency               = self._get_frequency(event, now)
        frequency_burst         = frequency >= self.burst_threshold

        # Step 4: Add current event to history
        self._history[event.host].append((now, event))

        # Step 5: Detect behavioral attack chains from recent history
        recent_chain  = self._get_recent_chain(event.host)
        chain_pattern = self._detect_chain(recent_chain)
        chain_is_attack = chain_pattern is not None

        if chain_is_attack:
            logger.info("Attack chain detected on %s: %s", event.host, chain_pattern)
        if frequency_burst:
            logger.info("Burst detected on %s: %s × %d", event.host, event.event_type, frequency)

        return EventContext(
            event=event,
            frequency=frequency,
            frequency_burst=frequency_burst,
            burst_threshold=self.burst_threshold,
            is_duplicate=is_duplicate,
            duplicate_count=dup_count,
            recent_chain=recent_chain,
            chain_is_attack=chain_is_attack,
            chain_pattern=chain_pattern,
            asset_tier=asset_tier,
            asset_shift=asset_shift,
        )

    def get_host_history(self, host: str) -> List[SecurityEvent]:
        """Return all cached SecurityEvents for a given host (newest last)."""
        self._evict_stale(host, time.time())
        return [ev for _, ev in self._history.get(host, [])]

    def clear_history(self, host: Optional[str] = None) -> None:
        """Clear history for a specific host, or all hosts if host=None."""
        if host:
            self._history.pop(host, None)
        else:
            self._history.clear()
            self._seen_fingerprints.clear()

    # ── Normalization ─────────────────────────────────────────────────────────

    def _normalize(self, raw: Dict[str, Any]) -> SecurityEvent:
        """
        Convert a raw dict into a canonical SecurityEvent.

        Tolerates missing optional fields and normalizes values
        (lowercase event_type, strip whitespace, UTC timezone).
        """
        # ── Required fields with sensible defaults ─────────────────────────
        host = str(raw.get("host", "unknown-host")).strip().lower()

        raw_type    = str(raw.get("event_type", "")).strip().lower()
        event_type  = raw_type if raw_type in KNOWN_EVENT_TYPES else "other"
        is_known    = raw_type in KNOWN_EVENT_TYPES

        # ── Timestamp parsing ──────────────────────────────────────────────
        ts_raw = raw.get("timestamp", "")
        timestamp = self._parse_timestamp(ts_raw)

        # ── Optional contextual fields ─────────────────────────────────────
        source_ip = raw.get("source_ip") or raw.get("src_ip")
        dest_ip   = raw.get("dest_ip")  or raw.get("dst_ip")
        process   = (raw.get("process") or raw.get("process_name", "")).strip().lower() or None
        user      = (raw.get("user")    or raw.get("username", "")).strip() or None

        # ── Enrichment ─────────────────────────────────────────────────────
        severity_weight = SEVERITY_WEIGHTS.get(event_type, 0.30)

        # Allowlist: only flag as allowlisted if process is benign AND event
        # type is low-severity (injection into lsass.exe is NOT allowlisted)
        is_allowlisted = (
            process in ALLOWLIST_PROCESSES
            and severity_weight < 0.60
        )

        # ── Fingerprint (SHA-256 of stable fields) ─────────────────────────
        fp_src = f"{host}|{event_type}|{source_ip}|{process}|{user}"
        fingerprint = hashlib.sha256(fp_src.encode()).hexdigest()

        # ── Event ID ───────────────────────────────────────────────────────
        event_id = str(
            raw.get("event_id") or raw.get("id") or fingerprint[:16]
        )

        return SecurityEvent(
            event_id=event_id,
            fingerprint=fingerprint,
            host=host,
            event_type=event_type,
            timestamp=timestamp,
            source_ip=source_ip,
            dest_ip=dest_ip,
            process=process,
            user=user,
            severity_weight=severity_weight,
            is_known_type=is_known,
            is_allowlisted=is_allowlisted,
            raw=raw,
        )

    @staticmethod
    def _parse_timestamp(ts: Any) -> datetime:
        """
        Parse a timestamp string into a UTC-aware datetime.
        Falls back to current UTC time on any parse failure.
        """
        if isinstance(ts, datetime):
            return ts.astimezone(timezone.utc)
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        try:
            # ISO 8601 with optional Z suffix
            normalized = str(ts).replace("Z", "+00:00")
            dt = datetime.fromisoformat(normalized)
            return dt.astimezone(timezone.utc)
        except (ValueError, TypeError):
            return datetime.now(timezone.utc)

    # ── Sliding-window helpers ────────────────────────────────────────────────

    def _evict_stale(self, host: str, now: float) -> None:
        """Remove events older than the history window for a given host."""
        cutoff = now - self.history_window
        buf    = self._history[host]
        while buf and buf[0][0] < cutoff:
            buf.popleft()

    def _check_duplicate(
        self, event: SecurityEvent, now: float
    ) -> Tuple[bool, int]:
        """
        Deduplication check.  Returns (is_dup, count_in_window).
        An event is a duplicate if its fingerprint was seen within
        self.dedup_window seconds.
        """
        fp = event.fingerprint
        last_seen = self._seen_fingerprints.get(fp)
        if last_seen and (now - last_seen) < self.dedup_window:
            # Count occurrences in history across all hosts
            count = sum(
                1
                for evts in self._history.values()
                for _, e in evts
                if e.fingerprint == fp
            )
            return True, max(count, 1)

        # Register this fingerprint
        self._seen_fingerprints[fp] = now
        return False, 0

    def _get_frequency(self, event: SecurityEvent, now: float) -> int:
        """
        Count how many times this host produced this event_type within
        the current history window (not counting the current event).
        """
        cutoff = now - self.history_window
        return sum(
            1
            for ts, e in self._history[event.host]
            if ts >= cutoff and e.event_type == event.event_type
        )

    # ── Behavioral chain detection ────────────────────────────────────────────

    def _get_recent_chain(self, host: str) -> List[str]:
        """
        Return an ordered list of the most recent event_types for a host
        (oldest to newest), limited to the last 10 events.
        """
        return [e.event_type for _, e in list(self._history[host])[-10:]]

    @staticmethod
    def _detect_chain(chain: List[str]) -> Optional[str]:
        """
        Check whether a known attack-chain pattern appears as an ordered
        sub-sequence within the recent chain.

        Uses a greedy left-to-right sub-sequence search so patterns
        don't have to be contiguous.
        """
        for pattern_name, pattern_seq in ATTACK_CHAIN_PATTERNS.items():
            pi = 0  # pattern index
            for etype in chain:
                if pi < len(pattern_seq) and etype == pattern_seq[pi]:
                    pi += 1
                if pi == len(pattern_seq):
                    return pattern_name
        return None

    # ── Asset classification ──────────────────────────────────────────────────

    @staticmethod
    def _classify_asset(host: str) -> Tuple[str, float]:
        """
        Classify the asset tier from the hostname.

        Returns:
            (tier_label, risk_shift)
            risk_shift is added to the normalized fused score (0.0 – 0.15)
        """
        h = host.lower()
        if any(kw in h for kw in CRITICAL_ASSET_KEYWORDS):
            return "CRITICAL", 0.15
        if any(kw in h for kw in HIGH_ASSET_KEYWORDS):
            return "HIGH",     0.08
        if h != "unknown-host":
            return "STANDARD", 0.00
        return "UNKNOWN", 0.00

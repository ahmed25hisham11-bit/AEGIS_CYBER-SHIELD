"""
mitre_mapper.py — AEGIS MITRE ATT&CK Knowledge Layer
======================================================
Responsibility:
  Map normalized security events to MITRE ATT&CK techniques and return
  structured technique objects with id, tactic, description, and weight.

Design Philosophy:
  MITRE ATT&CK is used as a KNOWLEDGE LAYER, not a flat dataset.
  - Each technique has a configurable weight reflecting its real-world
    severity (Execution > Discovery in risk terms)
  - Multiple techniques can map from a single event (stacked tactics)
  - Tactic weights drive the MITRE factor in the Risk Engine formula
  - Sub-techniques (T1XXX.YYY) are supported via parent fallback

Architecture:
  ┌──────────────────────────────────────────────────┐
  │  EVENT_TYPE  →  [ Technique(s) ]                 │
  │  Each Technique has:                             │
  │    • id          – canonical MITRE ID            │
  │    • tactic      – ATT&CK tactic phase           │
  │    • sub_tactic  – more specific tactic name     │
  │    • description – human-readable explanation    │
  │    • weight      – 0.0 – 1.0 risk contribution   │
  └──────────────────────────────────────────────────┘

  The MitreMapper.map(event_type) method returns all matching techniques.
  The MitreMapper.get_max_weight(techniques) utility is consumed by
  the Risk Engine to extract the dominant MITRE weight.

No external APIs. No network calls. Fully local.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("aegis.mitre_mapper")


# ── Technique Weights by Tactic ───────────────────────────────────────────────
#
# Ordered by escalating real-world impact.  These weights are used as the
# MITRE factor in the risk scoring formula.  Higher = more dangerous tactic.
#
TACTIC_BASE_WEIGHTS: Dict[str, float] = {
    "Impact":               1.00,  # Ransomware, data destruction
    "Exfiltration":         0.95,  # Data theft
    "Credential Access":    0.92,  # Credential theft / dumping
    "Privilege Escalation": 0.90,  # Gaining elevated rights
    "Execution":            0.85,  # Running attacker code
    "Defense Evasion":      0.82,  # Hiding from defenses
    "Lateral Movement":     0.80,  # Spreading through network
    "Persistence":          0.75,  # Maintaining access
    "Command and Control":  0.70,  # C2 communication
    "Collection":           0.60,  # Gathering data before exfil
    "Initial Access":       0.55,  # First foothold
    "Discovery":            0.40,  # Reconnaissance / enumeration
}


# ── Data Model ────────────────────────────────────────────────────────────────

@dataclass
class MitreTechnique:
    """
    A fully described MITRE ATT&CK technique attached to a security event.

    Fields:
      id          – e.g. "T1110"  (or "T1110.001" for sub-techniques)
      tactic      – Primary ATT&CK tactic category
      sub_tactic  – More specific tactic name for reporting
      description – Human-readable explanation of the technique
      weight      – Risk contribution weight (0.0 – 1.0)
      url         – MITRE ATT&CK URL for reference (local reference, no call)
    """
    id:          str
    tactic:      str
    sub_tactic:  str
    description: str
    weight:      float
    url:         str = field(init=False)

    def __post_init__(self):
        # Construct reference URL (not fetched — purely cosmetic / documentation)
        tid = self.id.replace(".", "/")
        self.url = f"https://attack.mitre.org/techniques/{tid}/"

    def to_dict(self) -> Dict:
        return {
            "technique_id": self.id,
            "tactic":       self.tactic,
            "sub_tactic":   self.sub_tactic,
            "description":  self.description,
            "weight":       self.weight,
            "reference":    self.url,
        }


# ── Technique Knowledge Base ──────────────────────────────────────────────────
#
# Mapping: event_type → list of (id, tactic, sub_tactic, description, weight)
#
# The weight here is technique-specific and may be tuned independently of the
# tactic-level base weight above.  The Risk Engine takes max(weights) across
# all matched techniques for a given event.
#
# Format per entry: (technique_id, tactic, sub_tactic, description, weight)

_KB: Dict[str, List[Tuple[str, str, str, str, float]]] = {

    # ── Credential Access ──────────────────────────────────────────────────
    "credential_dump": [
        (
            "T1003",
            "Credential Access",
            "OS Credential Dumping",
            "Adversary dumps OS credentials from LSASS memory, SAM database, "
            "or /etc/shadow to obtain account credentials for reuse.",
            1.00,
        ),
        (
            "T1003.001",
            "Credential Access",
            "LSASS Memory Dumping",
            "Specific sub-technique targeting LSASS process memory "
            "to extract plaintext credentials and NTLM hashes.",
            1.00,
        ),
    ],

    "failed_login": [
        (
            "T1110",
            "Credential Access",
            "Brute Force",
            "Adversary systematically attempts credentials to gain access. "
            "High frequency indicates automated brute-force or password spray.",
            0.55,
        ),
        (
            "T1110.001",
            "Credential Access",
            "Password Guessing",
            "Targeted guessing of likely passwords for specific accounts "
            "without systematic enumeration.",
            0.45,
        ),
    ],

    "brute_force": [
        (
            "T1110",
            "Credential Access",
            "Brute Force",
            "Systematic automated credential guessing detected across "
            "multiple accounts or services.",
            0.70,
        ),
        (
            "T1110.003",
            "Credential Access",
            "Password Spraying",
            "Single password attempted against many accounts to avoid "
            "account lockout detection.",
            0.65,
        ),
    ],

    "successful_login": [
        (
            "T1078",
            "Defense Evasion / Persistence / Privilege Escalation / Initial Access",
            "Valid Accounts",
            "Adversary uses legitimate credentials to authenticate — possibly "
            "obtained through phishing, credential dumping, or brute force.",
            0.40,
        ),
    ],

    # ── Privilege Escalation ───────────────────────────────────────────────
    "privilege_escalation": [
        (
            "T1548",
            "Privilege Escalation",
            "Abuse Elevation Control Mechanism",
            "Adversary bypasses UAC, sudo or setuid bits to gain higher "
            "privileges than originally permitted.",
            0.92,
        ),
        (
            "T1134",
            "Privilege Escalation",
            "Access Token Manipulation",
            "Adversary steals or forges process access tokens to escalate "
            "privileges or impersonate other users.",
            0.88,
        ),
    ],

    # ── Execution ──────────────────────────────────────────────────────────
    "powershell_execution": [
        (
            "T1059.001",
            "Execution",
            "PowerShell",
            "Adversary uses PowerShell to execute commands, scripts, or "
            "download and run malicious payloads in memory.",
            0.85,
        ),
        (
            "T1086",
            "Execution",
            "PowerShell (Legacy ID)",
            "Legacy technique ID for PowerShell abuse maintained for "
            "backward compatibility with older threat intel feeds.",
            0.82,
        ),
    ],

    "process_creation": [
        (
            "T1059",
            "Execution",
            "Command and Scripting Interpreter",
            "Adversary spawns suspicious child processes, often as "
            "a result of exploitation or script execution.",
            0.65,
        ),
    ],

    # ── Lateral Movement ───────────────────────────────────────────────────
    "lateral_movement": [
        (
            "T1021",
            "Lateral Movement",
            "Remote Services",
            "Adversary uses remote services such as RDP, SMB, SSH or "
            "WinRM to move laterally through the network.",
            0.82,
        ),
        (
            "T1021.002",
            "Lateral Movement",
            "SMB/Windows Admin Shares",
            "Adversary uses SMB protocol and admin shares (C$, ADMIN$) "
            "to transfer files or execute code on remote systems.",
            0.80,
        ),
        (
            "T1550",
            "Lateral Movement",
            "Use Alternate Authentication Material",
            "Pass-the-Hash or Pass-the-Ticket attacks using stolen "
            "credential material to authenticate without the password.",
            0.85,
        ),
    ],

    # ── Defense Evasion ────────────────────────────────────────────────────
    "defense_evasion": [
        (
            "T1055",
            "Defense Evasion",
            "Process Injection",
            "Adversary injects malicious code into legitimate processes "
            "(DLL injection, reflective loading, process hollowing) to hide "
            "execution and evade AV/EDR detection.",
            0.90,
        ),
        (
            "T1562",
            "Defense Evasion",
            "Impair Defenses",
            "Adversary disables security tools, clears logs, or degrades "
            "monitoring capabilities to avoid detection.",
            0.85,
        ),
        (
            "T1070",
            "Defense Evasion",
            "Indicator Removal on Host",
            "Adversary removes artifacts such as event logs, prefetch files, "
            "or shell history to cover tracks.",
            0.82,
        ),
    ],

    # ── Persistence ────────────────────────────────────────────────────────
    "persistence": [
        (
            "T1547",
            "Persistence",
            "Boot or Logon Autostart Execution",
            "Adversary establishes persistence via registry Run keys, "
            "startup folder entries, or boot scripts.",
            0.75,
        ),
        (
            "T1053",
            "Persistence",
            "Scheduled Task/Job",
            "Adversary creates scheduled tasks to maintain persistence "
            "or execute malicious payloads on schedule.",
            0.72,
        ),
    ],

    "service_installation": [
        (
            "T1543.003",
            "Persistence",
            "Windows Service",
            "Adversary creates or modifies a Windows service to execute "
            "malicious code with SYSTEM-level privileges at startup.",
            0.78,
        ),
    ],

    "scheduled_task": [
        (
            "T1053.005",
            "Persistence",
            "Scheduled Task",
            "Adversary creates Windows scheduled tasks to maintain "
            "access or execute payloads at defined intervals.",
            0.72,
        ),
    ],

    "registry_modification": [
        (
            "T1112",
            "Defense Evasion",
            "Modify Registry",
            "Adversary modifies Registry keys to store payloads, establish "
            "persistence, or disable security features.",
            0.70,
        ),
        (
            "T1547.001",
            "Persistence",
            "Registry Run Keys / Startup Folder",
            "Adversary adds entries to Registry Run keys to execute "
            "programs automatically at logon.",
            0.74,
        ),
    ],

    # ── Impact ─────────────────────────────────────────────────────────────
    "ransomware_activity": [
        (
            "T1486",
            "Impact",
            "Data Encrypted for Impact",
            "Adversary encrypts files on the target system to extort "
            "payment or disrupt operations — highest severity impact technique.",
            1.00,
        ),
        (
            "T1490",
            "Impact",
            "Inhibit System Recovery",
            "Adversary deletes shadow copies, disables backup services "
            "or boot recovery to prevent victim from restoring encrypted data.",
            0.95,
        ),
    ],

    # ── Exfiltration ───────────────────────────────────────────────────────
    "data_exfiltration": [
        (
            "T1041",
            "Exfiltration",
            "Exfiltration Over C2 Channel",
            "Adversary exfiltrates collected data over existing C2 communications "
            "channel to blend with normal traffic.",
            0.92,
        ),
        (
            "T1567",
            "Exfiltration",
            "Exfiltration Over Web Service",
            "Adversary uses legitimate web services (cloud storage, paste sites) "
            "to exfiltrate data, evading network detection.",
            0.90,
        ),
    ],

    # ── Discovery ──────────────────────────────────────────────────────────
    "port_scan": [
        (
            "T1046",
            "Discovery",
            "Network Service Discovery",
            "Adversary scans the network to enumerate open ports and services "
            "in preparation for targeted exploitation.",
            0.38,
        ),
    ],

    # ── Network-based ──────────────────────────────────────────────────────
    "network_connection": [
        (
            "T1071",
            "Command and Control",
            "Application Layer Protocol",
            "Adversary communicates with C2 infrastructure using standard "
            "application-layer protocols (HTTP, DNS, HTTPS) to blend in.",
            0.55,
        ),
    ],

    # ── File Access ────────────────────────────────────────────────────────
    "file_access": [
        (
            "T1083",
            "Discovery",
            "File and Directory Discovery",
            "Adversary enumerates files and directories to identify "
            "targets for collection, exfiltration, or further exploitation.",
            0.35,
        ),
    ],

    # ── File System Forensics (AEGIS extension) ────────────────────────────
    "mass_file_deletion": [
        (
            "T1485",
            "Impact",
            "Data Destruction",
            "Adversary destroys data and files on specific systems or in large "
            "numbers to interrupt availability. Mass deletion in a short time "
            "window is a hallmark of destructive malware and ransomware.",
            0.95,
        ),
        (
            "T1486",
            "Impact",
            "Data Encrypted for Impact",
            "Adversary encrypts data on victim systems to extort payment. "
            "Mass file deletion often accompanies ransomware as a precursor "
            "or consequence of the encryption process.",
            1.00,
        ),
    ],

    "indicator_removal": [
        (
            "T1070",
            "Defense Evasion",
            "Indicator Removal on Host",
            "Adversary deletes or alters artifacts generated during intrusion "
            "to remove evidence of their presence — including log files, "
            "system files, and forensic artifacts.",
            0.85,
        ),
        (
            "T1070.004",
            "Defense Evasion",
            "File Deletion",
            "Adversary deletes files left behind by their actions to minimize "
            "their footprint. Includes malware cleanup, log deletion, and "
            "removal of tools after use.",
            0.82,
        ),
        (
            "T1070.001",
            "Defense Evasion",
            "Clear Windows Event Logs",
            "Adversary clears Windows Event Logs (Security, System, Application) "
            "to remove audit evidence and hinder forensic investigation. "
            "Deletion of .evtx files is a direct indicator of this technique.",
            0.88,
        ),
    ],

    "shadow_copy_deletion": [
        (
            "T1490",
            "Impact",
            "Inhibit System Recovery",
            "Adversary deletes shadow copies (VSS), disables backup services, "
            "or modifies boot recovery options to prevent the victim from "
            "restoring data after a ransomware attack. Highest-confidence "
            "ransomware indicator alongside file encryption.",
            0.95,
        ),
    ],
}


# ── MITRE Mapper ──────────────────────────────────────────────────────────────

class MitreMapper:
    """
    Maps normalized event types to MITRE ATT&CK technique objects.

    The knowledge base (_KB) is the single source of truth for this engine.
    To extend coverage, add entries to _KB — no code changes needed.

    Usage:
        mapper     = MitreMapper()
        techniques = mapper.map("failed_login")
        # → [MitreTechnique(id="T1110", tactic="Credential Access", ...)]

        max_weight = mapper.get_max_weight(techniques)
        # → 0.55
    """

    def __init__(self, custom_entries: Optional[Dict] = None):
        """
        Initialize the mapper with the built-in knowledge base.

        Args:
            custom_entries: Optional additional mappings in same format as _KB.
                            These are merged on top of the built-in KB.
        """
        self._kb: Dict[str, List[Tuple]] = dict(_KB)
        if custom_entries:
            for etype, techniques in custom_entries.items():
                self._kb.setdefault(etype, []).extend(techniques)
        logger.info(
            "MitreMapper loaded with %d event type mappings", len(self._kb)
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def map(self, event_type: str) -> List[MitreTechnique]:
        """
        Map a normalized event_type to its MITRE techniques.

        Args:
            event_type: Normalized event type string (from EventProcessor)

        Returns:
            List of MitreTechnique objects (empty if no mapping exists).
            Techniques are sorted descending by weight (most critical first).
        """
        raw_entries = self._kb.get(event_type, [])
        if not raw_entries:
            logger.debug("No MITRE mapping for event_type: %s", event_type)
            return []

        techniques = [
            MitreTechnique(
                id=tid,
                tactic=tactic,
                sub_tactic=sub_tactic,
                description=description,
                weight=weight,
            )
            for tid, tactic, sub_tactic, description, weight in raw_entries
        ]

        # Sort by weight descending so callers can take [0] for dominant technique
        techniques.sort(key=lambda t: t.weight, reverse=True)
        logger.debug(
            "Mapped %s → %s (weight=%.2f)",
            event_type, techniques[0].id, techniques[0].weight
        )
        return techniques

    def get_primary(self, event_type: str) -> Optional[MitreTechnique]:
        """
        Return only the highest-weight technique for an event type.
        Returns None if no mapping exists.
        """
        techniques = self.map(event_type)
        return techniques[0] if techniques else None

    def get_max_weight(self, techniques: List[MitreTechnique]) -> float:
        """
        Extract the maximum weight from a list of techniques.
        Returns 0.30 (baseline) if the list is empty.
        """
        if not techniques:
            return 0.30
        return max(t.weight for t in techniques)

    def describe_technique(self, technique_id: str) -> Optional[Dict]:
        """
        Reverse lookup: given a technique ID, return its description
        by scanning the knowledge base.
        """
        for entries in self._kb.values():
            for tid, tactic, sub_tactic, description, weight in entries:
                if tid.upper() == technique_id.upper():
                    t = MitreTechnique(
                        id=tid,
                        tactic=tactic,
                        sub_tactic=sub_tactic,
                        description=description,
                        weight=weight,
                    )
                    return t.to_dict()
        return None

    def get_tactic_weight(self, tactic: str) -> float:
        """
        Return the base tactic-level weight for a given tactic.
        Falls back to 0.30 if unknown.
        """
        return TACTIC_BASE_WEIGHTS.get(tactic, 0.30)

    def all_event_types(self) -> List[str]:
        """Return all event types currently covered in the knowledge base."""
        return sorted(self._kb.keys())

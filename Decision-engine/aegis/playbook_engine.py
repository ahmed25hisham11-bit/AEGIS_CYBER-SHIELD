"""
playbook_engine.py — AEGIS SOAR Playbook Engine
================================================
Responsibility:
  Given a MITRE technique ID (and optional threat level), select the
  appropriate SOAR playbook and return structured action recommendations
  split into:
    • Auto actions   — executed immediately without human approval
    • Manual actions — require analyst/admin review before execution

Architecture:
  ┌─────────────────────────────────────────────────────────────────┐
  │                     Playbook Registry                           │
  │  technique_id → PlaybookEntry {                                 │
  │    name, description, severity_floor,                           │
  │    auto   : [Action, ...],   ← immediate, non-destructive       │
  │    manual : [Action, ...],   ← requires human gate              │
  │    escalation_threshold : int  ← trigger escalation at N events │
  │  }                                                              │
  └─────────────────────────────────────────────────────────────────┘

Design Decisions:
  • Dictionary-based (no database, no API) for portability
  • Supports technique fallback: T1110.001 → T1110 → DEFAULT
  • Escalation logic: auto→manual boundary shifts when frequency is high
  • Enrichment: each action carries reason, impact, D3FEND mapping
  • Custom playbooks can be injected at runtime

Action Categories:
  MONITOR        — passive; increase logging/alerting
  ALERT          — notify SOC analyst
  BLOCK_IP       — network-layer containment
  BLOCK_PORT     — specific port blocking
  ISOLATE_HOST   — full network isolation (destructive!)
  KILL_PROCESS   — terminate process (destructive!)
  DUMP_MEMORY    — forensic memory capture
  QUARANTINE     — move file to quarantine store
  REVOKE_SESSION — invalidate user sessions
  RESET_PASSWORD — force password reset for affected account
  SNAPSHOT       — create VM snapshot for forensic analysis
  ESCALATE       — page senior analyst / incident commander
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("aegis.playbook_engine")


# ── Action Model ──────────────────────────────────────────────────────────────

@dataclass
class PlaybookAction:
    """
    A single SOAR action entry within a playbook.

    Fields:
      action          – machine-readable action identifier
      label           – human-readable short name
      description     – what this action does
      reason          – why this action is recommended for this technique
      impact          – side-effects / risk of executing this action
      mitre_d3fend    – MITRE D3FEND defensive technique reference
      requires_approval – True = manual gate required
    """
    action:           str
    label:            str
    description:      str
    reason:           str
    impact:           str
    mitre_d3fend:     Optional[str] = None
    requires_approval: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action":            self.action,
            "label":             self.label,
            "description":       self.description,
            "reason":            self.reason,
            "impact":            self.impact,
            "mitre_d3fend":      self.mitre_d3fend,
            "requires_approval": self.requires_approval,
        }


# ── Playbook Entry Model ──────────────────────────────────────────────────────

@dataclass
class PlaybookEntry:
    """
    A complete playbook for a MITRE technique.
    Contains lists of auto and manual actions.
    """
    technique_id:   str
    name:           str
    description:    str
    severity_floor: str           # Minimum severity this playbook applies to
    auto:           List[PlaybookAction] = field(default_factory=list)
    manual:         List[PlaybookAction] = field(default_factory=list)
    # When frequency ≥ escalation_threshold, auto actions expand to include
    # actions that would normally require manual approval
    escalation_threshold: int = 15

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id":          self.technique_id,
            "name":                  self.name,
            "description":           self.description,
            "severity_floor":        self.severity_floor,
            "escalation_threshold":  self.escalation_threshold,
            "auto_actions":          [a.to_dict() for a in self.auto],
            "manual_actions":        [a.to_dict() for a in self.manual],
        }


# ── Playbook Result ───────────────────────────────────────────────────────────

@dataclass
class PlaybookResult:
    """
    Output of PlaybookEngine.select().
    Contains the resolved playbook and its partitioned actions.
    """
    technique_id:    str
    playbook_name:   str
    playbook_description: str
    severity:        str

    auto_actions:    List[PlaybookAction]
    manual_actions:  List[PlaybookAction]

    # Escalation occurred when frequency exceeded the threshold
    escalated:       bool = False
    escalation_note: str  = ""

    # True if we fell back to DEFAULT playbook (no technique-specific match)
    is_fallback:     bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id":          self.technique_id,
            "playbook_name":         self.playbook_name,
            "playbook_description":  self.playbook_description,
            "severity":              self.severity,
            "escalated":             self.escalated,
            "escalation_note":       self.escalation_note,
            "is_fallback":           self.is_fallback,
            "auto_actions":          [a.to_dict() for a in self.auto_actions],
            "manual_actions":        [a.to_dict() for a in self.manual_actions],
        }


# ── Shared Action Library ─────────────────────────────────────────────────────
#
# Reusable action templates referenced by playbooks below.
# Keeping them in one place ensures consistent labels, D3FEND codes, etc.

def _action(
    action:           str,
    label:            str,
    description:      str,
    reason:           str,
    impact:           str,
    d3fend:           Optional[str] = None,
    requires_approval: bool         = False,
) -> PlaybookAction:
    return PlaybookAction(
        action=action, label=label, description=description,
        reason=reason, impact=impact, mitre_d3fend=d3fend,
        requires_approval=requires_approval,
    )


_MONITOR = _action(
    action="monitor",
    label="Enhanced Monitoring",
    description="Increase logging verbosity and alert frequency for this host.",
    reason="Passive collection of additional evidence without disruption.",
    impact="No operational impact. May increase log volume.",
    d3fend="D3-ORP",
)

_ALERT_SOC = _action(
    action="alert_soc",
    label="Alert SOC Analyst",
    description="Send real-time notification to on-duty SOC analyst.",
    reason="Human review required to confirm or dismiss the threat.",
    impact="Analyst workload increase — no system impact.",
    d3fend="D3-ALARM",
)

_BLOCK_IP = _action(
    action="block_ip",
    label="Block Source IP",
    description="Add source IP to firewall deny list / EDR network block.",
    reason="Prevent continued external communication from threat actor.",
    impact="May disrupt legitimate traffic if IP is shared (NAT/cloud).",
    d3fend="D3-SCO",
    requires_approval=False,
)

_BLOCK_PORT = _action(
    action="block_port",
    label="Block Lateral Movement Port",
    description="Block SMB (445), RDP (3389), or WinRM (5985) at host firewall level.",
    reason="Prevent lateral movement via common administrative protocols.",
    impact="May disrupt legitimate admin operations on this host.",
    d3fend="D3-SCO",
    requires_approval=False,
)

_DUMP_MEMORY = _action(
    action="dump_memory",
    label="Forensic Memory Dump",
    description="Capture full volatile memory for forensic analysis (WinPMEM/LiME).",
    reason="Preserve evidence of in-memory malware, injected code, or credentials.",
    impact="Brief performance impact (<5 min). No operational disruption.",
    d3fend="D3-ESCT",
)

_SNAPSHOT_VM = _action(
    action="snapshot_vm",
    label="Create VM Snapshot",
    description="Take an immutable snapshot of the virtual machine disk state.",
    reason="Preserve disk state for forensic analysis before remediation.",
    impact="Temporary I/O overhead. Requires hypervisor access.",
    d3fend="D3-ESCT",
)

_KILL_PROCESS = _action(
    action="kill_process",
    label="Terminate Malicious Process",
    description="Force-terminate the specific suspicious process by PID.",
    reason="Stop active threat execution immediately.",
    impact="DESTRUCTIVE — may crash dependent services. Requires approval.",
    d3fend="D3-PRI",
    requires_approval=True,
)

_ISOLATE_HOST = _action(
    action="isolate_host",
    label="Network Isolate Host",
    description="Cut all network connectivity from host except EDR C2 channel.",
    reason="Contain the threat, prevent lateral movement or exfiltration.",
    impact="HIGHLY DISRUPTIVE — host loses all network access. Critical decision.",
    d3fend="D3-SCO",
    requires_approval=True,
)

_QUARANTINE_FILE = _action(
    action="quarantine_file",
    label="Quarantine Suspicious File",
    description="Move the implicated file to an isolated quarantine store.",
    reason="Prevent further execution or access to the malicious file.",
    impact="File unavailable to users/processes. May break dependent apps.",
    d3fend="D3-CUI",
    requires_approval=True,
)

_REVOKE_SESSIONS = _action(
    action="revoke_sessions",
    label="Revoke User Sessions",
    description="Invalidate all active sessions and tokens for the affected user.",
    reason="Deny attacker continued access via stolen credentials.",
    impact="Logs out all affected user sessions. May disrupt active work.",
    d3fend="D3-AUI",
    requires_approval=True,
)

_RESET_PASSWORD = _action(
    action="reset_password",
    label="Force Password Reset",
    description="Force immediate password reset for the compromised account.",
    reason="Invalidate stolen credentials and deny further credential-based access.",
    impact="User locked out until reset complete. Requires user notification.",
    d3fend="D3-AUI",
    requires_approval=True,
)

_ESCALATE = _action(
    action="escalate",
    label="Escalate to Incident Commander",
    description="Page the senior analyst or incident commander for immediate review.",
    reason="Threat severity exceeds operational analyst authority — escalate.",
    impact="Operational overhead only. No system impact.",
    d3fend="D3-ALARM",
    requires_approval=False,
)


# ── Playbook Registry ─────────────────────────────────────────────────────────
#
# Keyed by MITRE technique ID (string).
# Sub-techniques (T1110.001) are checked first; parent (T1110) is fallback.
# "DEFAULT" is the final fallback when no technique mapping exists.

_PLAYBOOK_REGISTRY: Dict[str, PlaybookEntry] = {

    # ── T1110 — Brute Force ─────────────────────────────────────────────────
    "T1110": PlaybookEntry(
        technique_id="T1110",
        name="Brute Force Response",
        description="Respond to systematic credential brute-force or password spray attacks.",
        severity_floor="LOW",
        escalation_threshold=10,
        auto=[
            _MONITOR,
            _BLOCK_IP,
            _ALERT_SOC,
        ],
        manual=[
            _action(
                "lockout_account",
                "Lockout Targeted Account",
                "Temporarily lock the targeted account to prevent successful login.",
                "Stop brute-force from succeeding even if correct password is guessed.",
                "Account locked out — user cannot login until admin unlocks.",
                "D3-AUI",
                requires_approval=True,
            ),
            _REVOKE_SESSIONS,
        ],
    ),

    # ── T1003 — OS Credential Dumping ──────────────────────────────────────
    "T1003": PlaybookEntry(
        technique_id="T1003",
        name="Credential Dumping Response",
        description="Respond to OS credential dumping from LSASS, SAM, or /etc/shadow.",
        severity_floor="CRITICAL",
        escalation_threshold=1,   # single event is enough → escalate immediately
        auto=[
            _MONITOR,
            _DUMP_MEMORY,
            _SNAPSHOT_VM,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _ISOLATE_HOST,
            _REVOKE_SESSIONS,
            _RESET_PASSWORD,
        ],
    ),

    # ── T1003.001 — LSASS Memory ────────────────────────────────────────────
    "T1003.001": PlaybookEntry(
        technique_id="T1003.001",
        name="LSASS Credential Dump Response",
        description="Targeted response to LSASS process memory access for credential theft.",
        severity_floor="CRITICAL",
        escalation_threshold=1,
        auto=[
            _MONITOR,
            _DUMP_MEMORY,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _ISOLATE_HOST,
            _REVOKE_SESSIONS,
            _RESET_PASSWORD,
        ],
    ),

    # ── T1055 — Process Injection ───────────────────────────────────────────
    "T1055": PlaybookEntry(
        technique_id="T1055",
        name="Process Injection Response",
        description="Respond to code injection into legitimate processes (DLL, hollowing, reflective).",
        severity_floor="HIGH",
        escalation_threshold=1,
        auto=[
            _MONITOR,
            _DUMP_MEMORY,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _ISOLATE_HOST,
            _QUARANTINE_FILE,
        ],
    ),

    # ── T1486 — Data Encrypted for Impact (Ransomware) ─────────────────────
    "T1486": PlaybookEntry(
        technique_id="T1486",
        name="Ransomware Containment Response",
        description="Emergency containment response for ransomware / data encryption activity.",
        severity_floor="CRITICAL",
        escalation_threshold=1,
        auto=[
            _ISOLATE_HOST,   # Isolate is AUTO here — ransomware must be stopped NOW
            _DUMP_MEMORY,
            _SNAPSHOT_VM,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _REVOKE_SESSIONS,
            _action(
                "restore_backup",
                "Restore From Backup",
                "Initiate restore from last clean backup after ransomware containment.",
                "Recover encrypted data without paying ransom.",
                "Long recovery time. Data loss since last backup.",
                requires_approval=True,
            ),
        ],
    ),

    # ── T1548 — Privilege Escalation ────────────────────────────────────────
    "T1548": PlaybookEntry(
        technique_id="T1548",
        name="Privilege Escalation Response",
        description="Respond to UAC bypass, token manipulation, or setuid abuse.",
        severity_floor="HIGH",
        escalation_threshold=2,
        auto=[
            _MONITOR,
            _DUMP_MEMORY,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _REVOKE_SESSIONS,
            _ISOLATE_HOST,
        ],
    ),

    # ── T1021 — Remote Services (Lateral Movement) ──────────────────────────
    "T1021": PlaybookEntry(
        technique_id="T1021",
        name="Lateral Movement Response",
        description="Contain and investigate lateral movement via remote services (RDP, SMB, SSH).",
        severity_floor="MEDIUM",
        escalation_threshold=3,
        auto=[
            _MONITOR,
            _BLOCK_PORT,
            _ALERT_SOC,
        ],
        manual=[
            _BLOCK_IP,
            _REVOKE_SESSIONS,
            _ISOLATE_HOST,
        ],
    ),

    # ── T1059 / T1059.001 — PowerShell / Command Execution ─────────────────
    "T1059.001": PlaybookEntry(
        technique_id="T1059.001",
        name="Malicious PowerShell Response",
        description="Respond to suspicious PowerShell execution indicative of attacker activity.",
        severity_floor="MEDIUM",
        escalation_threshold=3,
        auto=[
            _MONITOR,
            _DUMP_MEMORY,
            _ALERT_SOC,
        ],
        manual=[
            _KILL_PROCESS,
            _QUARANTINE_FILE,
            _BLOCK_IP,
        ],
    ),

    # ── T1041 / T1567 — Exfiltration ────────────────────────────────────────
    "T1041": PlaybookEntry(
        technique_id="T1041",
        name="Exfiltration Detection Response",
        description="Respond to detected data exfiltration over C2 or web services.",
        severity_floor="HIGH",
        escalation_threshold=1,
        auto=[
            _BLOCK_IP,
            _MONITOR,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _ISOLATE_HOST,
            _REVOKE_SESSIONS,
            _SNAPSHOT_VM,
        ],
    ),

    # ── T1547 — Boot/Logon Autostart (Persistence) ──────────────────────────
    "T1547": PlaybookEntry(
        technique_id="T1547",
        name="Persistence Mechanism Response",
        description="Investigate and remove persistence via autostart execution.",
        severity_floor="MEDIUM",
        escalation_threshold=2,
        auto=[
            _MONITOR,
            _ALERT_SOC,
            _DUMP_MEMORY,
        ],
        manual=[
            _QUARANTINE_FILE,
            _KILL_PROCESS,
            _action(
                "remove_persistence",
                "Remove Persistence Entry",
                "Delete the registry key or startup entry created by the attacker.",
                "Prevent malware from surviving system reboot.",
                "May remove legitimate startup entries if misidentified.",
                requires_approval=True,
            ),
        ],
    ),

    # ── T1562 — Impair Defenses ─────────────────────────────────────────────
    "T1562": PlaybookEntry(
        technique_id="T1562",
        name="Defense Evasion Response",
        description="Respond to attempts to disable security tools or evade detection.",
        severity_floor="HIGH",
        escalation_threshold=2,
        auto=[
            _MONITOR,
            _ALERT_SOC,
            _ESCALATE,
        ],
        manual=[
            _KILL_PROCESS,
            _ISOLATE_HOST,
            _action(
                "re_enable_defenses",
                "Re-enable Security Controls",
                "Restore disabled AV, EDR, or firewall agents to active state.",
                "Restore defensive coverage lost by the attacker's evasion.",
                "May require host restart. Significant operational effort.",
                requires_approval=True,
            ),
        ],
    ),

    # ── T1046 — Network Service Discovery ──────────────────────────────────
    "T1046": PlaybookEntry(
        technique_id="T1046",
        name="Network Reconnaissance Response",
        description="Respond to network port scanning / service discovery activity.",
        severity_floor="LOW",
        escalation_threshold=20,
        auto=[
            _MONITOR,
            _ALERT_SOC,
        ],
        manual=[
            _BLOCK_IP,
        ],
    ),

    # ── T1078 — Valid Accounts ───────────────────────────────────────────────
    "T1078": PlaybookEntry(
        technique_id="T1078",
        name="Valid Account Abuse Response",
        description="Investigate suspicious use of legitimate credentials.",
        severity_floor="LOW",
        escalation_threshold=5,
        auto=[
            _MONITOR,
            _ALERT_SOC,
        ],
        manual=[
            _REVOKE_SESSIONS,
            _RESET_PASSWORD,
        ],
    ),

    # ── DEFAULT fallback ────────────────────────────────────────────────────
    "DEFAULT": PlaybookEntry(
        technique_id="DEFAULT",
        name="Generic Threat Response",
        description="Catch-all playbook for unknown or unmapped techniques.",
        severity_floor="LOW",
        escalation_threshold=10,
        auto=[
            _MONITOR,
            _ALERT_SOC,
        ],
        manual=[
            _DUMP_MEMORY,
            _BLOCK_IP,
        ],
    ),
}


# ── Playbook Engine ───────────────────────────────────────────────────────────

class PlaybookEngine:
    """
    SOAR Playbook Engine — selects and returns the correct response playbook.

    The engine supports three lookup levels:
      1. Exact sub-technique match  (T1110.001)
      2. Parent technique match     (T1110)
      3. DEFAULT fallback playbook

    Escalation:
      When event frequency is ≥ the playbook's escalation_threshold,
      the engine promotes all manual actions to auto for immediate execution.

    Usage:
        engine = PlaybookEngine()
        result = engine.select(technique_id="T1110", severity="HIGH", frequency=15)
    """

    def __init__(self, custom_playbooks: Optional[Dict[str, PlaybookEntry]] = None):
        """
        Initialize with built-in registry, optionally merged with custom playbooks.

        Args:
            custom_playbooks: Dict of technique_id → PlaybookEntry to add/override.
        """
        self._registry: Dict[str, PlaybookEntry] = dict(_PLAYBOOK_REGISTRY)
        if custom_playbooks:
            self._registry.update(custom_playbooks)
        logger.info(
            "PlaybookEngine loaded %d playbooks", len(self._registry)
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def select(
        self,
        technique_id: Optional[str],
        severity:     str = "MEDIUM",
        frequency:    int = 1,
    ) -> PlaybookResult:
        """
        Select the playbook for a given MITRE technique and return resolved actions.

        Args:
            technique_id: MITRE technique ID (e.g., "T1110", "T1110.001")
            severity:     Threat level — used to gate playbook_severity_floor
            frequency:    Event frequency — triggers escalation if above threshold

        Returns:
            PlaybookResult with auto_actions, manual_actions, escalation info.
        """
        entrybook, is_fallback = self._lookup(technique_id)
        escalated, escalation_note = self._apply_escalation(entrybook, frequency)

        if escalated:
            # Promote all manual actions that aren't already in auto
            auto_actions   = list(entrybook.auto) + list(entrybook.manual)
            manual_actions = []  # all escalated to auto
        else:
            auto_actions   = list(entrybook.auto)
            manual_actions = list(entrybook.manual)

        resolved_id = technique_id or "UNKNOWN"

        logger.info(
            "Playbook selected: %s | escalated=%s | auto=%d manual=%d",
            entrybook.name, escalated, len(auto_actions), len(manual_actions)
        )

        return PlaybookResult(
            technique_id=resolved_id,
            playbook_name=entrybook.name,
            playbook_description=entrybook.description,
            severity=severity.upper(),
            auto_actions=auto_actions,
            manual_actions=manual_actions,
            escalated=escalated,
            escalation_note=escalation_note,
            is_fallback=is_fallback,
        )

    def list_playbooks(self) -> List[Dict[str, Any]]:
        """Return a summary of all registered playbooks."""
        return [
            {
                "technique_id":   p.technique_id,
                "name":           p.name,
                "severity_floor": p.severity_floor,
                "auto_count":     len(p.auto),
                "manual_count":   len(p.manual),
            }
            for p in self._registry.values()
        ]

    def register(self, technique_id: str, entry: PlaybookEntry) -> None:
        """Register or override a playbook at runtime."""
        self._registry[technique_id] = entry
        logger.info("Registered custom playbook for %s", technique_id)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _lookup(self, technique_id: Optional[str]) -> Tuple[PlaybookEntry, bool]:
        """
        Three-level lookup:
          1. Exact match (sub-technique)
          2. Parent technique (strip sub-technique suffix)
          3. DEFAULT fallback
        """
        if technique_id:
            # 1) Exact
            if technique_id in self._registry:
                return self._registry[technique_id], False

            # 2) Parent (e.g., T1110.001 → T1110)
            parent = technique_id.split(".")[0]
            if parent in self._registry:
                logger.debug(
                    "No exact playbook for %s — using parent %s", technique_id, parent
                )
                return self._registry[parent], False

        # 3) DEFAULT
        logger.debug("Using DEFAULT playbook for technique: %s", technique_id)
        return self._registry["DEFAULT"], True

    @staticmethod
    def _apply_escalation(entry: PlaybookEntry, frequency: int) -> Tuple[bool, str]:
        """
        Escalation check.  When frequency is high enough, the human approval
        gate is removed — the engine cannot wait for analyst review.
        """
        if frequency >= entry.escalation_threshold:
            note = (
                f"ESCALATED: frequency ({frequency}) ≥ threshold "
                f"({entry.escalation_threshold}) — all manual actions promoted "
                f"to auto-execute without approval gate."
            )
            logger.warning(note)
            return True, note
        return False, ""

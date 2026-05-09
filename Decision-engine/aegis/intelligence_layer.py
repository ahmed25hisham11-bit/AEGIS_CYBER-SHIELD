"""
intelligence_layer.py — AEGIS Business-Aware Decision Intelligence
===================================================================
Responsibility:
  Sit between the Risk Engine and Playbook Engine and apply a structured
  rule engine that combines MITRE technique + asset tier + behavioral
  signals to make BUSINESS-AWARE forced decisions.

The key insight:
  T1486 (Ransomware) on a workstation  → HIGH severity, standard playbook
  T1486 (Ransomware) on a CRITICAL DC  → CRITICAL override, force isolation NOW

This layer answers the question: "Given what we know about this specific
asset and this specific technique combination, what do business/operational
rules DEMAND we do — regardless of the raw risk score?"

Architecture:
  ┌─────────────────────────────────────────────────────────────────────┐
  │ BusinessRule {                                                      │
  │   name, priority, condition_fn → bool                              │
  │   forced_actions  : List[str]  ← must execute (no approval gate)   │
  │   score_delta     : float      ← added to risk score               │
  │   threat_override : Optional[str]  ← force to CRITICAL/HIGH        │
  │   force_isolation : bool       ← network-isolate the host          │
  │   force_escalation: bool       ← page incident commander           │
  │   approval_bypass : bool       ← skip human gate on all actions    │
  │   reasoning       : str        ← human-readable business rationale │
  │ }                                                                   │
  └─────────────────────────────────────────────────────────────────────┘

  IntelligenceLayer.evaluate(risk, ctx) → IntelligenceDecision
    • Evaluates ALL rules (not just first match)
    • Cumulative: multiple rules can fire simultaneously
    • forced_actions are deduplicated
    • score_delta is summed across all fired rules
    • threat_override takes the highest severity fired

Rules are evaluated in descending priority order.
Higher-priority rules run first; lower-priority rules still fire
unless explicitly blocked by the condition.

No external APIs. Fully local.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from aegis.event_processor import EventContext
from aegis.risk_engine import RiskResult

logger = logging.getLogger("aegis.intelligence_layer")

# ── Severity ordering ─────────────────────────────────────────────────────────

_SEV_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

def _sev_max(a: Optional[str], b: str) -> str:
    """Return the higher of two severity strings."""
    if a is None:
        return b
    return a if _SEV_ORDER.get(a, 0) >= _SEV_ORDER.get(b, 0) else b


# ── Data Models ───────────────────────────────────────────────────────────────

@dataclass
class BusinessRule:
    """
    A single business-aware decision rule.

    Fields:
      name             – Unique rule name (used in audit trail)
      priority         – Evaluation order (higher = runs first)
      condition        – Callable(risk, ctx) → bool
      reasoning        – Human-readable business justification
      forced_actions   – Actions that bypass the standard playbook gate
      score_delta      – Points added to the risk score when rule fires
      threat_override  – Force severity to this level when rule fires
      force_isolation  – Host must be network-isolated immediately
      force_escalation – Incident commander must be paged
      approval_bypass  – Remove human approval gate for all actions
    """
    name:            str
    priority:        int
    condition:       Callable[[RiskResult, EventContext], bool]
    reasoning:       str
    forced_actions:  List[str]        = field(default_factory=list)
    score_delta:     float            = 0.0
    threat_override: Optional[str]    = None
    force_isolation: bool             = False
    force_escalation: bool            = False
    approval_bypass:  bool            = False

    def evaluate(self, risk: RiskResult, ctx: EventContext) -> bool:
        """Run the condition predicate safely."""
        try:
            return self.condition(risk, ctx)
        except Exception as e:
            logger.warning("Rule '%s' condition raised: %s", self.name, e)
            return False


@dataclass
class IntelligenceDecision:
    """
    Output of the IntelligenceLayer — the business-aware verdict.

    Consumed by DecisionEngine._build_output() to override/augment
    the base playbook decision.
    """
    # Which rules fired
    rules_fired:       List[str]

    # Aggregated forced actions (deduplicated, ordered by urgency)
    forced_actions:    List[str]

    # Score adjustments
    score_delta:       float           # total delta to add to risk score
    adjusted_score:    int             # clamped final score after delta

    # Overrides
    threat_level_override: Optional[str]  # None = no override

    # Hard flags
    force_isolation:   bool
    force_escalation:  bool
    approval_bypass:   bool

    # Explainability
    reasoning:         List[str]       # ordered by rule priority

    # Was any rule fired at all?
    any_rule_fired:    bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rules_fired":          self.rules_fired,
            "forced_actions":       self.forced_actions,
            "score_delta":          round(self.score_delta, 1),
            "adjusted_score":       self.adjusted_score,
            "threat_level_override": self.threat_level_override,
            "force_isolation":      self.force_isolation,
            "force_escalation":     self.force_escalation,
            "approval_bypass":      self.approval_bypass,
            "reasoning":            self.reasoning,
            "any_rule_fired":       self.any_rule_fired,
        }


# ── Condition helpers (reusable building blocks) ──────────────────────────────

def _has_technique(risk: RiskResult, *technique_prefixes: str) -> bool:
    """True if any of the given technique IDs is in the matched techniques."""
    for t in risk.all_techniques:
        for prefix in technique_prefixes:
            if t.id.startswith(prefix):
                return True
    return False

def _asset_is(ctx: EventContext, *tiers: str) -> bool:
    """True if asset tier matches any of the given tiers."""
    return ctx.asset_tier.upper() in [t.upper() for t in tiers]

def _score_gte(risk: RiskResult, threshold: int) -> bool:
    return risk.score >= threshold

def _frequency_gte(ctx: EventContext, n: int) -> bool:
    return ctx.frequency >= n


# ── Business Rule Registry ────────────────────────────────────────────────────
#
# Rules are evaluated in priority order (highest first).
# All matching rules fire — they are cumulative, not exclusive.
#
# Priority tiers:
#   100–90 : Absolute overrides (ransomware, LSASS on DC)
#   89–70  : Critical asset + dangerous technique
#   69–50  : High-value asset risks
#   49–30  : Behavioral pattern triggers
#   29–10  : Score-based business rules
#   9–1    : Low-priority informational enrichment

BUSINESS_RULES: List[BusinessRule] = [

    # ── Priority 100: Ransomware on CRITICAL asset ──────────────────────────
    BusinessRule(
        name="RANSOMWARE_ON_CRITICAL_ASSET",
        priority=100,
        condition=lambda r, c: (
            _has_technique(r, "T1486", "T1490") and _asset_is(c, "CRITICAL")
        ),
        reasoning=(
            "BUSINESS RULE [P100]: Ransomware (T1486/T1490) detected on a "
            "CRITICAL asset (DC/Server/DB/Gateway). Data encryption on critical "
            "infrastructure causes catastrophic business impact. "
            "Immediate network isolation is MANDATORY — cannot wait for approval."
        ),
        forced_actions=["isolate_host", "dump_memory", "snapshot_vm",
                        "kill_process", "escalate"],
        score_delta=20.0,
        threat_override="CRITICAL",
        force_isolation=True,
        force_escalation=True,
        approval_bypass=True,
    ),

    # ── Priority 99: Ransomware on any HIGH-value asset ─────────────────────
    BusinessRule(
        name="RANSOMWARE_ON_HIGH_ASSET",
        priority=99,
        condition=lambda r, c: (
            _has_technique(r, "T1486", "T1490") and _asset_is(c, "HIGH")
        ),
        reasoning=(
            "BUSINESS RULE [P99]: Ransomware on a HIGH-value dev/staging/ops asset. "
            "Isolation required to prevent lateral spread to production. "
            "Approval gate bypassed — speed is critical to minimize blast radius."
        ),
        forced_actions=["isolate_host", "dump_memory", "escalate", "kill_process"],
        score_delta=15.0,
        threat_override="CRITICAL",
        force_isolation=True,
        force_escalation=True,
        approval_bypass=True,
    ),

    # ── Priority 98: LSASS credential dump on Domain Controller ─────────────
    BusinessRule(
        name="LSASS_DUMP_ON_DOMAIN_CONTROLLER",
        priority=98,
        condition=lambda r, c: (
            _has_technique(r, "T1003") and
            _asset_is(c, "CRITICAL") and
            any(kw in c.event.host for kw in ["dc", "ad", "domain"])
        ),
        reasoning=(
            "BUSINESS RULE [P98]: Credential dump (T1003) on a Domain Controller. "
            "LSASS on a DC exposes ALL domain credentials — every privileged account, "
            "service account, and Kerberos secret. Complete domain compromise is "
            "imminent. Immediate isolation and session revocation are non-negotiable."
        ),
        forced_actions=["isolate_host", "dump_memory", "revoke_sessions",
                        "reset_password", "escalate"],
        score_delta=25.0,
        threat_override="CRITICAL",
        force_isolation=True,
        force_escalation=True,
        approval_bypass=True,
    ),

    # ── Priority 97: Process Injection on CRITICAL asset ────────────────────
    BusinessRule(
        name="PROCESS_INJECTION_CRITICAL",
        priority=97,
        condition=lambda r, c: (
            _has_technique(r, "T1055") and _asset_is(c, "CRITICAL")
        ),
        reasoning=(
            "BUSINESS RULE [P97]: Process injection (T1055) on critical infrastructure. "
            "In-memory code execution on a critical server bypasses all file-based "
            "controls. Memory forensics must be captured BEFORE process termination "
            "to preserve evidence. Isolation prevents lateral spread."
        ),
        forced_actions=["dump_memory", "isolate_host", "kill_process", "escalate"],
        score_delta=18.0,
        threat_override="CRITICAL",
        force_isolation=True,
        force_escalation=True,
        approval_bypass=False,   # Memory dump auto; isolation requires approval
    ),

    # ── Priority 95: Privilege escalation on payment/finance/HR assets ───────
    BusinessRule(
        name="PRIVESC_ON_REGULATED_ASSET",
        priority=95,
        condition=lambda r, c: (
            _has_technique(r, "T1548", "T1134") and
            any(kw in c.event.host for kw in
                ["finance", "hr", "payroll", "payment", "erp", "pci", "hipaa"])
        ),
        reasoning=(
            "BUSINESS RULE [P95]: Privilege escalation on a REGULATED system "
            "(finance/HR/payroll/PCI/HIPAA). Compliance frameworks (PCI-DSS §10, "
            "HIPAA §164.312) mandate immediate containment and audit trail "
            "preservation. Regulatory reporting may be required within 72 hours."
        ),
        forced_actions=["dump_memory", "revoke_sessions", "snapshot_vm",
                        "escalate", "alert_compliance_team"],
        score_delta=15.0,
        threat_override="CRITICAL",
        force_isolation=False,
        force_escalation=True,
        approval_bypass=False,
    ),

    # ── Priority 90: Full kill-chain on CRITICAL asset ───────────────────────
    BusinessRule(
        name="KILL_CHAIN_ON_CRITICAL_ASSET",
        priority=90,
        condition=lambda r, c: (
            c.chain_is_attack and _asset_is(c, "CRITICAL")
        ),
        reasoning=(
            f"BUSINESS RULE [P90]: Multi-stage attack chain confirmed on a CRITICAL "
            f"asset. Coordinated kill-chain patterns indicate an APT or sophisticated "
            f"actor — not a misconfiguration or false positive. Full containment "
            f"protocol activated. Threat hunting team must be engaged."
        ),
        forced_actions=["isolate_host", "dump_memory", "snapshot_vm",
                        "escalate", "block_ip"],
        score_delta=12.0,
        threat_override="CRITICAL",
        force_isolation=True,
        force_escalation=True,
        approval_bypass=False,
    ),

    # ── Priority 85: Lateral movement toward critical infrastructure ─────────
    BusinessRule(
        name="LATERAL_MOVEMENT_TOWARD_CRITICAL",
        priority=85,
        condition=lambda r, c: (
            _has_technique(r, "T1021", "T1550") and
            _asset_is(c, "CRITICAL", "HIGH") and
            c.event.dest_ip is not None
        ),
        reasoning=(
            "BUSINESS RULE [P85]: Lateral movement (T1021/T1550) targeting critical "
            "or high-value infrastructure. Attacker pivoting toward core systems "
            "must be stopped at the network layer before they reach privileged assets. "
            "Block before propagation — not after."
        ),
        forced_actions=["block_port", "block_ip", "alert_soc"],
        score_delta=10.0,
        threat_override="HIGH",
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),

    # ── Priority 80: Credential dump → exfil sequence ───────────────────────
    BusinessRule(
        name="CRED_DUMP_FOLLOWED_BY_EXFIL",
        priority=80,
        condition=lambda r, c: (
            _has_technique(r, "T1003", "T1041", "T1567") and
            "data_exfiltration" in c.recent_chain and
            "credential_dump" in c.recent_chain
        ),
        reasoning=(
            "BUSINESS RULE [P80]: Credential dump followed by data exfiltration "
            "detected in the recent event chain. This two-step pattern strongly "
            "indicates active data theft following credential compromise. "
            "Block outbound immediately and revoke all active sessions."
        ),
        forced_actions=["block_ip", "revoke_sessions", "dump_memory", "escalate"],
        score_delta=15.0,
        threat_override="CRITICAL",
        force_isolation=False,
        force_escalation=True,
        approval_bypass=False,
    ),

    # ── Priority 75: Brute force burst against CRITICAL asset ────────────────
    BusinessRule(
        name="BRUTE_FORCE_BURST_CRITICAL",
        priority=75,
        condition=lambda r, c: (
            _has_technique(r, "T1110") and
            c.frequency_burst and
            _asset_is(c, "CRITICAL")
        ),
        reasoning=(
            "BUSINESS RULE [P75]: Automated brute-force burst against a CRITICAL "
            "asset. High-frequency automated attacks against DCs or servers "
            "bypass standard lockout policies. Immediate IP block + account lockout "
            "is required before a successful credential spray achieves access."
        ),
        forced_actions=["block_ip", "lockout_account", "alert_soc"],
        score_delta=8.0,
        threat_override="HIGH",
        force_isolation=False,
        force_escalation=False,
        approval_bypass=True,   # Speed matters for brute-force
    ),

    # ── Priority 70: Defense evasion at CRITICAL severity ───────────────────
    BusinessRule(
        name="DEFENSE_EVASION_HIGH_SCORE",
        priority=70,
        condition=lambda r, c: (
            _has_technique(r, "T1562", "T1070", "T1055") and
            _score_gte(r, 70)
        ),
        reasoning=(
            "BUSINESS RULE [P70]: Defense evasion technique with high risk score. "
            "Disabling security controls or hiding artifacts at this severity "
            "indicates an attacker actively working to maintain persistence and "
            "blind the SOC. Security tools must be re-enabled and forensic "
            "evidence captured before logs are further destroyed."
        ),
        forced_actions=["dump_memory", "snapshot_vm", "alert_soc"],
        score_delta=5.0,
        threat_override=None,
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),

    # ── Priority 65: Off-hours activity on CRITICAL asset ───────────────────
    BusinessRule(
        name="OFF_HOURS_CRITICAL_ASSET",
        priority=65,
        condition=lambda r, c: (
            _asset_is(c, "CRITICAL") and
            _score_gte(r, 40) and
            _is_off_hours(c.event.timestamp.hour)
        ),
        reasoning=(
            "BUSINESS RULE [P65]: Medium-to-high severity event on a CRITICAL "
            "asset during off-hours (22:00–06:00 local). Legitimate administrative "
            "activity rarely occurs outside business hours on core infrastructure. "
            "Off-hours + CRITICAL asset = elevated suspicion — force analyst review."
        ),
        forced_actions=["alert_soc", "monitor"],
        score_delta=7.0,
        threat_override=None,
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),

    # ── Priority 60: Service installation on production server ───────────────
    BusinessRule(
        name="SERVICE_INSTALL_PROD_SERVER",
        priority=60,
        condition=lambda r, c: (
            c.event.event_type == "service_installation" and
            any(kw in c.event.host for kw in ["prod", "prd", "srv", "server"])
        ),
        reasoning=(
            "BUSINESS RULE [P60]: New service installed on a production server. "
            "Change management policy requires all service installations on "
            "production systems to be authorized via a change ticket. "
            "Unauthorized service installation is a critical compliance violation "
            "and a common persistence mechanism (T1543.003)."
        ),
        forced_actions=["alert_soc", "snapshot_vm"],
        score_delta=5.0,
        threat_override="HIGH",
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),

    # ── Priority 50: Repeated failed logins from same IP across hosts ────────
    BusinessRule(
        name="CROSS_HOST_CREDENTIAL_SPRAY",
        priority=50,
        condition=lambda r, c: (
            _has_technique(r, "T1110") and
            c.frequency >= 8 and
            c.event.source_ip is not None
        ),
        reasoning=(
            "BUSINESS RULE [P50]: Password spraying pattern — same source IP "
            "producing 8+ failed auth events. Password spray is designed to "
            "avoid per-account lockouts by using one password across many accounts. "
            "Source IP must be blocked at the perimeter, not just the endpoint."
        ),
        forced_actions=["block_ip", "alert_soc"],
        score_delta=6.0,
        threat_override=None,
        force_isolation=False,
        force_escalation=False,
        approval_bypass=True,
    ),

    # ── Priority 40: Any CRITICAL technique — minimum score floor ───────────
    BusinessRule(
        name="CRITICAL_TECHNIQUE_SCORE_FLOOR",
        priority=40,
        condition=lambda r, c: (
            r.primary_technique is not None and
            r.primary_technique.weight >= 0.90 and
            r.score < 60
        ),
        reasoning=(
            "BUSINESS RULE [P40]: High-weight MITRE technique (T1003/T1055/T1486) "
            "detected but raw risk score is below 60 — possibly due to single "
            "occurrence or new host with no history. Business policy mandates "
            "that critical-weight techniques ALWAYS trigger at least HIGH-level "
            "response. Score floor applied."
        ),
        forced_actions=["dump_memory", "alert_soc"],
        score_delta=15.0,
        threat_override="HIGH",
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),

    # ── Priority 30: Data exfil from any asset ───────────────────────────────
    BusinessRule(
        name="DATA_EXFILTRATION_ANY_ASSET",
        priority=30,
        condition=lambda r, c: (
            _has_technique(r, "T1041", "T1567", "T1048")
        ),
        reasoning=(
            "BUSINESS RULE [P30]: Data exfiltration technique detected on any asset. "
            "Regardless of asset tier, active exfiltration represents an ongoing "
            "data breach. Legal and compliance obligations (GDPR Article 33, "
            "PCI-DSS) may require incident reporting within 72 hours. "
            "Block outbound and preserve evidence immediately."
        ),
        forced_actions=["block_ip", "snapshot_vm", "escalate"],
        score_delta=8.0,
        threat_override="HIGH",
        force_isolation=False,
        force_escalation=True,
        approval_bypass=False,
    ),

    # ── Priority 20: Low confidence high-score — downgrade to investigate ────
    BusinessRule(
        name="LOW_CONFIDENCE_HIGH_SCORE",
        priority=20,
        condition=lambda r, c: (
            r.score >= 70 and r.confidence < 0.55
        ),
        reasoning=(
            "BUSINESS RULE [P20]: High risk score but low confidence "
            f"— indicates limited behavioral evidence. "
            "Business policy prevents automatic destructive actions (isolation, "
            "kill_process) when confidence is below 0.55. Downgrade to "
            "INVESTIGATE — force analyst review before any containment."
        ),
        forced_actions=["monitor", "alert_soc"],
        score_delta=-5.0,          # slight score reduction
        threat_override=None,
        force_isolation=False,
        force_escalation=False,
        approval_bypass=False,
    ),
]


# ── Helper: off-hours detection ───────────────────────────────────────────────

def _is_off_hours(hour_utc: int) -> bool:
    """
    Returns True if the UTC hour falls in the off-hours window (22:00–06:00 UTC).
    This is a simple heuristic — production systems should use timezone-aware
    business calendars.
    """
    return hour_utc >= 22 or hour_utc < 6


# ── Intelligence Layer ────────────────────────────────────────────────────────

class IntelligenceLayer:
    """
    Business-aware decision intelligence layer.

    Evaluates all registered BusinessRules against the current
    RiskResult + EventContext and produces an IntelligenceDecision
    that the DecisionEngine uses to override/augment the base playbook.

    Usage:
        layer    = IntelligenceLayer()
        intel    = layer.evaluate(risk_result, event_context)
        if intel.force_isolation:
            # override playbook — isolate immediately
        if intel.any_rule_fired:
            # add intel.reasoning to explanation
    """

    def __init__(self, custom_rules: Optional[List[BusinessRule]] = None):
        """
        Initialize with the built-in ruleset, optionally merged with
        custom rules (useful for organization-specific policies).

        Args:
            custom_rules: Additional BusinessRule objects to append.
                          Custom rules are sorted into the evaluation
                          order by priority along with built-in rules.
        """
        self._rules: List[BusinessRule] = list(BUSINESS_RULES)
        if custom_rules:
            self._rules.extend(custom_rules)

        # Sort by priority descending (highest priority first)
        self._rules.sort(key=lambda r: r.priority, reverse=True)

        logger.info(
            "IntelligenceLayer initialized with %d business rules",
            len(self._rules)
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def evaluate(
        self,
        risk: RiskResult,
        ctx:  EventContext,
    ) -> IntelligenceDecision:
        """
        Evaluate all business rules and return a cumulative decision.

        Args:
            risk: Output from RiskEngine.score()
            ctx:  Output from EventProcessor.process()

        Returns:
            IntelligenceDecision with all cumulative overrides applied.
        """
        fired_names:    List[str]  = []
        forced_actions: List[str]  = []
        reasoning:      List[str]  = []
        total_delta:    float      = 0.0
        threat_override: Optional[str] = None
        force_isolation  = False
        force_escalation = False
        approval_bypass  = False

        # Evaluate every rule (cumulative — not first-match)
        for rule in self._rules:
            if rule.evaluate(risk, ctx):
                fired_names.append(rule.name)
                reasoning.append(rule.reasoning)
                total_delta += rule.score_delta

                # Merge forced actions (deduplicated, preserve order)
                for action in rule.forced_actions:
                    if action not in forced_actions:
                        forced_actions.append(action)

                # Severity: keep highest
                if rule.threat_override:
                    threat_override = _sev_max(threat_override, rule.threat_override)

                # Boolean flags: any True wins
                if rule.force_isolation:   force_isolation   = True
                if rule.force_escalation:  force_escalation  = True
                if rule.approval_bypass:   approval_bypass   = True

                logger.info(
                    "Business rule FIRED: %s (delta=%.1f, override=%s, isolate=%s)",
                    rule.name, rule.score_delta, rule.threat_override, rule.force_isolation
                )

        # Compute adjusted score
        adjusted = min(max(risk.score + total_delta, 0), 100)
        adjusted_int = round(adjusted)

        any_rule_fired = len(fired_names) > 0

        if any_rule_fired:
            logger.info(
                "Intelligence summary: %d rules fired | delta=+%.1f | score %d→%d | "
                "isolate=%s escalate=%s bypass=%s",
                len(fired_names), total_delta, risk.score, adjusted_int,
                force_isolation, force_escalation, approval_bypass,
            )
        else:
            logger.debug("No business rules fired for %s/%s", ctx.event.host, ctx.event.event_type)

        return IntelligenceDecision(
            rules_fired=fired_names,
            forced_actions=forced_actions,
            score_delta=total_delta,
            adjusted_score=adjusted_int,
            threat_level_override=threat_override,
            force_isolation=force_isolation,
            force_escalation=force_escalation,
            approval_bypass=approval_bypass,
            reasoning=reasoning,
            any_rule_fired=any_rule_fired,
        )

    def list_rules(self) -> List[Dict[str, Any]]:
        """Return a summary of all registered rules for inspection."""
        return [
            {
                "name":             r.name,
                "priority":         r.priority,
                "forced_actions":   r.forced_actions,
                "score_delta":      r.score_delta,
                "threat_override":  r.threat_override,
                "force_isolation":  r.force_isolation,
                "force_escalation": r.force_escalation,
                "approval_bypass":  r.approval_bypass,
            }
            for r in self._rules
        ]

    def register_rule(self, rule: BusinessRule) -> None:
        """Register a new rule at runtime and re-sort by priority."""
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority, reverse=True)
        logger.info("Custom rule registered: %s (priority=%d)", rule.name, rule.priority)

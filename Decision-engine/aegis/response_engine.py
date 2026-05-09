"""
response_engine.py — AEGIS Response Execution & Orchestration Engine
=====================================================================
Responsibility:
  Execute SOAR actions from playbooks with comprehensive logging,
  feedback loops, and anomaly detection capabilities.

Features:
  - Simulate action execution (mock functions for safe testing)
  - Log all actions with timestamps, status, and outcomes
  - Feedback loop: track repeating attacks and escalate risk
  - Anomaly detection placeholder for ML integration
  - Action deduplication (avoid duplicate remediation)
  - Rollback capability for failed actions

Architecture:
  ActionExecution (in-memory action log)
       │
       ├─→ ResponseEngine.execute()
       │
       ├─→ [Action Executor] (mock implementations)
       │
       ├─→ [Feedback Analyzer] (detect repeats, escalate)
       │
       └─→ [Anomaly Detector] (placeholder for ML)

Output:
  ActionResult — status, outcome, metrics
  ResponseReport — aggregate of all actions taken
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

# Feedback Learning Loop Integration
try:
    from aegis.feedback_learning_loop import (
        ActionFeedback, FeedbackLearningLoop, ActionOutcomeType,
        create_feedback_learning_loop
    )
    FEEDBACK_LEARNING_AVAILABLE = True
except ImportError:
    FEEDBACK_LEARNING_AVAILABLE = False

logger = logging.getLogger("aegis.response_engine")


# ── Asset Profile Registry ────────────────────────────────────────────────────

@dataclass(frozen=True)
class AssetProfile:
    """
    Structured asset definition for dynamic threshold computation.

    Fields:
        asset_role     — Machine-readable role (e.g. 'domain_controller')
        display_name   — Human-readable label shown in logs and audit trail
        criticality    — 0.0 (disposable) → 1.0 (irreplaceable / existential)
        protected      — If True, auto-isolation is ALWAYS blocked (manual-only)
        owner_team     — Owning team for escalation routing

    Threshold formula (applied per-action):
        effective_threshold = base_threshold + criticality * CRITICALITY_BOOST

    A higher criticality → higher confidence bar → less aggressive automation.
    At criticality=1.0 a boost of 0.20 raises the isolation bar from 0.80→1.00,
    making auto-isolation mathematically impossible on existential assets.
    """
    asset_role:   str
    display_name: str
    criticality:  float   # 0.0 – 1.0
    protected:    bool    # True = never auto-isolate regardless of score
    owner_team:   str = "SOC"

    def compute_kill_threshold(self, base: float = 0.65, boost: float = 0.20) -> float:
        """Effective confidence threshold for kill_process on this asset."""
        return min(base + self.criticality * boost, 1.0)

    def compute_isolate_threshold(self, base: float = 0.80, boost: float = 0.20) -> float:
        """Effective confidence threshold for isolate_host on this asset."""
        return min(base + self.criticality * boost, 1.0)

    def compute_risk_threshold(self, base: int = 60, boost: int = 30) -> int:
        """Effective risk-score floor for destructive actions on this asset."""
        return min(int(base + self.criticality * boost), 100)


# ── Built-in Asset Registry ───────────────────────────────────────────────────
# Keys are lowercase hostname keywords.  Lookup order: exact → first-match.
# Add org-specific entries at runtime via ResponseEngine.register_asset().

ASSET_REGISTRY: Dict[str, AssetProfile] = {
    # ── Tier 0: Existential infrastructure ──────────────────────────────
    "domain_controller": AssetProfile(
        asset_role   = "domain_controller",
        display_name = "Active Directory Domain Controller",
        criticality  = 0.95,
        protected    = True,
        owner_team   = "Infrastructure",
    ),
    "root_ca": AssetProfile(
        asset_role   = "pki_root_ca",
        display_name = "PKI Root Certificate Authority",
        criticality  = 1.0,
        protected    = True,
        owner_team   = "Security",
    ),
    "hsm": AssetProfile(
        asset_role   = "hardware_security_module",
        display_name = "Hardware Security Module",
        criticality  = 1.0,
        protected    = True,
        owner_team   = "Security",
    ),
    # ── Tier 1: Critical business systems ───────────────────────────────
    "payment_gateway": AssetProfile(
        asset_role   = "payment_gateway",
        display_name = "Payment Processing Gateway",
        criticality  = 0.90,
        protected    = True,
        owner_team   = "Finance",
    ),
    "prod_db": AssetProfile(
        asset_role   = "production_database",
        display_name = "Production Database Server",
        criticality  = 0.88,
        protected    = True,
        owner_team   = "DBA",
    ),
    "erp": AssetProfile(
        asset_role   = "erp_system",
        display_name = "ERP / Business System",
        criticality  = 0.85,
        protected    = True,
        owner_team   = "Operations",
    ),
    # ── Tier 2: High-value operations ───────────────────────────────────
    "prod_server": AssetProfile(
        asset_role   = "production_server",
        display_name = "Production Application Server",
        criticality  = 0.75,
        protected    = False,
        owner_team   = "DevOps",
    ),
    "siem": AssetProfile(
        asset_role   = "siem_platform",
        display_name = "SIEM / Security Monitoring",
        criticality  = 0.80,
        protected    = True,
        owner_team   = "SOC",
    ),
    "backup_server": AssetProfile(
        asset_role   = "backup_server",
        display_name = "Backup & Recovery Server",
        criticality  = 0.70,
        protected    = False,
        owner_team   = "Infrastructure",
    ),
    # ── Tier 3: Standard endpoints ───────────────────────────────────────
    "workstation": AssetProfile(
        asset_role   = "workstation",
        display_name = "User Workstation",
        criticality  = 0.30,
        protected    = False,
        owner_team   = "IT",
    ),
    "dev_station": AssetProfile(
        asset_role   = "developer_workstation",
        display_name = "Developer Workstation",
        criticality  = 0.40,
        protected    = False,
        owner_team   = "Engineering",
    ),
    # ── Tier 4: Unknown / default (used when no profile matches) ─────────
    "_default": AssetProfile(
        asset_role   = "unknown",
        display_name = "Unknown Asset",
        criticality  = 0.50,
        protected    = False,
        owner_team   = "SOC",
    ),
}

# Hostname fragment → registry key mapping (fuzzy lookup table)
_HOST_KEYWORD_MAP: Dict[str, str] = {
    # Domain controllers
    "dc":     "domain_controller",   "ad":     "domain_controller",
    "domain": "domain_controller",   "ldap":   "domain_controller",
    "dc01":   "domain_controller",   "dc02":   "domain_controller",
    # Databases
    "db":     "prod_db",             "sql":    "prod_db",
    "mysql":  "prod_db",             "postgres":"prod_db",
    "oracle": "prod_db",             "mongo":  "prod_db",
    # Finance / regulated
    "payment":"payment_gateway",     "gateway":"payment_gateway",
    "finance":"payment_gateway",     "payroll":"payment_gateway",
    # ERP
    "erp":    "erp",                 "sap":    "erp",
    # Production servers
    "prod":   "prod_server",         "prd":    "prod_server",
    "srv":    "prod_server",
    # Security
    "siem":   "siem",                "splunk": "siem",
    "ca":     "root_ca",             "hsm":    "hsm",
    # Backups
    "backup": "backup_server",       "bkp":    "backup_server",
    # Endpoints
    "ws":     "workstation",         "pc":     "workstation",
    "wks":    "workstation",
    "dev":    "dev_station",         "eng":    "dev_station",
}


# ── Status Enums ──────────────────────────────────────────────────────────────

class ActionStatus(Enum):
    """Status of an action execution."""
    PENDING       = "pending"
    EXECUTING     = "executing"
    SUCCESS       = "success"
    FAILURE       = "failure"
    SKIPPED       = "skipped"        # Not applicable
    COOLDOWN      = "cooldown"       # Rate-limited due to deduplication
    REQUIRES_APPROVAL = "requires_approval"


class ActionOutcome(Enum):
    """Outcome type for explainability."""
    THREAT_CONTAINED   = "threat_contained"
    EVIDENCE_PRESERVED = "evidence_preserved"
    ESCALATION_TRIGGERED = "escalation_triggered"
    NO_EFFECT         = "no_effect"
    PARTIAL_SUCCESS   = "partial_success"
    FAILED            = "failed"


# ── Models ────────────────────────────────────────────────────────────────────

@dataclass
class ActionExecution:
    """
    Record of a single action execution.
    Captures full execution context for audit trail.
    """
    action_id:      str                 # Unique execution ID
    decision_id:    str                 # Link back to decision
    action:         str                 # Action identifier (e.g., "kill_process")
    label:          str                 # Human-readable label
    
    timestamp_queued:  datetime
    timestamp_executed: Optional[datetime] = None
    
    status:         ActionStatus = field(default=ActionStatus.PENDING)
    outcome:        Optional[ActionOutcome] = None
    
    # Execution context
    target_host:    Optional[str] = None
    target_process: Optional[str] = None
    target_ip:      Optional[str] = None
    target_user:    Optional[str] = None
    
    # Result details
    success:        bool = False
    error_message:  Optional[str] = None
    execution_time_ms: float = 0.0
    
    # Detailed metrics
    metrics:        Dict[str, Any] = field(default_factory=dict)
    
    # Reason for execution
    reason:         str = ""
    
    # Feedback signals
    is_duplicate:   bool = False
    duplicate_of:   Optional[str] = None
    requires_approval: bool = False
    approved_by:    Optional[str] = None
    approval_time:  Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id":           self.action_id,
            "decision_id":         self.decision_id,
            "action":              self.action,
            "label":               self.label,
            "timestamp_queued":    self.timestamp_queued.isoformat(),
            "timestamp_executed":  self.timestamp_executed.isoformat() if self.timestamp_executed else None,
            "status":              self.status.value,
            "outcome":             self.outcome.value if self.outcome else None,
            "target_host":         self.target_host,
            "target_process":      self.target_process,
            "target_ip":           self.target_ip,
            "target_user":         self.target_user,
            "success":             self.success,
            "error_message":       self.error_message,
            "execution_time_ms":   self.execution_time_ms,
            "metrics":             self.metrics,
            "reason":              self.reason,
            "is_duplicate":        self.is_duplicate,
            "duplicate_of":        self.duplicate_of,
            "requires_approval":   self.requires_approval,
            "approved_by":         self.approved_by,
            "approval_time":       self.approval_time.isoformat() if self.approval_time else None,
        }


@dataclass
class FeedbackSignal:
    """
    Feedback about action effectiveness or attack recurrence.
    Used to train the system and adjust risk scoring.
    """
    action_id:        str
    decision_id:      str
    signal_type:      str           # "repeat_attack", "mitigation_failed", "attack_contained"
    confidence:       float         # 0.0 – 1.0
    details:          str
    timestamp:        datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id":    self.action_id,
            "decision_id":  self.decision_id,
            "signal_type":  self.signal_type,
            "confidence":   self.confidence,
            "details":      self.details,
            "timestamp":    self.timestamp.isoformat(),
        }


@dataclass
class AnomalyData:
    """
    Anomaly detection data for ML model training.
    Placeholder for future integration with anomaly detection engines.
    """
    host:           str
    event_type:     str
    risk_score:     int
    actions_taken:  List[str]
    time_to_detect: float          # Seconds from event to decision
    time_to_respond: float         # Seconds from decision to action
    effectiveness:  float          # 0.0 – 1.0 (did it work?)
    features:       Dict[str, Any] = field(default_factory=dict)
    timestamp:      datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "host":              self.host,
            "event_type":        self.event_type,
            "risk_score":        self.risk_score,
            "actions_taken":     self.actions_taken,
            "time_to_detect":    self.time_to_detect,
            "time_to_respond":   self.time_to_respond,
            "effectiveness":     self.effectiveness,
            "features":          self.features,
            "timestamp":         self.timestamp.isoformat(),
        }


@dataclass
class ResponseReport:
    """
    Aggregate report of all actions taken for a decision.
    Summarizes success/failure, metrics, and feedback signals.
    """
    decision_id:     str
    timestamp:       datetime
    total_actions:   int
    successful:      int
    failed:          int
    skipped:         int
    pending_approval: int
    
    auto_actions_taken:   List[ActionExecution]
    manual_actions_pending: List[ActionExecution]
    
    feedback_signals: List[FeedbackSignal] = field(default_factory=list)
    anomaly_data:     Optional[AnomalyData] = None
    
    # Summary metrics
    total_time_ms:   float = 0.0
    containment_level: str = "partial"  # "none", "partial", "full"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id":           self.decision_id,
            "timestamp":             self.timestamp.isoformat(),
            "total_actions":         self.total_actions,
            "successful":            self.successful,
            "failed":                self.failed,
            "skipped":               self.skipped,
            "pending_approval":      self.pending_approval,
            "auto_actions_taken":    [a.to_dict() for a in self.auto_actions_taken],
            "manual_actions_pending": [a.to_dict() for a in self.manual_actions_pending],
            "feedback_signals":      [f.to_dict() for f in self.feedback_signals],
            "anomaly_data":          self.anomaly_data.to_dict() if self.anomaly_data else None,
            "total_time_ms":         self.total_time_ms,
            "containment_level":     self.containment_level,
        }


# ── Response Engine ───────────────────────────────────────────────────────────

class ResponseEngine:
    """
    Execute and coordinate SOAR actions.
    
    Features:
      - Mock action executors (safe for testing/demo)
      - Action deduplication
      - Feedback loop tracking
      - Anomaly detection data collection
      - Comprehensive logging
    
    Usage:
        engine = ResponseEngine()
        result = engine.execute(
            decision_id="dec-123",
            auto_actions=[...],
            manual_actions=[...],
            event_host="dc-prod-01"
        )
    """
    
    def __init__(
        self,
        enable_mock_execution: bool = True,
        enable_feedback_loop: bool = True,
        enable_anomaly_tracking: bool = True,
    ):
        """
        Initialize the response engine.
        
        Args:
            enable_mock_execution: If True, execute mock actions (safe demo mode)
            enable_feedback_loop: If True, track and analyze action feedback
            enable_anomaly_tracking: If True, collect ML-ready anomaly data
        """
        self.enable_mock_execution = enable_mock_execution
        self.enable_feedback_loop = enable_feedback_loop
        self.enable_anomaly_tracking = enable_anomaly_tracking
        
        # In-memory action history (fingerprints for dedup)
        self.action_history: List[ActionExecution] = []
        self.feedback_log: List[FeedbackSignal] = []
        self.anomaly_log: List[AnomalyData] = []
        
        # Initialize feedback learning loop
        self.learning_loop: Optional[FeedbackLearningLoop] = None
        if enable_feedback_loop and FEEDBACK_LEARNING_AVAILABLE:
            self.learning_loop = create_feedback_learning_loop(
                enable_auto_learning=True,
                min_feedback_samples=5,  # Start learning after 5 samples
            )
            logger.info("Feedback Learning Loop initialized")
        
        logger.info(
            "ResponseEngine initialized | mock=%s feedback=%s anomaly=%s",
            enable_mock_execution, enable_feedback_loop, enable_anomaly_tracking
        )
    
    def execute(
        self,
        decision_id: str,
        auto_actions: List[Any],
        manual_actions: List[Any],
        event_host: str,
        event_type: str = "",
        risk_score: int = 0,
        threat_level: str = "MEDIUM",
        time_to_detect: float = 0.0,
        event_context: Optional[Dict[str, Any]] = None,
        confidence: float = 0.5,
    ) -> ResponseReport:
        """
        Execute a set of actions and return a comprehensive report.
        
        Args:
            decision_id: Unique decision identifier
            auto_actions: List of actions to execute immediately
            manual_actions: List of actions requiring approval
            event_host: Target hostname
            event_type: Type of security event
            risk_score: Current risk score (0-100)
            threat_level: Current threat level
            time_to_detect: Seconds from event to detection
        
        Returns:
            ResponseReport with execution details and feedback
        """
        start_time = datetime.now(timezone.utc)
        executions: List[ActionExecution] = []
        
        logger.info(
            "Executing response plan | decision=%s host=%s threats=%d manual=%d",
            decision_id, event_host, len(auto_actions), len(manual_actions)
        )
        
        # ── Enforce True Escalation (with safety gates) ─────────────────
        auto_actions = self._enforce_escalation(
            host=event_host,
            auto_actions=auto_actions,
            confidence=confidence,
            risk_score=risk_score,
            event_context=event_context,
        )
        
        # ── Execute auto actions ──────────────────────────────────────────
        auto_executions: List[ActionExecution] = []
        for action in auto_actions:
            exec_result = self._execute_action(
                decision_id=decision_id,
                action=action,
                event_host=event_host,
                requires_approval=False,
                event_context=event_context,
            )
            auto_executions.append(exec_result)
            executions.append(exec_result)
        
        # ── Stage manual actions (not executed, but logged) ───────────────
        manual_executions: List[ActionExecution] = []
        for action in manual_actions:
            exec_result = ActionExecution(
                action_id=str(uuid.uuid4()),
                decision_id=decision_id,
                action=getattr(action, "action", str(action)),
                label=getattr(action, "label", str(action)),
                timestamp_queued=datetime.now(timezone.utc),
                status=ActionStatus.REQUIRES_APPROVAL,
                requires_approval=True,
                reason=getattr(action, "reason", "Manual approval required"),
            )
            manual_executions.append(exec_result)
            executions.append(exec_result)
            logger.info(
                "Staged manual action | action=%s host=%s |requires approval)",
                exec_result.action, event_host
            )
        
        # ── Analyze feedback ──────────────────────────────────────────────
        if self.enable_feedback_loop:
            self._analyze_feedback(
                decision_id=decision_id,
                executions=auto_executions,
                host=event_host,
            )
        
        # ── Collect anomaly data for ML ───────────────────────────────────
        anomaly_data = None
        if self.enable_anomaly_tracking:
            anomaly_data = self._collect_anomaly_data(
                decision_id=decision_id,
                host=event_host,
                event_type=event_type,
                risk_score=risk_score,
                actions_taken=[e.action for e in auto_executions],
                time_to_detect=time_to_detect,
            )
        
        # ── Build report ──────────────────────────────────────────────────
        end_time = datetime.now(timezone.utc)
        total_time = (end_time - start_time).total_seconds() * 1000  # ms
        
        successful = sum(1 for e in executions if e.success)
        failed = sum(1 for e in executions if e.status == ActionStatus.FAILURE)
        skipped = sum(1 for e in executions if e.status == ActionStatus.SKIPPED or e.status == ActionStatus.COOLDOWN)
        pending = sum(1 for e in executions if e.status == ActionStatus.REQUIRES_APPROVAL)
        
        # Determine containment level
        containment_level = self._assess_containment(auto_executions, threat_level)
        
        report = ResponseReport(
            decision_id=decision_id,
            timestamp=end_time,
            total_actions=len(executions),
            successful=successful,
            failed=failed,
            skipped=skipped,
            pending_approval=pending,
            auto_actions_taken=auto_executions,
            manual_actions_pending=manual_executions,
            feedback_signals=self.feedback_log[-3:],  # Last 3 signals
            anomaly_data=anomaly_data,
            total_time_ms=total_time,
            containment_level=containment_level,
        )
        
        logger.info(
            "Response complete | decision=%s success=%d failed=%d pending=%d | "
            "containment=%s time=%.1fms",
            decision_id, successful, failed, pending, containment_level, total_time
        )
        
        return report
    
    # ── Action Executors (Mock) ───────────────────────────────────────────────
    
    def _execute_action(
        self,
        decision_id: str,
        action: Any,
        event_host: str,
        requires_approval: bool = False,
        event_context: Optional[Dict[str, Any]] = None,
    ) -> ActionExecution:
        """
        Execute a single action (mock implementation).
        This demonstrates safe execution without actually modifying systems.
        """
        action_id = str(uuid.uuid4())
        action_name = getattr(action, "action", str(action))
        action_label = getattr(action, "label", str(action))
        reason = getattr(action, "reason", "Automatic response")
        
        # Check for duplicates / cooldown
        is_dup, dup_state, dup_id = self._check_duplicate(action_name, event_host)
        if is_dup and dup_state == "cooldown":
            logger.debug("Action in COOLDOWN state: %s on %s", action_name, event_host)
            return ActionExecution(
                action_id=action_id,
                decision_id=decision_id,
                action=action_name,
                label=action_label,
                timestamp_queued=datetime.now(timezone.utc),
                status=ActionStatus.COOLDOWN,
                reason=reason + " [COOLDOWN RATE-LIMIT]",
                is_duplicate=True,
                duplicate_of=dup_id,
                target_host=event_host,
                target_user=event_context.get("user") if event_context else None,
                target_process=event_context.get("process") if event_context else None,
                target_ip=event_context.get("source_ip") if event_context else None,
            )
        
        # Execute mock action
        exec_start = datetime.now(timezone.utc)
        success, outcome, metrics, error = self._mock_execute(
            action=action_name,
            host=event_host,
        )
        exec_time = (datetime.now(timezone.utc) - exec_start).total_seconds() * 1000
        
        status = ActionStatus.SUCCESS if success else ActionStatus.FAILURE
        outcome_enum = ActionOutcome(outcome) if outcome else None
        
        result = ActionExecution(
            action_id=action_id,
            decision_id=decision_id,
            action=action_name,
            label=action_label,
            timestamp_queued=exec_start,
            timestamp_executed=datetime.now(timezone.utc),
            status=status,
            outcome=outcome_enum,
            target_host=event_host,
            target_user=event_context.get("user") if event_context else None,
            target_process=event_context.get("process") if event_context else None,
            target_ip=event_context.get("source_ip") if event_context else None,
            success=success,
            error_message=error,
            execution_time_ms=exec_time,
            metrics=metrics,
            reason=reason,
        )
        
        self.action_history.append(result)
        
        logger.info(
            "Action executed | action=%s host=%s status=%s outcome=%s time=%.1fms",
            action_name, event_host, status.value, outcome, exec_time
        )
        
        return result
    
    def _mock_execute(
        self,
        action: str,
        host: str,
    ) -> tuple[bool, str, Dict[str, Any], Optional[str]]:
        """
        Mock execution of SOAR actions (safe for demo/testing).
        
        Returns:
            (success: bool, outcome: str, metrics: dict, error: str | None)
        """
        # Simulate different action outcomes
        outcomes = {
            "monitor": (True, "evidence_preserved", {"log_level": "DEBUG"}, None),
            "alert_soc": (True, "escalation_triggered", {"soc_notified": True}, None),
            "block_ip": (True, "threat_contained", {"firewall_updated": True}, None),
            "block_port": (True, "threat_contained", {"ports_blocked": ["445", "3389", "5985"]}, None),
            "dump_memory": (True, "evidence_preserved", {"dump_size_mb": 8192, "duration_s": 45}, None),
            "snapshot_vm": (True, "evidence_preserved", {"snapshot_id": f"snap-{host}-{int(datetime.now(timezone.utc).timestamp())}"}, None),
            "kill_process": (True, "threat_contained", {"pid_killed": 2841, "process_name": "malware.exe"}, None),
            "isolate_host": (True, "threat_contained", {"network_isolation_time": 1800}, None),
            "quarantine_file": (True, "threat_contained", {"files_quarantined": 3}, None),
            "revoke_sessions": (True, "threat_contained", {"sessions_revoked": 5}, None),
            "reset_password": (True, "threat_contained", {"password_reset": True}, None),
            "escalate": (True, "escalation_triggered", {"incident_commander_paged": True}, None),
        }
        
        if action in outcomes:
            return outcomes[action]
        
        # Default: mock success
        return (True, "partial_success", {"action_unknown": True}, None)
    
    # ── Feedback & Anomaly Detection ──────────────────────────────────────────
    
    def _check_duplicate(self, action: str, host: str) -> tuple[bool, str, Optional[str]]:
        """
        Check if this action was recently executed on this host.
        Returns (is_cooldown, status_reason, original_action_id).
        """
        # Consider an action in COOLDOWN if executed within last 2 minutes
        cooldown_cutoff = (datetime.now(timezone.utc).timestamp() - 120)
        
        for prev_exec in reversed(self.action_history[-20:]):  # Check last 20
            if prev_exec.target_host == host and prev_exec.action == action:
                if prev_exec.timestamp_queued.timestamp() > cooldown_cutoff:
                    return (True, "cooldown", prev_exec.action_id)
        
        return (False, "none", None)
        
    # ── Dynamic Threshold Bases & Boost ──────────────────────────────────────
    # final_threshold = base + asset.criticality * boost
    # boost amplifies the criticality weight into a meaningful threshold delta.
    _KILL_BASE  : float = 0.65   # base confidence required for kill_process
    _ISOL_BASE  : float = 0.80   # base confidence required for isolate_host
    _RISK_BASE  : int   = 60     # base risk score required (both actions)
    _CONF_BOOST : float = 0.20   # per-unit criticality confidence adjustment
    _RISK_BOOST : int   = 30     # per-unit criticality risk adjustment

    def _resolve_asset_profile(self, host: str, event_context: Optional[Dict] = None) -> AssetProfile:
        """
        Resolve a structured AssetProfile for a hostname.

        Resolution order (highest priority first):
          1. event_context['asset_role'] — explicit role from the event (best)
          2. event_context['criticality'] — inline criticality override
          3. ASSET_REGISTRY fuzzy keyword match on hostname tokens
          4. _default profile (criticality=0.5, protected=False)

        The event_context dict can carry:
          {
            "asset_role": "domain_controller",   # registry key lookup
            "criticality": 0.95,                 # direct criticality override
            "host_team":   "Infrastructure",     # optional owner override
          }
        """
        # 1. Explicit asset_role in event context → direct registry lookup
        if event_context:
            role = event_context.get("asset_role")
            if role:
                profile = ASSET_REGISTRY.get(role.lower())
                if profile:
                    # Allow inline criticality override (e.g., from CMDB feed)
                    crit_override = event_context.get("criticality")
                    if crit_override is not None:
                        profile = AssetProfile(
                            asset_role   = profile.asset_role,
                            display_name = profile.display_name,
                            criticality  = float(crit_override),
                            protected    = bool(crit_override >= 0.85),
                            owner_team   = event_context.get("host_team", profile.owner_team),
                        )
                    return profile

        # 2. Fuzzy match: split hostname on separators, check each token
        tokens = host.lower().replace("-", "_").replace(".", "_").split("_")
        for token in tokens:
            registry_key = _HOST_KEYWORD_MAP.get(token)
            if registry_key:
                return ASSET_REGISTRY[registry_key]

        # 3. Full hostname prefix match (e.g. "dc01" starts with "dc")
        host_lower = host.lower()
        for keyword, registry_key in _HOST_KEYWORD_MAP.items():
            if host_lower.startswith(keyword):
                return ASSET_REGISTRY[registry_key]

        # 4. Default profile — unknown asset, moderate caution
        logger.debug("No asset profile found for '%s' — using _default (criticality=0.50)", host)
        return ASSET_REGISTRY["_default"]

    def register_asset(self, hostname_keyword: str, profile: AssetProfile) -> None:
        """
        Register a custom asset profile at runtime.
        Use this to load org-specific CMDB entries without modifying source code.

        Example:
            engine.register_asset("fin-gw", AssetProfile(
                asset_role="payment_gateway", display_name="Fintech GW",
                criticality=0.92, protected=True, owner_team="Finance"
            ))
        """
        ASSET_REGISTRY[hostname_keyword.lower()] = profile
        _HOST_KEYWORD_MAP[hostname_keyword.lower()] = hostname_keyword.lower()
        logger.info("Custom asset registered | keyword=%s role=%s criticality=%.2f",
                    hostname_keyword, profile.asset_role, profile.criticality)

    def _enforce_escalation(
        self,
        host: str,
        auto_actions: List[Any],
        confidence: float = 0.5,
        risk_score: int = 0,
        event_context: Optional[Dict[str, Any]] = None,
    ) -> List[Any]:
        """
        Dynamically applies True Escalation if a repeated attack is detected.
        Stages: 1=Monitor, 2=Kill, 3=Isolate, 4=Containment+Escalate.

        Thresholds are DYNAMIC — computed from the resolved AssetProfile:
            effective_conf = base + asset.criticality * CONF_BOOST
            effective_risk = base + asset.criticality * RISK_BOOST

        Higher-criticality assets demand higher confidence before destructive
        actions. assets with protected=True block isolation entirely.
        """
        recent = [
            e for e in self.action_history
            if e.target_host == host
            and (datetime.now(timezone.utc).timestamp() - e.timestamp_queued.timestamp()) < 3600
        ]
        rounds = len(set(e.decision_id for e in recent))

        # ── Resolve asset profile & compute dynamic thresholds ────────────
        asset = self._resolve_asset_profile(host, event_context)

        kill_conf_thr = asset.compute_kill_threshold(self._KILL_BASE, self._CONF_BOOST)
        kill_risk_thr = asset.compute_risk_threshold(self._RISK_BASE, self._RISK_BOOST)
        isol_conf_thr = asset.compute_isolate_threshold(self._ISOL_BASE, self._CONF_BOOST)
        isol_risk_thr = asset.compute_risk_threshold(self._RISK_BASE, self._RISK_BOOST)

        logger.debug(
            "Asset profile resolved | host=%s role=%s criticality=%.2f protected=%s "
            "| kill_conf≥%.2f kill_risk≥%d | isol_conf≥%.2f isol_risk≥%d",
            host, asset.asset_role, asset.criticality, asset.protected,
            kill_conf_thr, kill_risk_thr, isol_conf_thr, isol_risk_thr,
        )

        class ForcedAction:
            """Lightweight action object for escalation injection."""
            def __init__(self, action: str, label: str, reason: str):
                self.action = action
                self.label  = label
                self.reason = reason

        def _safe_kill() -> ForcedAction:
            """Return kill_process if dynamic thresholds met, else downgrade to monitor."""
            if confidence >= kill_conf_thr and risk_score >= kill_risk_thr:
                return ForcedAction(
                    "kill_process", "[ESCALATED] Terminate Process",
                    f"kill_process approved | conf={confidence:.2f}≥{kill_conf_thr:.2f} "
                    f"risk={risk_score}≥{kill_risk_thr} | asset={asset.asset_role}({asset.criticality:.2f})"
                )
            logger.warning(
                "SAFETY_GATE | kill_process BLOCKED | host=%s asset=%s criticality=%.2f "
                "conf=%.2f (need≥%.2f) risk=%d (need≥%d) → monitor",
                host, asset.asset_role, asset.criticality,
                confidence, kill_conf_thr, risk_score, kill_risk_thr,
            )
            return ForcedAction(
                "monitor", "[SAFETY DOWNGRADE] Enhanced Monitor",
                f"kill_process blocked — asset='{asset.display_name}' criticality={asset.criticality:.2f} "
                f"requires conf≥{kill_conf_thr:.2f} risk≥{kill_risk_thr} "
                f"(got conf={confidence:.2f} risk={risk_score})"
            )

        def _safe_isolate(label_suffix: str = "Network Isolation", reason_sfx: str = "") -> ForcedAction:
            """Return isolate_host if dynamic thresholds met AND asset not protected."""
            if asset.protected:
                logger.warning(
                    "SAFETY_GATE | isolate_host BLOCKED on PROTECTED ASSET | "
                    "host=%s asset=%s criticality=%.2f → SOC alert (manual approval required)",
                    host, asset.asset_role, asset.criticality,
                )
                return ForcedAction(
                    "alert_soc",
                    f"[PROTECTED: {asset.display_name}] SOC Alert — Manual Isolation Required",
                    f"isolate_host blocked — '{host}' is a PROTECTED {asset.asset_role} "
                    f"(criticality={asset.criticality:.2f}). Route to {asset.owner_team} team. {reason_sfx}"
                )
            if confidence >= isol_conf_thr and risk_score >= isol_risk_thr:
                return ForcedAction(
                    "isolate_host", f"[ESCALATED] {label_suffix}",
                    f"isolate_host approved | conf={confidence:.2f}≥{isol_conf_thr:.2f} "
                    f"risk={risk_score}≥{isol_risk_thr} | asset={asset.asset_role}({asset.criticality:.2f}) "
                    f"| {reason_sfx}"
                )
            logger.warning(
                "SAFETY_GATE | isolate_host BLOCKED | host=%s asset=%s criticality=%.2f "
                "conf=%.2f (need≥%.2f) risk=%d (need≥%d) → alert_soc",
                host, asset.asset_role, asset.criticality,
                confidence, isol_conf_thr, risk_score, isol_risk_thr,
            )
            return ForcedAction(
                "alert_soc", "[SAFETY DOWNGRADE] SOC Alert — Thresholds Not Met",
                f"isolate_host blocked — asset='{asset.display_name}' criticality={asset.criticality:.2f} "
                f"requires conf≥{isol_conf_thr:.2f} risk≥{isol_risk_thr} "
                f"(got conf={confidence:.2f} risk={risk_score})"
            )

        # ── Build injected escalation actions ─────────────────────────────
        injected: List[ForcedAction] = []
        if rounds == 1:
            injected.append(ForcedAction(
                "monitor", "[ESCALATED] Enhanced Monitor",
                "1st repeat attack — elevating monitoring"
            ))
        elif rounds == 2:
            injected.append(_safe_kill())
        elif rounds == 3:
            injected.append(_safe_isolate("Network Isolation", "3rd repeat attack"))
        elif rounds >= 4:
            injected.append(_safe_isolate("Lockdown Target", "4th+ repeat → full containment"))
            injected.append(ForcedAction(
                "escalate", "[ESCALATED] Escalate Incident",
                f"4th+ repeat on {asset.display_name} — route to {asset.owner_team} Incident Commander"
            ))

        existing_actions = {getattr(a, "action", str(a)) for a in auto_actions}
        new_actions = list(auto_actions)

        for act in injected[::-1]:   # reverse so prepend keeps correct order
            if act.action not in existing_actions:
                new_actions.insert(0, act)
                logger.warning(
                    "TRUE ESCALATION | Injected '%s' | rounds=%d conf=%.2f risk=%d "
                    "asset=%s criticality=%.2f kill_thr=%.2f/%d isol_thr=%.2f/%d",
                    act.action, rounds, confidence, risk_score,
                    asset.asset_role, asset.criticality,
                    kill_conf_thr, kill_risk_thr, isol_conf_thr, isol_risk_thr,
                )

        return new_actions
    
    def _analyze_feedback(
        self,
        decision_id: str,
        executions: List[ActionExecution],
        host: str,
    ) -> None:
        """
        Analyze action effectiveness and detect recurring attacks.
        This is the feedback loop — it learns from past decisions.
        """
        # Check for repeated attacks on the same host
        recent_decisions = [
            e for e in self.action_history
            if e.target_host == host
            and (datetime.now(timezone.utc).timestamp() - e.timestamp_queued.timestamp()) < 3600
        ]
        
        if len(recent_decisions) > 3:
            signal = FeedbackSignal(
                action_id=str(uuid.uuid4()),
                decision_id=decision_id,
                signal_type="repeat_attack",
                confidence=min(len(recent_decisions) / 10.0, 0.95),
                details=f"Attack repeated {len(recent_decisions)} times in past hour on {host}",
            )
            self.feedback_log.append(signal)
            logger.warning(
                "REPEAT ATTACK DETECTED | host=%s count=%d | Risk escalation recommended",
                host, len(recent_decisions)
            )
        
        # Check mitigation effectiveness
        successful = sum(1 for e in executions if e.success)
        skipped_as_dup = sum(1 for e in executions if e.status == ActionStatus.COOLDOWN)
        
        effective = successful + skipped_as_dup
        
        if effective == 0 and len(executions) > 0:
            signal = FeedbackSignal(
                action_id=str(uuid.uuid4()),
                decision_id=decision_id,
                signal_type="mitigation_failed",
                confidence=0.85,
                details="All mitigation actions failed — attack may be continuing",
            )
            self.feedback_log.append(signal)
            logger.error(
                "MITIGATION FAILURE | decision=%s host=%s | Manual intervention recommended",
                decision_id, host
            )
    
    def _collect_anomaly_data(
        self,
        decision_id: str,
        host: str,
        event_type: str,
        risk_score: int,
        actions_taken: List[str],
        time_to_detect: float,
    ) -> AnomalyData:
        """
        Collect ML-ready anomaly detection data.
        This data can be fed to an ML anomaly detector for future refinement.
        """
        time_to_respond = (datetime.now(timezone.utc).timestamp() - 
                          datetime.now(timezone.utc).timestamp())  # Simulated
        
        # Placeholder effectiveness score (0.0 – 1.0)
        # In a real system, this comes from post-incident analysis
        effectiveness = 0.8 if len(actions_taken) > 0 else 0.0
        
        anomaly = AnomalyData(
            host=host,
            event_type=event_type,
            risk_score=risk_score,
            actions_taken=actions_taken,
            time_to_detect=time_to_detect,
            time_to_respond=2.5,  # Mock: 2.5 seconds average
            effectiveness=effectiveness,
            features={
                "num_actions": len(actions_taken),
                "action_types": set(actions_taken),
                "risk_level": "CRITICAL" if risk_score >= 80 else "HIGH" if risk_score >= 60 else "MEDIUM",
            },
        )
        
        self.anomaly_log.append(anomaly)
        logger.debug("Anomaly data collected | host=%s score=%d", host, risk_score)
        
        return anomaly
    
    def _assess_containment(
        self,
        executions: List[ActionExecution],
        threat_level: str,
    ) -> str:
        """
        Assess the level of containment achieved by the actions.
        Returns: "none", "partial", or "full".
        """
        if not executions or all(not e.success for e in executions):
            return "none"
        
        containment_actions = {
            "isolate_host", "block_ip", "kill_process", "revoke_sessions"
        }
        
        successful_containment = sum(
            1 for e in executions
            if e.success and e.action in containment_actions
        )
        
        if threat_level == "CRITICAL" and successful_containment >= 2:
            return "full"
        elif successful_containment > 0:
            return "partial"
        else:
            return "none"
    
    # ── Feedback Learning Functions ───────────────────────────────────────────
    
    def record_action_feedback(
        self,
        action_id: str,
        decision_id: str,
        action_name: str,
        outcome_type: str,
        effectiveness: float,
        attack_type: str,
        threat_level: str,
        target_host: str,
        time_to_outcome: float,
        incident_resolved: bool = False,
        residual_risk: float = 0.0,
        collateral_damage: float = 0.0,
        notes: str = "",
    ) -> Optional[ActionFeedback]:
        """
        Record feedback on an action outcome for learning loop.
        
        Call this after an incident is resolved to capture feedback signal.
        The system will learn from this: successes reinforce, failures are avoided.
        
        Args:
            action_id: ID of the action executed
            decision_id: Decision that triggered this action
            action_name: Name of the action (e.g., "kill_process")
            outcome_type: "success", "partial_success", "failure", "counterproductive"
            effectiveness: 0.0–1.0 (how effective was this action?)
            attack_type: Type of attack (ransomware, lateral_movement, etc.)
            threat_level: CRITICAL/HIGH/MEDIUM/LOW
            target_host: Host where action was taken
            time_to_outcome: Seconds from action until effect observed
            incident_resolved: Was the attack fully contained?
            residual_risk: Remaining risk after action (0.0–1.0)
            collateral_damage: Side effects of action (0.0–1.0)
            notes: Additional context or notes
        
        Returns:
            ActionFeedback if learning loop available, else None
        """
        if not self.learning_loop:
            logger.debug("Feedback Learning Loop not available; skipping feedback")
            return None
        
        # Convert string outcome_type to enum
        try:
            outcome_enum = ActionOutcomeType(outcome_type)
        except ValueError:
            outcome_enum = ActionOutcomeType.UNKNOWN
        
        feedback = ActionFeedback(
            action_id=action_id,
            decision_id=decision_id,
            action_name=action_name,
            outcome_type=outcome_enum,
            effectiveness=effectiveness,
            attack_type=attack_type,
            threat_level=threat_level,
            target_host=target_host,
            time_to_outcome=time_to_outcome,
            incident_resolved=incident_resolved,
            residual_risk=residual_risk,
            collateral_damage=collateral_damage,
            notes=notes,
        )
        
        # Record in learning loop
        self.learning_loop.record_feedback(feedback)
        
        logger.info(
            "Action feedback recorded | action=%s effectiveness=%.2f outcome=%s "
            "resolved=%s | Learning samples: %d",
            action_name, effectiveness, outcome_type, incident_resolved,
            len(self.learning_loop.feedback_history)
        )
        
        return feedback
    
    def get_learning_insights(self) -> Dict[str, Any]:
        """
        Get insights from the feedback learning loop.
        
        Returns effectiveness analysis and learning signals discovered.
        """
        if not self.learning_loop:
            return {}
        
        # Generate learning signals
        signals = self.learning_loop.generate_learning_signals()
        
        # Compute model updates (what should be changed)
        updates = self.learning_loop.compute_model_updates(signals)
        
        # Apply updates (in real system, would modify models)
        self.learning_loop.apply_model_updates(updates)
        
        return self.learning_loop.to_dict()
    
    def get_effectiveness_report(self) -> Dict[str, Any]:
        """
        Get action effectiveness report.
        
        Shows which actions are most effective for each attack type.
        """
        if not self.learning_loop:
            return {}
        
        return self.learning_loop.get_effectiveness_report()


# ── Factory ───────────────────────────────────────────────────────────────────

def create_response_engine(
    enable_mock: bool = True,
    enable_feedback: bool = True,
    enable_anomaly: bool = True,
) -> ResponseEngine:
    """Factory for creating a ResponseEngine with standard config."""
    return ResponseEngine(
        enable_mock_execution=enable_mock,
        enable_feedback_loop=enable_feedback,
        enable_anomaly_tracking=enable_anomaly,
    )

"""
decision_engine.py — AEGIS Risk Fusion & Decision Orchestrator
===============================================================
Responsibility:
  Orchestrate all five sub-engines into a single call that accepts a
  raw JSON security event and returns a complete, structured decision.

Pipeline (single-event mode):
  Raw JSON Event
       │
       ▼
  EventProcessor.process()        ← normalize, frequency, chain detection
       │
       ▼
  MitreMapper.map()               ← resolve MITRE techniques
       │
       ▼
  RiskEngine.score()              ← multi-factor dynamic scoring
       │
       ▼
  IntelligenceLayer.evaluate()    ← ★ business-aware override rules ★
       │
       ▼
  PlaybookEngine.select()         ← SOAR action resolution
       │
       ▼
  DecisionEngine._build_output()  ← merge all signals → final decision
       │
       ▼
  DecisionOutput (JSON-serializable)

The IntelligenceLayer is the new Stage 4 — it sits between the risk score
and the playbook, applying business rules like:
    "If T1486 + critical asset → force_isolation = True, override = CRITICAL"
    "If T1003 on DC → force score to 100, revoke sessions immediately"
    "If low confidence + high score → downgrade to INVESTIGATE"
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from aegis.event_processor    import EventContext, EventProcessor
from aegis.intelligence_layer import IntelligenceDecision, IntelligenceLayer
from aegis.mitre_mapper       import MitreTechnique, MitreMapper
from aegis.playbook_engine    import PlaybookAction, PlaybookEngine, PlaybookResult
from aegis.risk_engine        import RiskEngine, RiskResult, WeightsConfig

logger = logging.getLogger("aegis.decision_engine")

# Severity ordering for max comparison
_SEV_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

def _sev_max(a: str, b: str) -> str:
    return a if _SEV_ORDER.get(a, 0) >= _SEV_ORDER.get(b, 0) else b

def _sev_from_score(score: int) -> str:
    if score >= 80: return "CRITICAL"
    if score >= 60: return "HIGH"
    if score >= 35: return "MEDIUM"
    return "LOW"


# ── Output Model ──────────────────────────────────────────────────────────────

@dataclass
class DecisionOutput:
    """
    The complete, structured output of the AEGIS Risk Fusion Engine.

    This is the public contract — everything a downstream SOAR, SIEM,
    or analyst dashboard needs to act on the event.
    """
    # Decision header
    decision_id:  str
    generated_at: str

    # Core risk verdict
    risk_score:   int       # 0–100 (after intelligence delta)
    threat_level: str       # LOW / MEDIUM / HIGH / CRITICAL
    confidence:   float

    # MITRE context
    technique_id:    Optional[str]
    technique_name:  Optional[str]
    tactic:          Optional[str]
    tactic_weight:   Optional[float]
    all_techniques:  List[Dict]

    # Explainability — risk reasons + business rule reasons merged
    explanation: List[str]

    # SOAR actions (playbook + intelligence forced actions merged)
    actions: Dict[str, List[Dict]]   # {auto: [...], manual: [...]}

    # Playbook metadata
    playbook_name:      str
    playbook_escalated: bool

    # Intelligence Layer metadata
    intelligence: Dict[str, Any]     # full IntelligenceDecision.to_dict()

    # Event context summary
    event_summary: Dict[str, Any]

    # Factor breakdown
    factor_breakdown: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id":        self.decision_id,
            "generated_at":       self.generated_at,
            "risk_score":         self.risk_score,
            "threat_level":       self.threat_level,
            "confidence":         self.confidence,
            "technique":          self.technique_id,
            "technique_name":     self.technique_name,
            "tactic":             self.tactic,
            "tactic_weight":      self.tactic_weight,
            "all_techniques":     self.all_techniques,
            "explanation":        self.explanation,
            "actions":            self.actions,
            "playbook_name":      self.playbook_name,
            "playbook_escalated": self.playbook_escalated,
            "intelligence":       self.intelligence,
            "event_summary":      self.event_summary,
            "factor_breakdown":   self.factor_breakdown,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(
            self.to_dict(), indent=indent, ensure_ascii=False, default=str
        )


# ── Decision Engine ───────────────────────────────────────────────────────────

class DecisionEngine:
    """
    AEGIS Risk Fusion & Decision Engine — top-level orchestrator.

    Now includes the IntelligenceLayer (Stage 4) between scoring and playbook
    selection, enabling business-aware forced decisions per asset + technique.

    Usage (single event):
        engine   = DecisionEngine()
        raw      = {"host": "dc-prod-01", "event_type": "ransomware_activity", ...}
        decision = engine.analyze(raw)
        print(decision.to_json())
    """

    def __init__(
        self,
        processor:           Optional[EventProcessor]     = None,
        mapper:              Optional[MitreMapper]        = None,
        risk_engine:         Optional[RiskEngine]         = None,
        intelligence_layer:  Optional[IntelligenceLayer]  = None,
        playbook_engine:     Optional[PlaybookEngine]     = None,
        weights:             Optional[WeightsConfig]      = None,
        output_dir:          Optional[Path]               = None,
    ):
        """
        Initialize all sub-engines. All parameters are optional —
        defaults are production-ready out of the box.
        """
        self.processor           = processor          or EventProcessor()
        self.mapper              = mapper             or MitreMapper()
        self.risk_engine         = risk_engine        or RiskEngine(weights=weights, mapper=self.mapper)
        self.intelligence_layer  = intelligence_layer or IntelligenceLayer()
        self.playbook_engine     = playbook_engine    or PlaybookEngine()
        self.output_dir          = output_dir

        # ── Auto-load LSTM Sequence Model (trained by train_sequence_models.py) ──
        self.ai_bridge = None
        try:
            from aegis.ai_risk_engine.lstm_bridge import LSTMSequenceBridge
            model_dir   = Path(__file__).parent.parent / "models"
            vocab_path  = model_dir / "vocab.json"
            # Pick the most recently trained LSTM checkpoint
            models = sorted(model_dir.glob("lstm_botsv3_*.pt"), reverse=True)
            if models and vocab_path.exists():
                latest_model = models[0]
                self.ai_bridge = LSTMSequenceBridge.from_checkpoint(
                    model_path=latest_model,
                    vocab_path=vocab_path,
                    device="cuda" if __import__("torch").cuda.is_available() else "cpu",
                )
                logger.info(
                    "[AI] LSTM Risk Engine loaded: %s (Val-F1=0.79, ROC-AUC=0.87)",
                    latest_model.name,
                )
            else:
                logger.warning("[AI] No LSTM checkpoint found in %s — AI fusion disabled.", model_dir)
        except Exception as e:
            logger.warning("[AI] LSTM bridge skipped: %s", e, exc_info=True)

        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            logger.info("Auto-save enabled → %s", output_dir)

        logger.info("AEGIS DecisionEngine initialized — 6-stage pipeline (with AI Fusion) active")

    # ── Public API ────────────────────────────────────────────────────────────

    def analyze(self, raw_event: Dict[str, Any]) -> DecisionOutput:
        """
        Full 5-stage pipeline for a single security event.

        Returns:
            DecisionOutput — includes raw score, intelligence-adjusted score,
            threat level, MITRE context, merged SOAR actions, and explanation.
        """
        logger.info(
            "Analyzing: host=%s type=%s",
            raw_event.get("host", "?"),
            raw_event.get("event_type", "?"),
        )

        # ── Stage 1: Event Processor ───────────────────────────────────────
        ctx = self.processor.process(raw_event)

        # ── Stage 2: MITRE Mapper ──────────────────────────────────────────
        techniques = self.mapper.map(ctx.event.event_type)

        # ── Stage 3: Risk Engine & AI Fusion ───────────────────────────────
        risk: RiskResult = self.risk_engine.score(ctx, techniques)
        
        # ── Dynamic AI Risk Fusion ─────────────────────────────────────────
        if self.ai_bridge:
            try:
                scored    = self.ai_bridge.score_artifacts([raw_event])[0]
                ai_score  = scored.get("ai_risk_score")
                ai_conf   = scored.get("ai_confidence", 0.5)

                if ai_score is not None:
                    # Dynamic weights: trust AI more when rule-based confidence is low
                    if risk.confidence < 0.50:
                        weight_rule, weight_ai = 0.40, 0.60
                    else:
                        weight_rule, weight_ai = 0.70, 0.30

                    fused_score = int(risk.score * weight_rule + ai_score * weight_ai)
                    risk.explanation.append(
                        f"AI Risk Fusion: Rule ({risk.score}, conf={risk.confidence:.0%}) "
                        f"+ Neural AI ({ai_score}) → Fused: {fused_score} "
                        f"[weights rule={weight_rule:.0%} / ai={weight_ai:.0%}]"
                    )
                    risk.score = fused_score
                    risk.threat_level = _sev_from_score(risk.score)

                    # Dynamic confidence boost: scaled by AI's own confidence
                    if scored.get("ai_class") == "Critical" and risk.threat_level in ("HIGH", "CRITICAL"):
                        boost = round(ai_conf * 0.20, 2)
                        risk.confidence = min(0.99, risk.confidence + boost)
                        risk.explanation.append(
                            f"AI Confidence Boost: LSTM confirms Critical pattern — "
                            f"+{boost:.0%} (AI conf={ai_conf:.0%})."
                        )
            except Exception as e:
                logger.error("AI fusion failed for single event: %s", e)

        # ── Stage 4: Intelligence Layer ★ ─────────────────────────────────
        intel: IntelligenceDecision = self.intelligence_layer.evaluate(risk, ctx)

        # ── Stage 5: Playbook Engine ───────────────────────────────────────
        # Use intelligence-adjusted score and threat level for playbook selection
        effective_severity = intel.threat_level_override or risk.threat_level
        if intel.adjusted_score != risk.score:
            effective_severity = _sev_max(
                effective_severity, _sev_from_score(intel.adjusted_score)
            )

        technique_id = risk.primary_technique.id if risk.primary_technique else None
        playbook: PlaybookResult = self.playbook_engine.select(
            technique_id=technique_id,
            severity=effective_severity,
            frequency=ctx.frequency,
        )

        # ── Stage 6: Assemble output ───────────────────────────────────────
        decision = self._build_output(ctx, risk, intel, playbook)

        # ── Stage 7: Persist if configured ────────────────────────────────
        if self.output_dir:
            self._save(decision)

        return decision

    def analyze_batch(self, raw_events: List[Dict[str, Any]]) -> List[DecisionOutput]:
        """
        Process a list of events with AEGIS Correlation Engine v3.
        Implements Attack Session Clustering, Temporal Burst Detection, and Attack Graphs.
        """
        import time
        from collections import defaultdict
        
        logger.info("Starting AEGIS Correlation Engine v3 Batch Analysis...")
        
        # 1. Process all raw events to EventContexts
        processed_contexts = []
        for i, ev in enumerate(raw_events):
            if not isinstance(ev, dict):
                continue
            try:
                ctx = self.processor.process(ev)
                processed_contexts.append(ctx)
            except Exception as e:
                logger.error(f"Failed to process event {i+1}: {e}")

        if not processed_contexts:
            return []
            
        # 1.5 Batch AI Scoring (to enrich original dictionaries that will match the contexts)
        # However, to avoid mismatch, we run AI score after anchoring the cluster
        
        # Ensure correlation engine is initialized
        if not hasattr(self, "correlation_engine"):
            from aegis.correlation_engine import create_correlation_engine
            self.correlation_engine = create_correlation_engine()

        # 2. Assign attack_session_id and group events
        sessions = defaultdict(list)
        
        # Sort contexts by timestamp for sequential replay
        processed_contexts.sort(key=lambda c: c.event.timestamp)
        
        for ctx in processed_contexts:
            ev = ctx.event
            techs = self.mapper.map(ev.event_type)
            tech_id = techs[0].id if techs else None
            
            corr_res = self.correlation_engine.correlate(
                event_id=ev.event_id,
                host=ev.host,
                ip=ev.source_ip or ev.dest_ip,
                user=ev.user,
                technique_id=tech_id,
                timestamp=ev.timestamp
            )
            
            # Session grouping logic: fallback to host-time window if no campaign
            session_id = corr_res.campaign_id
            if not session_id:
                # Group by host and 2-minute time window block (120 seconds) 
                time_block = int(ev.timestamp.timestamp()) // 120
                session_id = f"AS-{ev.timestamp.strftime('%Y%m%d')}-{ev.host}-{time_block}"
            
            # Temporal Burst Flagging
            if ctx.frequency_burst:
                logger.info("Burst detected in session %s for %s", session_id, ev.event_type)
            
            sessions[session_id].append((ctx, corr_res, techs))

        results = []
        
        # 3. Analyze each Attack Session as a single correlated incident
        for session_id, group in sessions.items():
            logger.info("Processing Attack Session: %s with %d events", session_id, len(group))
            
            # Anchor the decision on the highest severity event in the cluster
            anchor_tuple = max(group, key=lambda x: x[0].event.severity_weight)
            anchor_ctx, anchor_corr, anchor_techs = anchor_tuple
            
            # Build Attack Graph / Kill chain
            kill_chain = []
            for c, _, _ in group:
                step_name = c.event.event_type.replace("_", " ").title()
                kill_chain.append(step_name)
                
            # Dedup contiguous identical steps (e.g. Failed Login -> Failed Login -> Evasion)
            dedup_chain = []
            for step in kill_chain:
                if not dedup_chain or dedup_chain[-1] != step:
                    dedup_chain.append(step)

            # Proceed with pipeline for the anchor event
            risk = self.risk_engine.score(anchor_ctx, anchor_techs)
            
            # Calibrate confidence and risk based on multiple correlated steps
            if len(dedup_chain) > 1:
                risk.score = min(100, risk.score + (len(dedup_chain) * 5)) # Scale up risk
                risk.confidence = min(0.99, 0.75 + (len(dedup_chain) * 0.1)) # Calibrate confidence based on chain depth
                risk.explanation.append(
                    f"Attack Chain Engine: Multi-stage session '{session_id}' detected. "
                    f"Risk and Confidence dynamically escalated."
                )
            else:
                risk.confidence = max(0.40, risk.confidence - 0.10) # Lower confidence for isolated single-stage events
                
            # ── Context-Aware Sequence Fusion ──────────────────────────────
            if self.ai_bridge:
                try:
                    # Build ordered artifact list from every event in the session
                    # (oldest → newest) so LSTM sees the full kill-chain trajectory
                    session_artifacts = []
                    for c, _, t_list in group:
                        session_artifacts.append({
                            "event_id":       c.event.event_id,
                            "host":           c.event.host,
                            "process_name":   c.event.process or "unknown",
                            "event_type":     c.event.event_type,
                            "time_delta":     c.frequency * 5.0,
                            "mitre_risk":     t_list[0].weight if t_list else 0.0,
                            "registry_hive":  c.event.raw.get("metadata", {}).get("registry", {}).get("hive", "unknown"),
                            "is_suspicious_ip": int(bool(c.event.raw.get("metadata", {}).get("suspicious_ip"))),
                            "is_cmd_shell":     int(bool(c.event.raw.get("metadata", {}).get("cmd_shell"))),
                            "frequency_count": c.frequency,
                        })

                    ai_scoring = self.ai_bridge.score_sequence(session_artifacts)
                    ai_score   = ai_scoring.get("ai_risk_score")
                    ai_conf    = ai_scoring.get("ai_confidence", 0.5)
                    seq_len    = ai_scoring.get("ai_sequence_length", 1)

                    if ai_score is not None:
                        # Dynamic weights: trust AI more when rule-based confidence is low
                        if risk.confidence < 0.50:
                            weight_rule, weight_ai = 0.40, 0.60
                        else:
                            weight_rule, weight_ai = 0.70, 0.30

                        fused_score = int(risk.score * weight_rule + ai_score * weight_ai)
                        risk.explanation.append(
                            f"LSTM Context-Aware Fusion: Correlation ({risk.score}) "
                            f"+ Sequence AI ({ai_score}, seq={seq_len} events) "
                            f"→ {fused_score} [weights rule={weight_rule:.0%}/ai={weight_ai:.0%}]"
                        )
                        risk.score = min(100, fused_score)
                        risk.threat_level = _sev_from_score(risk.score)

                        # Dynamic confidence boost: scaled by AI's own confidence
                        if ai_scoring.get("ai_class") == "Critical" and risk.threat_level in ("HIGH", "CRITICAL"):
                            boost = round(ai_conf * 0.20, 2)
                            risk.confidence = min(0.99, risk.confidence + boost)
                            risk.explanation.append(
                                f"AI Confidence Boost: LSTM sequence classified session as Critical — "
                                f"+{boost:.0%} (AI conf={ai_conf:.0%}, seq={seq_len} events)."
                            )

                        # Persist AI metadata for dashboard/UI
                        anchor_ctx.event.raw.setdefault("metadata", {})["ai_score"]           = ai_score
                        anchor_ctx.event.raw.setdefault("metadata", {})["ai_class"]           = ai_scoring.get("ai_class")
                        anchor_ctx.event.raw.setdefault("metadata", {})["ai_sequence_length"] = seq_len
                except Exception as e:
                    logger.error("Context-Aware AI fusion failed for session %s: %s", session_id, e)
                
            intel = self.intelligence_layer.evaluate(risk, anchor_ctx)
            
            effective_severity = intel.threat_level_override or risk.threat_level
            if intel.adjusted_score != risk.score:
                effective_severity = _sev_max(effective_severity, _sev_from_score(intel.adjusted_score))

            technique_id = risk.primary_technique.id if risk.primary_technique else None
            playbook = self.playbook_engine.select(
                technique_id=technique_id,
                severity=effective_severity,
                frequency=len(group), # Reflect actual burst frequency
            )

            decision = self._build_output(anchor_ctx, risk, intel, playbook)
            
            # Inject Session Graph Data into final output
            decision.event_summary["attack_session_id"] = session_id
            decision.event_summary["events_in_session"] = len(group)
            decision.event_summary["kill_chain"] = " ➜ ".join(dedup_chain)
            
            # Merge all techniques across the session
            all_techs = []
            seen_tech_ids = set()
            for _, _, t_list in group:
                for t in t_list:
                    if t.id not in seen_tech_ids:
                        all_techs.append(t.to_dict())
                        seen_tech_ids.add(t.id)
            decision.all_techniques = all_techs

            if self.output_dir:
                self._save(decision)
                
            results.append(decision)

        return results

    def analyze_json(self, json_str: str) -> DecisionOutput:
        """Convenience: accept a raw JSON string."""
        return self.analyze(json.loads(json_str))

    def reset_history(self, host: Optional[str] = None) -> None:
        """Clear event processor history for a host or all hosts."""
        self.processor.clear_history(host)
        logger.info("History cleared for host=%s", host or "ALL")

    # ── Output assembly ───────────────────────────────────────────────────────

    def _build_output(
        self,
        ctx:      EventContext,
        risk:     RiskResult,
        intel:    IntelligenceDecision,
        playbook: PlaybookResult,
    ) -> DecisionOutput:
        """
        Merge all engine outputs into a single DecisionOutput.

        Merging logic:
          • Score     : intel.adjusted_score (risk.score + intel.score_delta)
          • Level     : max(risk.threat_level, intel.threat_level_override)
          • Actions   : playbook actions PLUS intel forced_actions (deduped)
                        if intel.approval_bypass → all actions move to auto
          • Explanation: risk reasons + intel business reasons (intel first)
          • Intelligence block: full IntelligenceDecision serialized separately
        """
        event = ctx.event

        # ── Final score & threat level ─────────────────────────────────────
        final_score = intel.adjusted_score
        final_level = risk.threat_level
        if intel.threat_level_override:
            final_level = _sev_max(final_level, intel.threat_level_override)
        # Also re-derive from adjusted score in case delta pushed it up
        final_level = _sev_max(final_level, _sev_from_score(final_score))

        # ── Merge actions ──────────────────────────────────────────────────
        # Start with playbook actions
        auto_actions   = list(playbook.auto_actions)
        manual_actions = list(playbook.manual_actions)

        # Build forced action objects from intelligence layer
        forced_action_objs = _make_forced_actions(intel.forced_actions, risk, intel)

        # Add forced actions to auto (they bypass the manual gate)
        existing_auto_ids = {a.action for a in auto_actions}
        for fa in forced_action_objs:
            if fa.action not in existing_auto_ids:
                auto_actions.insert(0, fa)   # prepend — highest urgency
                existing_auto_ids.add(fa.action)

        # If approval bypass triggered → promote all manual actions to auto
        if intel.approval_bypass:
            existing_auto_ids = {a.action for a in auto_actions}
            for action in manual_actions:
                if action.action not in existing_auto_ids:
                    auto_actions.append(action)
            manual_actions = []

        # If force_isolation → ensure isolate_host in auto regardless
        if intel.force_isolation:
            if "isolate_host" not in {a.action for a in auto_actions}:
                auto_actions.insert(0, _isolation_action(risk))

        # Remove any manual actions that are now in auto (dedup)
        auto_ids       = {a.action for a in auto_actions}
        manual_actions = [a for a in manual_actions if a.action not in auto_ids]

        # ── Explanation ────────────────────────────────────────────────────
        # Intel business reasons at the top (they override/explain the score changes)
        explanation: List[str] = []
        if intel.any_rule_fired:
            for reason in intel.reasoning:
                explanation.append(reason)
        if playbook.escalated:
            explanation.append(f"PLAYBOOK ESCALATED: {playbook.escalation_note}")
        explanation.extend(risk.explanation)

        # ── MITRE context ──────────────────────────────────────────────────
        primary        = risk.primary_technique
        all_techniques = [t.to_dict() for t in risk.all_techniques]

        # ── Event summary ──────────────────────────────────────────────────
        event_summary = {
            "host":            event.host,
            "event_type":      event.event_type,
            "timestamp":       event.timestamp.isoformat(),
            "source_ip":       event.source_ip,
            "dest_ip":         event.dest_ip,
            "process":         event.process,
            "user":            event.user,
            "asset_tier":      ctx.asset_tier,
            "frequency":       ctx.frequency,
            "frequency_burst": ctx.frequency_burst,
            "is_duplicate":    ctx.is_duplicate,
            "is_allowlisted":  event.is_allowlisted,
            "chain_detected":  ctx.chain_is_attack,
            "chain_pattern":   ctx.chain_pattern,
            "recent_chain":    ctx.recent_chain,
        }

        return DecisionOutput(
            decision_id=f"aeg-{uuid.uuid4().hex[:12]}",
            generated_at=datetime.now(timezone.utc).isoformat(),
            risk_score=final_score,
            threat_level=final_level,
            confidence=risk.confidence,
            technique_id=primary.id if primary else None,
            technique_name=primary.sub_tactic if primary else None,
            tactic=primary.tactic if primary else None,
            tactic_weight=primary.weight if primary else None,
            all_techniques=all_techniques,
            explanation=explanation,
            actions={
                "auto":   [a.to_dict() for a in auto_actions],
                "manual": [a.to_dict() for a in manual_actions],
            },
            playbook_name=playbook.playbook_name,
            playbook_escalated=playbook.escalated,
            intelligence=intel.to_dict(),
            event_summary=event_summary,
            factor_breakdown=risk.factor_breakdown.to_dict(),
        )

    def _save(self, decision: DecisionOutput) -> Path:
        """Persist a decision as a JSON file in the output directory."""
        filename = f"decision_{decision.decision_id}.json"
        path     = self.output_dir / filename
        path.write_text(decision.to_json(), encoding="utf-8")
        logger.info("Decision saved → %s", path)
        return path


# ── Action construction helpers ───────────────────────────────────────────────

def _make_forced_actions(
    action_names: List[str],
    risk:  RiskResult,
    intel: IntelligenceDecision,
) -> List[PlaybookAction]:
    """
    Convert intelligence-layer action names into PlaybookAction objects.
    These are marked requires_approval=False because they bypass the gate.
    """
    from aegis.playbook_engine import PlaybookAction

    # Label + description + D3FEND for common forced actions
    _META: Dict[str, tuple] = {
        "isolate_host":          ("Network Isolate Host",      "D3-SCO",   "Business rule: Force-isolate due to critical asset + technique combination."),
        "dump_memory":           ("Forensic Memory Dump",       "D3-ESCT",  "Business rule: Capture volatile memory for evidence preservation."),
        "snapshot_vm":           ("Create VM Snapshot",         "D3-ESCT",  "Business rule: Immutable disk snapshot before remediation."),
        "kill_process":          ("Terminate Process",           "D3-PRI",   "Business rule: Stop active threat execution."),
        "block_ip":              ("Block Source IP",             "D3-SCO",   "Business rule: Network-layer containment of threat actor."),
        "block_port":            ("Block Lateral Port",          "D3-SCO",   "Business rule: Prevent lateral movement via admin protocols."),
        "revoke_sessions":       ("Revoke User Sessions",        "D3-AUI",   "Business rule: Deny continued access via compromised credentials."),
        "reset_password":        ("Force Password Reset",        "D3-AUI",   "Business rule: Invalidate stolen credentials."),
        "escalate":              ("Escalate to Incident Commander", "D3-ALARM", "Business rule: Paging senior analyst — severity exceeds analyst authority."),
        "alert_soc":             ("Alert SOC Analyst",           "D3-ALARM", "Business rule: Notify SOC of business-critical threat."),
        "monitor":               ("Enhanced Monitoring",         "D3-ORP",   "Business rule: Elevate monitoring level."),
        "lockout_account":       ("Lockout Account",             "D3-AUI",   "Business rule: Stop brute-force from succeeding."),
        "alert_compliance_team": ("Alert Compliance Team",       "D3-ALARM", "Business rule: Regulatory compliance — notify compliance officer."),
        "restore_backup":        ("Restore From Backup",         None,        "Business rule: Initiate restore after ransomware containment."),
        "re_enable_defenses":    ("Re-enable Security Controls", None,        "Business rule: Restore disabled AV/EDR/firewall agents."),
        "remove_persistence":    ("Remove Persistence Entry",    None,        "Business rule: Delete attacker's persistence mechanism."),
    }

    actions = []
    for name in action_names:
        label, d3fend, reason = _META.get(
            name,
            (name.replace("_", " ").title(), None, "Business rule: Forced action.")
        )
        actions.append(PlaybookAction(
            action=name,
            label=f"[FORCED] {label}",
            description=f"Intelligence-layer forced action: {label}",
            reason=reason,
            impact="Forced by business rule — no approval required.",
            mitre_d3fend=d3fend,
            requires_approval=False,
        ))
    return actions


def _isolation_action(risk: RiskResult) -> PlaybookAction:
    """Create a forced isolation PlaybookAction."""
    from aegis.playbook_engine import PlaybookAction
    return PlaybookAction(
        action="isolate_host",
        label="[FORCED] Network Isolate Host",
        description="Complete network isolation forced by business intelligence rule.",
        reason=(
            f"Technique {risk.primary_technique.id if risk.primary_technique else '?'} "
            f"on a CRITICAL asset — isolation is mandatory per business policy."
        ),
        impact="Host loses all network connectivity. SOAR retains EDR channel.",
        mitre_d3fend="D3-SCO",
        requires_approval=False,
    )


# ── Factory Function ──────────────────────────────────────────────────────────

def create_engine(
    output_dir: Optional[Path]          = None,
    weights:    Optional[WeightsConfig] = None,
) -> DecisionEngine:
    """
    Convenience factory: production-ready DecisionEngine with all defaults.

    Args:
        output_dir: Optional path to auto-save decisions as JSON.
        weights:    Optional custom scoring weights.
    """
    return DecisionEngine(output_dir=output_dir, weights=weights)

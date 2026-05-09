"""
correlation_engine.py — Enhanced rule evaluation with priority and conflict resolution.

The engine:
  1. Loads all enabled rules from config/rules.json (with security validation).
  2. For each (host, user) pair seen in the indicator store, evaluates all rules
     within their configured time window.
  3. Applies priority ordering — higher priority (lower number) rules are
     evaluated first; if a top-priority rule fires, lower-priority rules for
     the same category are suppressed (conflict resolution).
  4. Supports graph-based correlation and temporal pattern detection.
  5. Returns a list of CorrelationMatch objects to be scored and turned into
     threat reports.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from core.indicator_engine import Indicator
from core.indicator_store import IndicatorStore
from core.config_validator import ConfigValidator
from core.graph_correlation import CorrelationGraph
from core.temporal_store import TemporalStore
from core.deduplicator import AlertDeduplicator
from core.models import CorrelationMatch

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """
    Enhanced correlation engine with graph-based detection, temporal analysis,
    and security validation.

    Configuration:
        rules_path: path to config/rules.json
        use_graph: Enable graph-based correlation (default: True)
        use_temporal: Enable temporal pattern detection (default: True)
        validate_config: Validate config security (default: True)
    """

    def __init__(
        self,
        rules_path: str,
        use_graph: bool = True,
        use_temporal: bool = True,
        validate_config: bool = True,
    ):
        self.rules_path = rules_path
        self.use_graph = use_graph
        self.use_temporal = use_temporal
        self._rules: List[dict] = []
        self._validator = ConfigValidator() if validate_config else None
        self._graph = CorrelationGraph() if use_graph else None
        self._temporal_store: Optional[TemporalStore] = None
        self._deduplicator = AlertDeduplicator()
        self._load_rules(rules_path)

    # ──────────────────────────────────────────────────────────────
    # Setup
    # ──────────────────────────────────────────────────────────────

    def _load_rules(self, path: str) -> None:
        """Load and validate rules with security checks."""
        rules_file = Path(path)
        if not rules_file.exists():
            raise FileNotFoundError(f"Rules config not found: {path}")
            
        # Security validation
        if self._validator:
            is_valid, error_msg = self._validator.validate_rules(path, strict=True)
            if not is_valid:
                logger.error(f"Rules validation failed: {error_msg}")
                raise ValueError(f"Invalid rules configuration: {error_msg}")
                
        # Load rules with error handling
        try:
            with open(rules_file, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse rules.json: {e}")
            raise ValueError(f"Invalid JSON in rules file: {e}")
        except Exception as e:
            logger.error(f"Error reading rules file: {e}")
            raise
            
        if not isinstance(raw, list):
            raise ValueError("rules.json must be a JSON array")

        enabled = [r for r in raw if r.get("enabled", True)]
        # Sort ascending by priority (1 = highest)
        self._rules = sorted(enabled, key=lambda r: r.get("priority", 99))
        logger.info("Loaded %d enabled rules (out of %d total)", len(self._rules), len(raw))
        
        if len(self._rules) == 0:
            logger.warning("No enabled rules found! Detection may be compromised.")

    def reload_rules(self, path: str) -> None:
        """Hot-reload rules without restarting the engine (extensibility hook)."""
        logger.info("Reloading rules from %s", path)
        self._load_rules(path)
        
    def get_graph(self) -> Optional[CorrelationGraph]:
        """Get the correlation graph (if enabled)."""
        return self._graph
        
    def get_temporal_store(self) -> Optional[TemporalStore]:
        """Get the temporal store (if enabled)."""
        return self._temporal_store

    # ──────────────────────────────────────────────────────────────
    # Evaluation
    # ──────────────────────────────────────────────────────────────

    def evaluate(
        self,
        store: IndicatorStore,
        use_deduplication: bool = True,
    ) -> List[CorrelationMatch]:
        """
        Enhanced evaluation with graph correlation, temporal patterns, and deduplication.

        Context strategy:
          - (host, user) contexts are evaluated for ALL rules.  Rules with
            group_by are grouped inside _evaluate_logic.
          - source_ip contexts are evaluated ONLY for rules that have
            group_by set to 'source_ip', to avoid duplicate matches when
            both host/user and IP contexts resolve the same events.
          - Graph-based correlation detects complex multi-entity patterns.
          - Temporal patterns detect time-windowed behaviors.

        Args:
            store: IndicatorStore to evaluate against
            use_deduplication: Apply deduplication to results

        Returns:
            List of CorrelationMatch objects, deduplicated and conflict-resolved.
        """
        matches: List[CorrelationMatch] = []
        
        # Build graph if enabled
        if self.use_graph and self._graph:
            try:
                # Add all indicators to graph
                all_indicators = []
                for host in store.get_all_hosts():
                    for user in store.get_all_users():
                        recent = store.get_recent(host=host, user=user, window_seconds=3600)
                        all_indicators.extend(recent)
                        
                for ind in all_indicators:
                    self._graph.add_indicator(ind)
                    
                # Detect attack chains from graph
                attack_chains = self._graph.detect_attack_chains()
                if attack_chains:
                    logger.info(f"Graph correlation detected {len(attack_chains)} attack chains")
            except Exception as e:
                logger.warning(f"Graph correlation error (continuing): {e}", exc_info=False)
                
        # Temporal pattern detection
        if self.use_temporal:
            try:
                if self._temporal_store is None:
                    self._temporal_store = TemporalStore()
                    # Populate temporal store
                    for host in store.get_all_hosts():
                        for user in store.get_all_users():
                            recent = store.get_recent(host=host, user=user, window_seconds=3600)
                            self._temporal_store.add_many(recent)
                            
                # Detect temporal patterns (e.g., failed login within 2 minutes)
                temporal_patterns = self._detect_temporal_patterns()
                if temporal_patterns:
                    logger.info(f"Temporal analysis detected {len(temporal_patterns)} patterns")
            except Exception as e:
                logger.warning(f"Temporal analysis error (continuing): {e}", exc_info=False)
        # Suppress lower-priority rules in same category per entity
        fired_categories: Set[tuple] = set()
        # Dedup: prevent same rule firing multiple times for the same entity
        fired_rules: Set[tuple] = set()

        hosts = store.get_all_hosts()
        users = store.get_all_users()
        ips   = store.get_all_source_ips()

        # host×user contexts (used for all rules)
        hu_contexts: List[Dict[str, str]] = [
            {"host": h, "user": u} for h in hosts for u in users
        ]
        # source_ip contexts (only used for rules with group_by="source_ip")
        ip_contexts: List[Dict[str, str]] = [
            {"source_ip": ip} for ip in ips if ip and ip != "unknown"
        ]

        for rule in self._rules:
            rule_id   = rule.get("rule_id", "RULE-?")
            name      = rule.get("name", "Unnamed Rule")
            priority  = rule.get("priority", 99)
            conditions = rule.get("conditions", [])
            window    = rule.get("time_window", 300)
            category  = rule.get("category", "Unknown")
            group_by  = rule.get("group_by")
            sequence  = rule.get("sequence", False)

            # Choose which context sets to evaluate
            # Rules with group_by=source_ip get BOTH hu_contexts (where
            # group_by partitions by IP) and ip_contexts.
            # Rules without group_by only get hu_contexts.
            contexts = hu_contexts + (ip_contexts if group_by == "source_ip" else [])

            for ctx in contexts:
                host = ctx.get("host", "any")
                user = ctx.get("user", "any")
                sip  = ctx.get("source_ip")

                # Conflict resolution: skip if a higher-priority rule already
                # fired for this category on this entity.
                entity_key   = sip if sip else f"{host}|{user}"
                conflict_key = (entity_key, category)
                if conflict_key in fired_categories:
                    continue

                # Deduplication: skip if this exact rule already fired for
                # overlapping indicators (e.g. via a different context).
                rule_key = (rule_id, entity_key)
                if rule_key in fired_rules:
                    continue

                recent = store.get_recent(
                    host=host,
                    user=user,
                    source_ip=sip,
                    window_seconds=window,
                )
                if not recent:
                    continue

                matched = self._evaluate_logic(conditions, recent, group_by, sequence)
                if matched:
                    # Determine the pivot entity from the matched indicators
                    # for accurate reporting (especially for group_by rules).
                    pivot_host = host
                    pivot_user = user
                    if group_by == "source_ip" and matched:
                        # Use the actual host/user of the first matched indicator
                        pivot_host = matched[0].host
                        pivot_user = matched[0].user

                    fired_categories.add(conflict_key)
                    fired_rules.add(rule_key)
                    # Also mark the hu_context entity so it won't fire again
                    if sip:
                        fired_rules.add((rule_id, f"{pivot_host}|{pivot_user}"))

                    matches.append(
                        CorrelationMatch(
                            rule_id=rule_id,
                            rule_name=name,
                            host=pivot_host,
                            user=pivot_user,
                            category=category,
                            base_score=float(rule.get("base_score", 50)),
                            mitre_techniques=rule.get("mitre_techniques", []),
                            kill_chain_phase=rule.get("kill_chain_phase", "Unknown"),
                            recommended_action=rule.get("recommended_action", "Investigate"),
                            time_window=window,
                            priority=priority,
                            matched_indicators=matched,
                        )
                    )

        # Apply deduplication if enabled
        if use_deduplication:
            matches = self._deduplicator.deduplicate_matches(matches, check_fuzzy=True)
            logger.info("After deduplication: %d matches", len(matches))
            
        logger.info("Correlation evaluation produced %d matches", len(matches))
        return matches
        
    def _detect_temporal_patterns(self) -> List[Dict]:
        """Detect temporal patterns using temporal store."""
        if not self._temporal_store:
            return []
            
        patterns = []
        
        # Example: Failed login within 2 minutes
        failed_login_patterns = self._temporal_store.get_temporal_pattern(
            indicator_type="failed_login",
            window_seconds=120,  # 2 minutes
            min_count=5,
        )
        patterns.extend(failed_login_patterns)
        
        # Add more temporal patterns as needed
        return patterns


    # ──────────────────────────────────────────────────────────────
    # Logic evaluation
    # ──────────────────────────────────────────────────────────────

    def _evaluate_logic(
        self,
        conditions: List[dict],
        indicators: List[Indicator],
        group_by: Optional[str] = None,
        sequence: bool = False,
    ) -> Optional[List[Indicator]]:
        """
        Main entry point for evaluating rule conditions.
        Supports simple counts, group_by (entity correlation), and sequence (attack chains).

        Priority order:
          1. If group_by is set, partition indicators into per-entity groups first.
          2. Within each group (or across all if no group_by), apply sequence or conditions.
        """
        if not conditions:
            return None

        if group_by:
            # Group indicators by the specified field (e.g., source_ip)
            # All required conditions must be met within the same group.
            groups: Dict[str, List[Indicator]] = {}
            for ind in indicators:
                val = getattr(ind, group_by, "unknown")
                if val and val != "unknown":
                    groups.setdefault(val, []).append(ind)

            for val, group_ind in groups.items():
                if sequence:
                    matched = self._evaluate_sequence(conditions, group_ind)
                else:
                    matched = self._evaluate_conditions(conditions, group_ind)
                if matched:
                    return matched
            return None

        # No group_by — evaluate across all indicators in the window
        if sequence:
            return self._evaluate_sequence(conditions, indicators)

        return self._evaluate_conditions(conditions, indicators)

    def _evaluate_sequence(
        self,
        conditions: List[dict],
        indicators: List[Indicator],
    ) -> Optional[List[Indicator]]:
        """
        Evaluate conditions in a specific temporal order (sequence).
        Each condition must occur after the previous one.
        """
        matched_indicators: List[Indicator] = []
        last_ts = ""

        # Ensure indicators are sorted by timestamp
        sorted_inds = sorted(indicators, key=lambda i: i.timestamp)

        for cond in conditions:
            req_type = cond.get("indicator", "")
            found = False
            for ind in sorted_inds:
                if ind.indicator_type == req_type and ind.timestamp > last_ts:
                    matched_indicators.append(ind)
                    last_ts = ind.timestamp
                    found = True
                    break
            if not found:
                return None

        return matched_indicators

    # ──────────────────────────────────────────────────────────────
    # Condition evaluation (helper)
    # ──────────────────────────────────────────────────────────────

    def _evaluate_conditions(
        self,
        conditions: List[dict],
        indicators: List[Indicator],
    ) -> Optional[List[Indicator]]:
        """
        Check whether all conditions in a rule are satisfied.

        Each condition has:
            indicator — type string to match
            min_count — minimum occurrences required (default 1)

        Returns:
            List of indicators that satisfied the conditions, or None if rule
            conditions are not met.
        """
        if not conditions:
            return None

        # Build a count map: indicator_type → list[Indicator]
        type_map: Dict[str, List[Indicator]] = {}
        for ind in indicators:
            type_map.setdefault(ind.indicator_type, []).append(ind)

        satisfied_indicators: List[Indicator] = []

        for cond in conditions:
            required_type  = cond.get("indicator", "")
            required_count = int(cond.get("min_count", 1))

            observed = type_map.get(required_type, [])
            if len(observed) < required_count:
                return None                    # condition not met — rule fails

            satisfied_indicators.extend(observed[:required_count])

        return satisfied_indicators or None

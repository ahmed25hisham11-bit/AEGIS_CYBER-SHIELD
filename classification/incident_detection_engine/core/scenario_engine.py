"""
scenario_engine.py — Multi-stage attack scenario detection engine.

Loads attack_scenarios.json and evaluates each scenario against the
IndicatorStore. For each scenario:
  1. Checks which stages have matching indicators within the time_window
  2. Calculates completion_ratio = matched_stages / total_stages
  3. Triggers detection if matched_stages >= minimum_stages_required
  4. Returns ScenarioMatch objects with an ordered attack timeline.

Classification is driven entirely by the config — no hardcoded logic.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional

from .indicator_store import IndicatorStore, Indicator

logger = logging.getLogger(__name__)


@dataclass
class StageMatch:
    """A single matched stage within a scenario."""
    stage_number:    int
    stage_name:      str
    indicator_type:  str
    description:     str
    matched_indicators: List[Indicator]
    earliest_ts:     str
    latest_ts:       str


@dataclass
class ScenarioMatch:
    """An attack scenario that has fired (met minimum stage threshold)."""
    scenario_id:       str
    scenario_name:     str
    description:       str
    threat_category:   str       # category comes from config — fully dynamic
    severity:          str
    mitre_techniques:  List[str]
    kill_chain_phases: List[str]
    recommended_action: str
    matched_stages:    List[StageMatch]
    total_stages:      int
    completion_ratio:  float
    time_window:       int
    host:              str
    user:              str
    source_ip:         str
    earliest_ts:       str
    latest_ts:         str

    def to_dict(self) -> dict:
        return {
            "scenario_id":        self.scenario_id,
            "scenario_name":      self.scenario_name,
            "description":        self.description,
            "threat_category":    self.threat_category,
            "severity":           self.severity,
            "mitre_techniques":   self.mitre_techniques,
            "kill_chain_phases":  self.kill_chain_phases,
            "recommended_action": self.recommended_action,
            "completion_ratio":   round(self.completion_ratio, 2),
            "matched_stage_count": len(self.matched_stages),
            "total_stages":       self.total_stages,
            "host":               self.host,
            "user":               self.user,
            "source_ip":          self.source_ip,
            "earliest_ts":        self.earliest_ts,
            "latest_ts":          self.latest_ts,
            "attack_timeline": [
                {
                    "stage":          s.stage_number,
                    "stage_name":     s.stage_name,
                    "indicator_type": s.indicator_type,
                    "description":    s.description,
                    "earliest_ts":    s.earliest_ts,
                    "indicator_count": len(s.matched_indicators),
                }
                for s in sorted(self.matched_stages, key=lambda s: s.stage_number)
            ],
        }


class ScenarioEngine:
    """
    Evaluates multi-stage attack scenarios against an IndicatorStore.

    All scenario definitions (stages, thresholds, categories, MITRE mappings)
    come from attack_scenarios.json. No classification logic is hardcoded here.
    """

    def __init__(self, scenarios_path: str) -> None:
        self._scenarios: List[Dict[str, Any]] = []
        self._load_scenarios(scenarios_path)

    def _load_scenarios(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Attack scenarios config not found: {path}")
        with open(p, "r", encoding="utf-8") as fh:
            self._scenarios = json.load(fh)
        logger.info("Loaded %d attack scenarios from %s", len(self._scenarios), path)

    # ── Public API ────────────────────────────────────────────────────────────

    def evaluate(self, store: IndicatorStore) -> List[ScenarioMatch]:
        """
        Evaluate all scenarios against the store.

        Returns:
            List of ScenarioMatch objects for every scenario that fired.
        """
        results: List[ScenarioMatch] = []

        for scenario in self._scenarios:
            matches = self._evaluate_scenario(scenario, store)
            results.extend(matches)

        logger.info("Scenario engine: %d scenario match(es) across %d scenarios",
                    len(results), len(self._scenarios))
        return results

    # ── Per-scenario evaluation ───────────────────────────────────────────────

    def _evaluate_scenario(
        self, scenario: dict, store: IndicatorStore
    ) -> List[ScenarioMatch]:
        """
        Evaluate a single scenario across all hosts.
        Returns one ScenarioMatch per host that satisfies the minimum stages.
        """
        stages            = scenario.get("stages", [])
        min_stages        = scenario.get("minimum_stages_required", len(stages))
        time_window       = scenario.get("time_window", 3600)
        scenario_id       = scenario.get("scenario_id", "SC-?")
        scenario_name     = scenario.get("scenario_name", "Unknown Scenario")
        threat_category   = scenario.get("threat_category", "Unknown")
        severity          = scenario.get("severity", "MEDIUM")
        mitre_techniques  = scenario.get("mitre_techniques", [])
        kill_chain_phases = scenario.get("kill_chain_phases", [])
        recommended_action= scenario.get("recommended_action", "Investigate")
        description       = scenario.get("description", "")

        results = []

        # Evaluate per host (most scenarios are host-scoped)
        for host in store.get_all_hosts():
            host_inds = store.get_by_host(host, window_seconds=time_window)
            if not host_inds:
                continue

            # Build indicator type → indicator list map for this host
            type_map: Dict[str, List[Indicator]] = {}
            for ind in host_inds:
                type_map.setdefault(ind.indicator_type, []).append(ind)

            # Check each stage
            matched_stages: List[StageMatch] = []
            for stage_def in stages:
                ind_type = stage_def.get("indicator", "")
                available = type_map.get(ind_type, [])
                if available:
                    # Sort by timestamp descending, pick earliest for timeline
                    sorted_inds = sorted(available, key=lambda i: i.timestamp)
                    stage_match = StageMatch(
                        stage_number      = stage_def.get("stage_number", 0),
                        stage_name        = stage_def.get("stage_name", ""),
                        indicator_type    = ind_type,
                        description       = stage_def.get("description", ""),
                        matched_indicators= available,
                        earliest_ts       = sorted_inds[0].timestamp,
                        latest_ts         = sorted_inds[-1].timestamp,
                    )
                    matched_stages.append(stage_match)

            # Check if minimum stages threshold is met
            if len(matched_stages) < min_stages:
                continue

            # Compute completion ratio
            completion_ratio = len(matched_stages) / max(len(stages), 1)

            # Aggregate host/user/source_ip from all matched indicators
            all_inds = [i for sm in matched_stages for i in sm.matched_indicators]
            users      = list({i.user for i in all_inds if i.user != "unknown"})
            source_ips = list({i.source_ip for i in all_inds if i.source_ip})
            all_ts     = [i.timestamp for i in all_inds if i.timestamp]
            earliest   = min(all_ts) if all_ts else ""
            latest     = max(all_ts) if all_ts else ""

            match = ScenarioMatch(
                scenario_id       = scenario_id,
                scenario_name     = scenario_name,
                description       = description,
                threat_category   = threat_category,
                severity          = severity,
                mitre_techniques  = mitre_techniques,
                kill_chain_phases = kill_chain_phases,
                recommended_action= recommended_action,
                matched_stages    = matched_stages,
                total_stages      = len(stages),
                completion_ratio  = completion_ratio,
                time_window       = time_window,
                host              = host,
                user              = users[0] if users else "unknown",
                source_ip         = source_ips[0] if source_ips else "",
                earliest_ts       = earliest,
                latest_ts         = latest,
            )
            results.append(match)

        return results

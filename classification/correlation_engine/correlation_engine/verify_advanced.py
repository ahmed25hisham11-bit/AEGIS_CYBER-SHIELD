"""
verify_advanced.py — Validates RULE-012 (Full Attack Lifecycle Chain) end-to-end.

Simulates a targeted attack from a single source IP across two hosts:
  Port Scan (Host-A) → Failed Login (Host-B) → Successful Login (Host-B) → Scheduled Task (Host-B)

Expected result: RULE-012 fires (sequence detected from same source IP).

Usage (standalone):
    python verify_advanced.py

Usage (via main):
    python main.py --verify-advanced
"""

from pathlib import Path
from datetime import datetime, timedelta, timezone

from core.indicator_store import IndicatorStore
from core.correlation_engine import CorrelationEngine
from core.scoring_engine import ScoringEngine
from core.threat_classifier import ThreatClassifier
from core.alert_reporter import AlertReporter
from core.indicator_engine import Indicator

# Resolve config/output paths relative to THIS file, regardless of CWD
_HERE = Path(__file__).parent


def run_advanced_test():
    print("=== Aegis Advanced Detection Verification ===")

    # ------------------------------------------------------------
    # Build scenario: Targeted Attack — single attacker, two hosts
    # ------------------------------------------------------------
    base_time    = datetime.now(timezone.utc)
    attacker_ip  = "192.168.1.50"

    indicators = [
        # Step 1 — Reconnaissance: port scan on Host-A
        Indicator(
            "t1", "port_scan",
            "Host-A", "unknown", attacker_ip, "10.0.0.1",
            (base_time - timedelta(minutes=10)).isoformat(),
            {"reason": "Rapid SYN to multiple ports"},
        ),
        # Step 2 — Initial Access: failed credential attempt on Host-B
        Indicator(
            "t2", "failed_login",
            "Host-B", "admin", attacker_ip, "10.0.0.2",
            (base_time - timedelta(minutes=8)).isoformat(),
            {"reason": "Bad password"},
        ),
        # Step 3 — Initial Access: successful login on Host-B
        Indicator(
            "t3", "successful_login",
            "Host-B", "admin", attacker_ip, "10.0.0.2",
            (base_time - timedelta(minutes=5)).isoformat(),
            {"reason": "Console login"},
        ),
        # Step 4 — Persistence: scheduled task creation on Host-B
        Indicator(
            "t4", "scheduled_task_creation",
            "Host-B", "admin", attacker_ip, "10.0.0.2",
            (base_time - timedelta(minutes=2)).isoformat(),
            {"evidence": "Task 'update_check' points to suspicious.exe"},
        ),
    ]

    # ------------------------------------------------------------
    # Load into store & seal (replay mode)
    # ------------------------------------------------------------
    store = IndicatorStore()
    store.add_many(indicators)
    store.seal()   # sets reference time to newest indicator ts

    # ------------------------------------------------------------
    # Run engine
    # ------------------------------------------------------------
    engine = CorrelationEngine(rules_path=str(_HERE / "config" / "rules.json"))
    matches = engine.evaluate(store)

    classifier = ThreatClassifier(mitre_config_path=str(_HERE / "config" / "mitre.json"))
    classified_threats = classifier.classify(matches)

    scorer = ScoringEngine(
        scoring_config_path    = str(_HERE / "config" / "scoring.json"),
        thresholds_config_path = str(_HERE / "config" / "thresholds.json"),
    )
    scored_threats = scorer.score_threats(classified_threats)

    reporter = AlertReporter(output_path=str(_HERE / "output" / "advanced_test_report.json"))
    threats = reporter.report(scored_threats)

    # ------------------------------------------------------------
    # Assess results
    # ------------------------------------------------------------
    print(f"\nVerification Results: {len(threats)} threat(s) generated.\n")

    rule012_threats = [t for t in threats if t["_rule_id"] == "RULE-012"]

    if rule012_threats:
        t = rule012_threats[0]
        print("[PASS] RULE-012: Full Attack Lifecycle Chain detected successfully.")
        print(f"[PASS] Actor Profile IP  : {t['attacker_profile']['primary_ip']}")
        print(f"[PASS] Targeted Hosts    : {t['attacker_profile']['targeted_hosts']}")
        print(f"[PASS] Timeline entries  : {len(t['timeline'])}")
        for entry in t["timeline"]:
            ts_short = entry["timestamp"].split("T")[-1].rstrip("Z").split("+")[0]
            print(f"      - {ts_short}: {entry['event']} | {entry['summary']}")
        print(f"[PASS] Confidence Score  : {t['confidence_score']}")
    else:
        print("[FAIL] RULE-012 was NOT triggered.")
        if threats:
            print(f"       Other rules fired: {[t['_rule_id'] for t in threats]}")
        else:
            print("       No rules fired at all.")


if __name__ == "__main__":
    run_advanced_test()

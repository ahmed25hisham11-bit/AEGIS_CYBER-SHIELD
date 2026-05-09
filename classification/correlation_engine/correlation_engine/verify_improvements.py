"""
verify_improvements.py — Runs 4 detection scenarios to validate core engine logic.

Usage (standalone):
    python verify_improvements.py

Usage (via main):
    python main.py --verify
"""

from pathlib import Path
from core.indicator_store import IndicatorStore
from core.correlation_engine import CorrelationEngine
from core.scoring_engine import ScoringEngine
from core.threat_classifier import ThreatClassifier
from core.alert_reporter import AlertReporter
from core.indicator_engine import Indicator

# Resolve config/output paths relative to THIS file, regardless of CWD
_HERE = Path(__file__).parent


def run_test():
    print("=== Aegis Improvement Verification ===")

    # ------------------------------------------------------------
    # Build test indicators
    # ------------------------------------------------------------

    # Scenario 1: Brute Force — 5 failed logins from the SAME source IP → SHOULD fire RULE-001
    bf_same_ip = [
        Indicator("id1",  "failed_login", "host1", "user1", "192.168.1.10", "10.0.0.1", "2026-03-07T02:00:00Z"),
        Indicator("id2",  "failed_login", "host1", "user1", "192.168.1.10", "10.0.0.1", "2026-03-07T02:01:00Z"),
        Indicator("id3",  "failed_login", "host1", "user1", "192.168.1.10", "10.0.0.1", "2026-03-07T02:02:00Z"),
        Indicator("id4",  "failed_login", "host1", "user1", "192.168.1.10", "10.0.0.1", "2026-03-07T02:03:00Z"),
        Indicator("id5",  "failed_login", "host1", "user1", "192.168.1.10", "10.0.0.1", "2026-03-07T02:04:00Z"),
    ]

    # Scenario 2: 5 failed logins from DIFFERENT source IPs → must NOT fire RULE-001
    bf_diff_ip = [
        Indicator("id6",  "failed_login", "host2", "user2", "192.168.1.11", "10.0.0.1", "2026-03-07T02:00:00Z"),
        Indicator("id7",  "failed_login", "host2", "user2", "192.168.1.12", "10.0.0.1", "2026-03-07T02:01:00Z"),
        Indicator("id8",  "failed_login", "host2", "user2", "192.168.1.13", "10.0.0.1", "2026-03-07T02:02:00Z"),
        Indicator("id9",  "failed_login", "host2", "user2", "192.168.1.14", "10.0.0.1", "2026-03-07T02:03:00Z"),
        Indicator("id10", "failed_login", "host2", "user2", "192.168.1.15", "10.0.0.1", "2026-03-07T02:04:00Z"),
    ]

    # Scenario 3: PowerShell + Encoded Command → SHOULD fire RULE-011
    ps_encoded = [
        Indicator("id11", "powershell_execution", "host3", "user3", "192.168.1.20", "10.0.0.1", "2026-03-07T02:10:00Z"),
        Indicator("id12", "encoded_command",       "host3", "user3", "192.168.1.20", "10.0.0.1", "2026-03-07T02:10:01Z"),
    ]

    # Scenario 4: Large outbound + external connection + rare domain → SHOULD fire RULE-003
    exfil_rare = [
        Indicator("id13", "large_outbound_transfer", "host4", "user4", "192.168.1.30", "45.33.22.11", "2026-03-07T02:20:00Z"),
        Indicator("id14", "external_connection",      "host4", "user4", "192.168.1.30", "45.33.22.11", "2026-03-07T02:20:01Z"),
        Indicator("id15", "rare_domain",              "host4", "user4", "192.168.1.30", "45.33.22.11", "2026-03-07T02:20:02Z",
                  {"domain": "malicious.zip"}),
    ]

    # ------------------------------------------------------------
    # Load into store & seal (replay mode)
    # ------------------------------------------------------------
    store = IndicatorStore()
    store.add_many(bf_same_ip + bf_diff_ip + ps_encoded + exfil_rare)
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

    reporter = AlertReporter(output_path=str(_HERE / "output" / "test_report.json"))
    threats = reporter.report(scored_threats)

    # ------------------------------------------------------------
    # Assess results
    # ------------------------------------------------------------
    print(f"\nTest Result: {len(threats)} threat(s) generated.\n")

    threat_rules = [t["_rule_id"] for t in threats]
    hosts        = [t["host"]     for t in threats]

    print("Verifying Scenarios:")

    # Scenario 1 — RULE-001 must fire for host1
    if "RULE-001" in threat_rules and "host1" in hosts:
        print("[PASS] Scenario 1: Brute Force (Same IP) detected.")
    else:
        print("[FAIL] Scenario 1: Brute Force (Same IP) NOT detected.")

    # Scenario 2 — RULE-001 must NOT fire for host2
    host2_rules = [t["_rule_id"] for t in threats if t["host"] == "host2"]
    if "RULE-001" in host2_rules:
        print("[FAIL] Scenario 2: Brute Force (Different IP) was incorrectly detected.")
    else:
        print("[PASS] Scenario 2: Brute Force (Different IP) ignored as expected.")

    # Scenario 3 — RULE-011 must fire
    if "RULE-011" in threat_rules:
        ps_threat = next(t for t in threats if t["_rule_id"] == "RULE-011")
        # base=70, powershell_execution(18) + encoded_command(25) + context_bonus(25) = 138
        # × multi_bonus(2 types → 1.10) × decay(replay time → 1.0) → clamped to 100
        print(f"[PASS] Scenario 3: PowerShell with Encoded Command detected.  Score: {ps_threat['confidence_score']}")
    else:
        print("[FAIL] Scenario 3: PowerShell with Encoded Command NOT detected.")

    # Scenario 4 — RULE-003 must fire
    if "RULE-003" in threat_rules:
        exfil_threat = next(t for t in threats if t["_rule_id"] == "RULE-003")
        print(f"[PASS] Scenario 4: Exfiltration with Rare Domain detected.     Score: {exfil_threat['confidence_score']}")
    else:
        print("[FAIL] Scenario 4: Exfiltration with Rare Domain NOT detected.")


if __name__ == "__main__":
    run_test()

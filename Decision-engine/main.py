"""
main.py — AEGIS Risk Fusion Engine — Full Demonstration
=========================================================
Demonstrates all 5 modules including the new Intelligence Layer.

Run:
    python main.py
"""

from __future__ import annotations

# ── Windows UTF-8 console fix ─────────────────────────────────────────────────
import sys, io
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import json
import logging
from pathlib import Path
from typing import Any, Dict, List

logging.basicConfig(level=logging.WARNING, format="%(levelname)s [%(name)s] %(message)s")

from aegis.decision_engine    import DecisionEngine, create_engine
from aegis.intelligence_layer import BusinessRule, IntelligenceLayer
from aegis.risk_engine        import WeightsConfig

# ── Terminal Colors ───────────────────────────────────────────────────────────

class C:
    RESET   = "\033[0m";  BOLD    = "\033[1m";  DIM     = "\033[2m"
    RED     = "\033[91m"; ORANGE  = "\033[93m"; YELLOW  = "\033[33m"
    GREEN   = "\033[92m"; BLUE    = "\033[94m"; CYAN    = "\033[96m"
    MAGENTA = "\033[95m"; WHITE   = "\033[97m"

def color_level(level: str) -> str:
    return {
        "CRITICAL": f"{C.BOLD}{C.RED}",
        "HIGH":     f"{C.BOLD}{C.ORANGE}",
        "MEDIUM":   f"{C.BOLD}{C.YELLOW}",
        "LOW":      f"{C.BOLD}{C.GREEN}",
    }.get(level, C.WHITE) + level + C.RESET

def score_bar(score: int, width: int = 40) -> str:
    filled = int((score / 100) * width)
    bar    = "=" * filled + "-" * (width - filled)
    color  = C.RED if score >= 80 else (C.ORANGE if score >= 60 else (C.YELLOW if score >= 35 else C.GREEN))
    return f"{color}[{bar}]{C.RESET} {C.BOLD}{score}/100{C.RESET}"

def print_header(title: str) -> None:
    print(f"\n{C.BOLD}{C.CYAN}{'=' * 72}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  {title}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}{'=' * 72}{C.RESET}")

def print_section(title: str) -> None:
    pad = max(1, 55 - len(title))
    print(f"\n{C.BOLD}{C.BLUE}  -- {title} {'-' * pad}{C.RESET}")


# ── Decision Printer ──────────────────────────────────────────────────────────

def print_decision(idx: int, scenario: str, result: Any) -> None:
    d  = result.to_dict()
    ev = d["event_summary"]
    fb = d["factor_breakdown"]
    il = d.get("intelligence", {})

    print(f"\n{C.BOLD}{C.MAGENTA}{'#' * 72}{C.RESET}")
    print(f"{C.BOLD}{C.MAGENTA}  [{idx}] {scenario}{C.RESET}")
    print(f"{C.BOLD}{C.MAGENTA}{'#' * 72}{C.RESET}")

    # Risk verdict
    print_section("RISK VERDICT")
    print(f"  Score        : {score_bar(d['risk_score'])}")
    print(f"  Threat Level : {color_level(d['threat_level'])}")
    print(f"  Confidence   : {C.BOLD}{d['confidence']:.2f}{C.RESET}")
    print(f"  Decision ID  : {C.DIM}{d['decision_id']}{C.RESET}")

    # Event context
    print_section("EVENT CONTEXT")
    tier_color = C.RED if ev['asset_tier'] == "CRITICAL" else (C.ORANGE if ev['asset_tier'] == "HIGH" else C.WHITE)
    print(f"  Host         : {C.CYAN}{ev['host']}{C.RESET}  "
          f"[{tier_color}{C.BOLD}{ev['asset_tier']}{C.RESET}]")
    print(f"  Event Type   : {ev['event_type']}")
    print(f"  Process      : {ev.get('process') or '—'}")
    print(f"  Source IP    : {ev.get('source_ip') or '—'}")
    print(f"  User         : {ev.get('user') or '—'}")
    freq_note = f"  {C.RED}** BURST **{C.RESET}" if ev['frequency_burst'] else ""
    print(f"  Frequency    : {ev['frequency']}x{freq_note}")
    if ev["chain_detected"]:
        print(f"  {C.RED}{C.BOLD}[!] ATTACK CHAIN : {ev['chain_pattern']}{C.RESET}")
    if ev["is_duplicate"]:
        print(f"  {C.DIM}[Duplicate suppressed]{C.RESET}")

    # Intelligence Layer block
    print_section("INTELLIGENCE LAYER  (Business Rules)")
    rules_fired = il.get("rules_fired", [])
    if rules_fired:
        print(f"  {C.BOLD}{C.RED}Rules Fired ({len(rules_fired)}):{C.RESET}")
        for r in rules_fired:
            print(f"    {C.RED}>{C.RESET} {r}")
        print(f"  Score Delta      : {C.BOLD}+{il.get('score_delta', 0):.1f}{C.RESET}")
        if il.get("threat_level_override"):
            print(f"  Level Override   : {C.RED}{C.BOLD}{il['threat_level_override']}{C.RESET}")
        flags = []
        if il.get("force_isolation"):   flags.append(f"{C.RED}FORCE ISOLATION{C.RESET}")
        if il.get("force_escalation"):  flags.append(f"{C.ORANGE}FORCE ESCALATION{C.RESET}")
        if il.get("approval_bypass"):   flags.append(f"{C.YELLOW}APPROVAL BYPASS{C.RESET}")
        if flags:
            print(f"  Active Flags     : {' | '.join(flags)}")
        print(f"\n  {C.BOLD}Business Reasoning:{C.RESET}")
        for reason in il.get("reasoning", [])[:2]:
            # Show first 200 chars
            short = reason[:200].replace("\n", " ")
            print(f"  {C.DIM}{short}{'...' if len(reason) > 200 else ''}{C.RESET}")
    else:
        print(f"  {C.DIM}No business rules fired — standard scoring applied.{C.RESET}")

    # MITRE
    print_section("MITRE ATT&CK")
    if d["technique"]:
        print(f"  Technique : {C.BOLD}{d['technique']}{C.RESET}  "
              f"({d.get('technique_name', '?')})")
        print(f"  Tactic    : {d['tactic']}  |  Weight: {d.get('tactic_weight', 0):.2f}")
        if len(d["all_techniques"]) > 1:
            others = ", ".join(t["technique_id"] for t in d["all_techniques"][1:])
            print(f"  Also      : {others}")
    else:
        print("  No MITRE mapping.")

    # Explanation
    print_section("EXPLANATION")
    for i, reason in enumerate(d["explanation"][:6], 1):
        is_business = any(kw in reason for kw in ["BUSINESS RULE", "FORCED", "MANDATORY"])
        is_critical = any(kw in reason for kw in
                          ["CRITICAL", "CHAIN", "BURST", "OVERRIDE", "LSASS"])
        if is_business:
            prefix = f"{C.MAGENTA}[BIZ]{C.RESET}"
        elif is_critical:
            prefix = f"{C.RED}[!]{C.RESET}  "
        else:
            prefix = f"{C.DIM}[{i}]{C.RESET}  "
        short = reason[:110].replace("\n", " ")
        print(f"  {prefix} {short}{'...' if len(reason) > 110 else ''}")

    # Scoring factors
    print_section("SCORING FACTORS")
    factors  = fb["factors"]
    weighted = fb["weighted_contributions"]
    print(f"  {'Factor':<13} {'Raw':>6}  {'Contribution':>14}")
    print(f"  {'-' * 38}")
    for name in ["severity", "frequency", "correlation", "context", "mitre"]:
        raw  = factors.get(name, 0)
        cont = weighted.get(name, 0)
        bar  = ">" * max(1, round(cont * 30))
        print(f"  {name.capitalize():<13} {raw:>6.3f}  {cont:>14.3f}  {C.DIM}{bar}{C.RESET}")
    print(f"  {'-' * 38}")
    print(f"  {'Raw Fused':<13} {fb['raw_fused']:>6.3f}   "
          f"Decay: {fb['decay']:.3f}  Final: {fb['final_raw']:.3f}")

    # SOAR Actions
    print_section(f"SOAR ACTIONS  [{d['playbook_name']}]")
    if d["playbook_escalated"]:
        print(f"  {C.YELLOW}** PLAYBOOK ESCALATED — manual actions promoted to auto **{C.RESET}")
    if il.get("approval_bypass"):
        print(f"  {C.RED}** APPROVAL BYPASS ACTIVE — all actions immediate **{C.RESET}")
    if il.get("force_isolation"):
        print(f"  {C.RED}** FORCED ISOLATION — host MUST be isolated NOW **{C.RESET}")

    auto_acts = d["actions"]["auto"]
    if auto_acts:
        print(f"\n  {C.BOLD}AUTO — Immediate, no approval:{C.RESET}")
        for a in auto_acts:
            forced_tag = f" {C.RED}[FORCED]{C.RESET}" if "[FORCED]" in a.get("label","") else ""
            print(f"    {C.GREEN}>> {a['action']:<24}{C.RESET}  {a['label']}{forced_tag}")
            print(f"       {C.DIM}{a['reason'][:90]}{C.RESET}")

    manual_acts = d["actions"]["manual"]
    if manual_acts:
        print(f"\n  {C.BOLD}MANUAL — Requires analyst approval:{C.RESET}")
        for a in manual_acts:
            print(f"    {C.ORANGE}?? {a['action']:<24}{C.RESET}  {a['label']}")
            print(f"       {C.DIM}Impact: {a['impact'][:80]}{C.RESET}")


# ── Scenario Library ──────────────────────────────────────────────────────────

class ScenarioLibrary:

    @staticmethod
    def single_failed_login() -> Dict:
        """Spec example — single failed login."""
        return {
            "host": "endpoint-01", "event_id": 4625,
            "event_type": "failed_login",
            "timestamp": "2026-04-09T02:45:00+00:00",
            "source_ip": "192.168.1.10", "process": "ssh", "metadata": {}
        }

    @staticmethod
    def ransomware_on_domain_controller() -> Dict:
        """
        INTELLIGENCE TEST: Ransomware on DC.
        Fires: RANSOMWARE_ON_CRITICAL_ASSET (P100) → force_isolation=True,
               approval_bypass=True, score+=20, override=CRITICAL
        """
        return {
            "host": "dc-prod-finance",
            "event_id": 4663,
            "event_type": "ransomware_activity",
            "timestamp": "2026-04-09T02:00:00+00:00",
            "source_ip": "10.1.0.99",
            "process": "svc.exe",
            "user": "SYSTEM",
            "metadata": {"files_modified": 12847, "extension": ".lockbit3"}
        }

    @staticmethod
    def lsass_dump_on_domain_controller() -> List[Dict]:
        """
        INTELLIGENCE TEST: PowerShell + LSASS dump on DC.
        Fires: LSASS_DUMP_ON_DOMAIN_CONTROLLER (P98) → score+=25, CRITICAL
        """
        return [
            {
                "host": "dc-prod-01",
                "event_id": 4104,
                "event_type": "powershell_execution",
                "timestamp": "2026-04-09T01:00:00+00:00",
                "source_ip": "10.0.0.50",
                "process": "powershell.exe",
                "user": "svc_account",
            },
            {
                "host": "dc-prod-01",
                "event_id": 4656,
                "event_type": "credential_dump",
                "timestamp": "2026-04-09T01:00:45+00:00",
                "source_ip": "10.0.0.50",
                "process": "lsass.exe",
                "user": "svc_account",
                "metadata": {"target_process": "lsass.exe", "access_mask": "0x1010"}
            },
        ]

    @staticmethod
    def privilege_escalation_on_payroll() -> Dict:
        """
        INTELLIGENCE TEST: Privesc on payroll server.
        Fires: PRIVESC_ON_REGULATED_ASSET (P95) → force_escalation, compliance alert
        """
        return {
            "host": "payroll-srv-02",
            "event_id": 4672,
            "event_type": "privilege_escalation",
            "timestamp": "2026-04-09T03:00:00+00:00",
            "source_ip": "10.2.0.55",
            "process": "cmd.exe",
            "user": "hruser",
            "metadata": {"escalated_to": "SYSTEM"}
        }

    @staticmethod
    def brute_force_burst_on_server() -> List[Dict]:
        """
        INTELLIGENCE TEST: Brute force burst against a server.
        Fires: BRUTE_FORCE_BURST_CRITICAL (P75) + CROSS_HOST_CREDENTIAL_SPRAY (P50)
        """
        return [
            {
                "host": "srv-db-01",
                "event_id": 4625,
                "event_type": "failed_login",
                "timestamp": "2026-04-09T02:30:00+00:00",
                "source_ip": "185.220.10.45",
                "process": "sshd",
                "user": f"admin{i}",
            }
            for i in range(12)  # 12 rapid failed logins
        ]

    @staticmethod
    def ransomware_on_standard_endpoint() -> Dict:
        """
        COMPARISON: Same ransomware event on a standard (non-critical) endpoint.
        Fires: DATA_EXFILTRATION rule only — no forced isolation.
        Shows how asset tier changes the business decision.
        """
        return {
            "host": "workstation-user-42",
            "event_id": 4663,
            "event_type": "ransomware_activity",
            "timestamp": "2026-04-09T02:00:00+00:00",
            "source_ip": "10.1.0.99",
            "process": "svc.exe",
            "user": "user42",
            "metadata": {"files_modified": 234, "extension": ".lockbit3"}
        }


# ── Main Demo ─────────────────────────────────────────────────────────────────

def main() -> None:
    print_header("AEGIS Risk Fusion Engine v1.1 -- with Intelligence Layer")
    print(f"\n  {C.DIM}Pipeline: event_processor -> mitre_mapper -> risk_engine"
          f" -> intelligence_layer (*NEW*) -> playbook_engine -> decision_engine{C.RESET}")

    output_dir = Path(__file__).parent / "output" / "decisions"
    engine = create_engine(output_dir=output_dir)
    scenarios = ScenarioLibrary()
    idx = 0

    # ── [1] Baseline: single failed login (no rules fire) ─────────────────
    idx += 1
    engine.reset_history()
    r1 = engine.analyze(scenarios.single_failed_login())
    print_decision(idx, "Baseline -- Single Failed Login (No Rules Fire)", r1)

    # ── [2] INTELLIGENCE: Ransomware on Domain Controller ─────────────────
    idx += 1
    engine.reset_history()
    r2 = engine.analyze(scenarios.ransomware_on_domain_controller())
    print_decision(idx, "INTEL: Ransomware on DC -- Rule P100 Fires", r2)

    # ── [3] INTELLIGENCE: LSASS dump on DC (multi-event) ──────────────────
    idx += 1
    engine.reset_history()
    r3_all = engine.analyze_batch(scenarios.lsass_dump_on_domain_controller())
    print_decision(idx, "INTEL: LSASS Dump on Domain Controller -- Rule P98", r3_all[-1])

    # ── [4] INTELLIGENCE: Privesc on payroll server ───────────────────────
    idx += 1
    engine.reset_history()
    r4 = engine.analyze(scenarios.privilege_escalation_on_payroll())
    print_decision(idx, "INTEL: PrivEsc on Payroll -- Compliance Rule P95", r4)

    # ── [5] INTELLIGENCE: Brute force burst on DB server ──────────────────
    idx += 1
    engine.reset_history()
    r5_all = engine.analyze_batch(scenarios.brute_force_burst_on_server())
    print_decision(idx, "INTEL: Brute Force Burst on DB Server -- Rules P75 + P50", r5_all[-1])

    # ── [6] COMPARISON: Same ransomware on standard endpoint ──────────────
    idx += 1
    engine.reset_history()
    r6 = engine.analyze(scenarios.ransomware_on_standard_endpoint())
    print_decision(idx, "COMPARE: Same Ransomware on Standard Endpoint (no forced isolation)", r6)

    # ── Summary: DC vs Standard endpoint comparison ────────────────────────
    print_header("INTELLIGENCE IMPACT COMPARISON -- DC vs Standard Endpoint")
    print(f"\n  {C.DIM}Same ransomware event. Different host. Different business decision.{C.RESET}")
    print()

    d2 = r2.to_dict()
    d6 = r6.to_dict()
    i2 = d2["intelligence"]
    i6 = d6["intelligence"]

    print(f"  {'Metric':<30}  {'DC (CRITICAL)':<22}  {'Workstation (STANDARD)'}")
    print(f"  {'-' * 78}")
    print(f"  {'Host':<30}  {d2['event_summary']['host']:<22}  {d6['event_summary']['host']}")
    print(f"  {'Risk Score':<30}  {C.RED}{d2['risk_score']!s:<22}{C.RESET}  {C.YELLOW}{d6['risk_score']}{C.RESET}")
    print(f"  {'Threat Level':<30}  {color_level(d2['threat_level']):<30}  {color_level(d6['threat_level'])}")
    print(f"  {'Rules Fired':<30}  {len(i2.get('rules_fired', [])):<22}  {len(i6.get('rules_fired', []))}")
    print(f"  {'Score Delta':<30}  +{i2.get('score_delta', 0):<21.1f}  +{i6.get('score_delta', 0):.1f}")
    print(f"  {'Force Isolation':<30}  {C.RED}{str(i2.get('force_isolation', False)):<22}{C.RESET}  "
          f"{str(i6.get('force_isolation', False))}")
    print(f"  {'Approval Bypass':<30}  {C.RED}{str(i2.get('approval_bypass', False)):<22}{C.RESET}  "
          f"{str(i6.get('approval_bypass', False))}")
    print(f"  {'Auto Actions':<30}  {len(d2['actions']['auto']):<22}  {len(d6['actions']['auto'])}")
    print(f"  {'Manual Actions':<30}  {len(d2['actions']['manual']):<22}  {len(d6['actions']['manual'])}")

    # ── Full Summary Table ────────────────────────────────────────────────
    print_header("FULL DECISION SUMMARY")
    print(f"\n  {'#':<3} {'Scenario':<44} {'Score':>5}  {'Level':<10}  {'Rules':>5}  {'Isolate'}")
    print(f"  {'-' * 80}")

    all_results = [
        ("Single Failed Login",              r1),
        ("Ransomware on DC [P100]",           r2),
        ("LSASS Dump on DC [P98]",            r3_all[-1]),
        ("PrivEsc on Payroll [P95]",          r4),
        ("Brute Force Burst DB [P75+P50]",    r5_all[-1]),
        ("Ransomware Standard Endpoint",      r6),
    ]
    for i, (name, r) in enumerate(all_results, 1):
        d  = r.to_dict()
        il = d.get("intelligence", {})
        lv = d["threat_level"]
        lv_c = {
            "CRITICAL": C.RED, "HIGH": C.ORANGE,
            "MEDIUM": C.YELLOW, "LOW": C.GREEN
        }.get(lv, "")
        isolate = f"{C.RED}YES{C.RESET}" if il.get("force_isolation") else "no"
        rules   = len(il.get("rules_fired", []))
        print(f"  {i:<3} {name:<44} {d['risk_score']:>5}  "
              f"{lv_c}{lv:<10}{C.RESET}  {rules:>5}  {isolate}")

    print(f"\n  {C.DIM}JSON decisions saved to: {output_dir}{C.RESET}")
    print(f"\n{C.BOLD}{C.CYAN}{'=' * 72}{C.RESET}\n")


if __name__ == "__main__":
    main()

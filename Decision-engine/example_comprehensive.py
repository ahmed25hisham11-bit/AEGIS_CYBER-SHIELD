"""
example_comprehensive.py — AEGIS Complete System Demonstration
==============================================================

This script demonstrates the entire AEGIS pipeline:
  1. Raw security events (from various sources)
  2. Risk Fusion Engine (multi-factor scoring)
  3. Decision Engine (rule-based response)
  4. Playbook Engine (MITRE-based action mapping)
  5. Response Engine (action execution + feedback)
  6. Anomaly Detector (behavioral analysis)

Run:
    python example_comprehensive.py

Output:
    - Decision reports (with full explainability)
    - Risk breakdown (score components)
    - Action recommendations (auto + manual)
    - Anomaly insights
    - Feedback loop analysis
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-8s [%(name)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

# Import AEGIS components
from aegis.decision_engine import DecisionEngine, DecisionOutput
from aegis.response_engine import ResponseEngine
from aegis.anomaly_detector import AnomalyDetector
from aegis.mitre_mapper import MitreMapper

# ── Colors for terminal output ────────────────────────────────────────────────

class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    ORANGE  = "\033[93m"
    YELLOW  = "\033[33m"
    GREEN   = "\033[92m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"

def color_level(level: str) -> str:
    colors = {
        "CRITICAL": f"{Colors.BOLD}{Colors.RED}",
        "HIGH":     f"{Colors.BOLD}{Colors.ORANGE}",
        "MEDIUM":   f"{Colors.BOLD}{Colors.YELLOW}",
        "LOW":      f"{Colors.BOLD}{Colors.GREEN}",
    }
    return colors.get(level, Colors.WHITE) + level + Colors.RESET

def risk_bar(score: int, width: int = 40) -> str:
    filled = int((score / 100) * width)
    bar = "=" * filled + "-" * (width - filled)
    color = (
        Colors.RED if score >= 80 else
        Colors.ORANGE if score >= 60 else
        Colors.YELLOW if score >= 35 else
        Colors.GREEN
    )
    return f"{color}[{bar}]{Colors.RESET} {Colors.BOLD}{score}/100{Colors.RESET}"

def print_header(title: str) -> None:
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'=' * 80}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.CYAN}  {title}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'=' * 80}{Colors.RESET}")

def print_section(title: str) -> None:
    pad = max(1, 65 - len(title))
    print(f"\n{Colors.BOLD}{Colors.BLUE}  -- {title} {'-' * pad}{Colors.RESET}")

# ── Example Events ────────────────────────────────────────────────────────────

EXAMPLE_EVENTS: List[Dict[str, Any]] = [
    {
        "name": "Ransomware Activity on DC",
        "event": {
            "event_id": "evt-001",
            "host": "dc-prod-01",
            "event_type": "ransomware_activity",
            "timestamp": (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat(),
            "severity": 10,
            "confidence": 0.95,
            "source_ip": "192.168.1.50",
            "user": "admin",
            "process": "explorer.exe",
            "file_modified": "C:\\Windows\\System32\\config\\sam",
        }
    },
    {
        "name": "Credential Dump Attempt",
        "event": {
            "event_id": "evt-002",
            "host": "workstation-05",
            "event_type": "credential_dump",
            "timestamp": (datetime.now(timezone.utc) - timedelta(seconds=20)).isoformat(),
            "severity": 9,
            "confidence": 0.88,
            "source_ip": "10.0.0.15",
            "user": "sardar",
            "process": "mimikatz.exe",
            "dump_target": "lsass.exe",
        }
    },
    {
        "name": "Brute Force Attack",
        "event": {
            "event_id": "evt-003",
            "host": "srv-auth-01",
            "event_type": "brute_force",
            "timestamp": (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(),
            "severity": 7,
            "confidence": 0.92,
            "source_ip": "203.0.113.45",
            "user": "unknown",
            "failed_attempts": 50,
            "target": "Administrator",
        }
    },
    {
        "name": "Network Connection to C2",
        "event": {
            "event_id": "evt-004",
            "host": "employee-laptop-12",
            "event_type": "network_connection",
            "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(),
            "severity": 8,
            "confidence": 0.85,
            "source_ip": "172.16.0.50",
            "dest_ip": "192.0.2.100",
            "dest_port": 4444,
            "protocol": "TCP",
            "process": "chrome.exe",
        }
    },
    {
        "name": "Suspicious PowerShell Execution",
        "event": {
            "event_id": "evt-005",
            "host": "server-web-02",
            "event_type": "powershell_execution",
            "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
            "severity": 6,
            "confidence": 0.70,
            "source_ip": "10.0.1.100",
            "user": "iis_user",
            "process": "powershell.exe",
            "command": "IEX (New-Object Net.WebClient).DownloadString(...)",
        }
    },
    {
        "name": "Lateral Movement Detected",
        "event": {
            "event_id": "evt-006",
            "host": "workstation-08",
            "event_type": "lateral_movement",
            "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
            "severity": 8,
            "confidence": 0.91,
            "source_ip": "10.0.0.15",
            "user": "sardar",
            "target_host": "dc-prod-01",
            "protocol": "SMB",
        }
    },
]

# ── Main Demo ─────────────────────────────────────────────────────────────────

def main():
    print_header("AEGIS — AI-Driven XDR & DFIR Platform")
    print(f"\n{Colors.BOLD}Risk Fusion Engine + Decision Engine + Response Engine{Colors.RESET}")
    print(f"{Colors.DIM}Comprehensive demonstration of the AEGIS pipeline{Colors.RESET}")
    
    # Initialize engines
    print_section("Initializing Engines")
    decision_engine = DecisionEngine()
    response_engine = ResponseEngine(enable_mock_execution=True, enable_feedback_loop=True)
    anomaly_detector = AnomalyDetector(anomaly_threshold=0.7)
    
    print("  ✓ Decision Engine initialized")
    print("  ✓ Response Engine initialized")
    print("  ✓ Anomaly Detector initialized")
    
    # Process each example event
    results: List[Dict[str, Any]] = []
    
    for idx, example in enumerate(EXAMPLE_EVENTS, 1):
        print_section(f"Event {idx}: {example['name']}")
        
        event = example["event"]
        raw_event = event.copy()
        
        # ── Stage 1: Decision Engine (full 5-stage pipeline) ────────────────
        print(f"  Processing: {event['event_type']} on {event['host']}")
        decision: DecisionOutput = decision_engine.analyze(raw_event)
        
        # ── Display Risk Verdict ────────────────────────────────────────────
        print_section(f"Risk Verdict")
        d = decision.to_dict()
        print(f"  Risk Score    : {risk_bar(d['risk_score'])}")
        print(f"  Threat Level  : {color_level(d['threat_level'])}")
        print(f"  Confidence    : {Colors.BOLD}{d['confidence']:.1%}{Colors.RESET}")
        if d['technique']:
            print(f"  MITRE Technique: {Colors.CYAN}{d['technique']}{Colors.RESET} "
                  f"({d['technique_name']})")
        
        # ── Display Risk Breakdown ──────────────────────────────────────────
        if d['factor_breakdown']:
            breakdown = d['factor_breakdown']
            print_section("Risk Breakdown (Factor Contributions)")
            factors = breakdown['factors']
            weighted = breakdown['weighted_contributions']
            
            print(f"  Severity      : {factors['severity']:.3f} (weighted: {weighted['weighted_severity']:.3f})")
            print(f"  Frequency     : {factors['frequency']:.3f} (weighted: {weighted['weighted_frequency']:.3f})")
            print(f"  Correlation   : {factors['correlation']:.3f} (weighted: {weighted['weighted_correlation']:.3f})")
            print(f"  Context       : {factors['context']:.3f} (weighted: {weighted['weighted_context']:.3f})")
            print(f"  MITRE         : {factors['mitre']:.3f} (weighted: {weighted['weighted_mitre']:.3f})")
            print(f"  {Colors.DIM}─ Raw fused: {breakdown['raw_fused']:.3f}{Colors.RESET}")
            print(f"  {Colors.DIM}─ Decay mult: {breakdown['decay']:.3f}{Colors.RESET}")
            print(f"  {Colors.DIM}─ Final raw: {breakdown['final_raw']:.3f}{Colors.RESET}")
        
        # ── Display Explanation ─────────────────────────────────────────────
        if d['explanation']:
            print_section("Risk Explanation (Top Reasons)")
            for i, reason in enumerate(d['explanation'][:3], 1):
                print(f"  {i}. {reason}")
        
        # ── Display SOAR Actions ────────────────────────────────────────────
        if d['actions']:
            actions = d['actions']
            auto_count = len(actions.get('auto', []))
            manual_count = len(actions.get('manual', []))
            
            print_section("SOAR Actions")
            if auto_count > 0:
                print(f"  {Colors.RED}Auto Actions ({auto_count}):{Colors.RESET}")
                for action in actions['auto'][:3]:
                    print(f"    • {Colors.BOLD}{action.get('label', 'Unknown')}{Colors.RESET}")
                    print(f"      {action.get('description', '')}")
            
            if manual_count > 0:
                print(f"  {Colors.YELLOW}Manual Actions ({manual_count}):{Colors.RESET}")
                for action in actions['manual'][:2]:
                    print(f"    • {Colors.BOLD}{action.get('label', 'Unknown')}{Colors.RESET}")
                    print(f"      {action.get('description', '')}")
        
        # ── Stage 2: Response Engine (execute actions) ──────────────────────
        print_section("Response Execution")
        auto_actions = d['actions'].get('auto', [])
        manual_actions = d['actions'].get('manual', [])
        
        response_report = response_engine.execute(
            decision_id=d['decision_id'],
            auto_actions=auto_actions,
            manual_actions=manual_actions,
            event_host=event['host'],
            event_type=event['event_type'],
            risk_score=d['risk_score'],
            threat_level=d['threat_level'],
            time_to_detect=2.5,
        )
        
        print(f"  Actions Executed  : {response_report.successful}/{response_report.total_actions}")
        print(f"  Pending Approval  : {response_report.pending_approval}")
        print(f"  Containment Level : {Colors.BOLD}{response_report.containment_level.upper()}{Colors.RESET}")
        print(f"  Response Time     : {response_report.total_time_ms:.1f}ms")
        
        # ── Stage 3: Anomaly Detection ──────────────────────────────────────
        print_section("Anomaly Detection")
        anomaly = anomaly_detector.detect(
            event_id=event['event_id'],
            host=event['host'],
            event_type=event['event_type'],
            user=event.get('user'),
            process=event.get('process'),
            ip=event.get('source_ip'),
            risk_score=d['risk_score'],
            frequency=1,
        )
        
        print(f"  Anomaly Score     : {Colors.BOLD}{anomaly.anomaly_score:.2%}{Colors.RESET}")
        print(f"  Is Anomalous      : {Colors.BOLD}{str(anomaly.is_anomalous).upper()}{Colors.RESET}")
        if anomaly.anomaly_type:
            print(f"  Anomaly Type      : {anomaly.anomaly_type.value}")
        if anomaly.explanation:
            print(f"  Evidence          : {anomaly.explanation[0]}")
        
        # Store result
        results.append({
            "event_name": example['name'],
            "decision": d,
            "response": response_report.to_dict(),
            "anomaly": anomaly.to_dict(),
        })
    
    # ── Summary Report ────────────────────────────────────────────────────────
    print_header("Summary Report")
    
    total_events = len(EXAMPLE_EVENTS)
    critical_count = sum(1 for r in results if r['decision']['threat_level'] == 'CRITICAL')
    high_count = sum(1 for r in results if r['decision']['threat_level'] == 'HIGH')
    anomalies_count = sum(1 for r in results if r['anomaly']['is_anomalous'])
    
    print_section("Event Statistics")
    print(f"  Total Events Analyzed  : {total_events}")
    print(f"  {Colors.RED}CRITICAL Threats       : {critical_count}{Colors.RESET}")
    print(f"  {Colors.ORANGE}HIGH Threats           : {high_count}{Colors.RESET}")
    print(f"  {Colors.YELLOW}Anomalies Detected     : {anomalies_count}{Colors.RESET}")
    
    # Average risk score
    avg_risk = sum(r['decision']['risk_score'] for r in results) / len(results)
    print(f"  Average Risk Score     : {avg_risk:.1f}")
    
    # Action statistics
    total_actions = sum(len(r['response']['auto_actions_taken']) for r in results)
    total_executed = sum(r['response']['successful'] for r in results)
    print_section("Response Statistics")
    print(f"  Total Actions Executed : {total_executed}/{total_actions}")
    print(f"  Success Rate           : {100 * total_executed / total_actions:.1f}%")
    
    # Feedback loop signals
    feedback_signals = response_engine.feedback_log
    if feedback_signals:
        print_section("Feedback Loop Signals")
        for signal in feedback_signals[-3:]:
            print(f"  • {signal.signal_type.upper()}: {signal.details}")
    
    # ── Output JSON Report ──────────────────────────────────────────────────
    print_section("Exporting Results")
    output_file = Path("aegis_analysis_report.json")
    report_data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_events": total_events,
            "critical_threats": critical_count,
            "high_threats": high_count,
            "anomalies": anomalies_count,
            "average_risk_score": round(avg_risk, 1),
            "actions_executed": total_executed,
            "actions_total": total_actions,
        },
        "events": results,
    }
    
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
    
    print(f"  ✓ Report saved to {output_file}")
    print(f"  ✓ Total report size: {output_file.stat().st_size:,} bytes")
    
    print_header("Demonstration Complete")
    print(f"\n{Colors.GREEN}{Colors.BOLD}✓ All stages completed successfully!{Colors.RESET}\n")

if __name__ == "__main__":
    main()

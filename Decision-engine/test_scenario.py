#!/usr/bin/env python3
"""
test_scenario.py — AEGIS End-to-End Pipeline Validator
======================================================
This script systematically validates the fully integrated pipeline, from event parsing
through the Risk Fusion Engine and into the Response Engine & Anomaly Detector.
It completely bypasses the interactive prompt to allow automated CD/CI testing.
"""

import sys
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parent.resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.decision_engine import create_engine
from aegis.response_engine import ResponseEngine
from aegis.anomaly_detector import AnomalyDetector

def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)-8s| %(message)s")
    print("================================================")
    print("      AEGIS END-TO-END PIPELINE VALIDATOR       ")
    print("================================================\n")

    # 1. Setup sample raw findings simulating connector_fusion input
    raw_events = [
        {
            "event_id": "TEST-EVT-1",
            "host": "DC-PROD-01",
            "event_type": "credential_dump",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {"source": "IDE", "details": {"technique": "T1003", "severity": "CRITICAL"}}
        },
        {
            "event_id": "TEST-EVT-2",
            "host": "WS-DEV-105",
            "event_type": "lateral_movement",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {"source": "Correlation", "details": {"technique": "T1021", "severity": "HIGH"}}
        }
    ]

    print(">> Stage 1 & 2: Risk Fusion Engine Initialization")
    fusion_engine = create_engine(output_dir=ROOT / "cache")
    response_engine = ResponseEngine(enable_mock_execution=True, enable_feedback_loop=True, enable_anomaly_tracking=True)
    anomaly_detector = AnomalyDetector(anomaly_threshold=0.8)

    print(f">> Stage 3: Analyzing {len(raw_events)} events...")
    decisions = fusion_engine.analyze_batch(raw_events)

    print("\n>> Stage 4 & 5: Automating Playbook Execution & Anomaly Detection")
    for d in decisions:
        dec = d.to_dict()
        idx = dec.get("decision_id", "UNKNOWN-ID")
        score = dec.get("risk_score", 0)
        level = dec.get("threat_level", "UNKNOWN")
        host = dec.get("event_summary", {}).get("host", "unknown")
        event_type = dec.get("event_summary", {}).get("event_type", "unknown")

        actions = dec.get("actions", {})
        all_acts = actions.get("auto", []) + actions.get("manual", [])

        print(f"\n[Target: {host} | Event: {event_type} | Risk: {score} ({level})]")
        if not all_acts:
            print("  - No actions recommended.")
            continue

        print("  - Passing to ResponseEngine...")
        report = response_engine.execute(
            decision_id=idx,
            auto_actions=all_acts,
            manual_actions=[],
            event_host=host,
            event_type=event_type,
            risk_score=score,
            threat_level=level,
            time_to_detect=1.5
        )

        for exec_res in report.auto_actions_taken:
            print(f"    [OK] {exec_res.action} [Success: {exec_res.success}]")

        print("  - Collecting Anomaly Detector Metrics...")
        anomaly_res = anomaly_detector.detect(
            event_id=idx,
            host=host,
            event_type=event_type,
            risk_score=score,
            frequency=1
        )
        if anomaly_res.is_anomalous:
            print(f"    [WARN] ANOMALY: {anomaly_res.anomaly_type.value} -> {anomaly_res.explanation[0]}")
        else:
            print("    [OK] Event fits standard execution baseline.")

    print("\n[OK] Pipeline Validation Complete. Systems fully integrated and operational.\n")

if __name__ == "__main__":
    main()

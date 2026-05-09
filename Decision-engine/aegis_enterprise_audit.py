#!/usr/bin/env python3
"""
aegis_enterprise_audit.py — Enterprise Security Audit & Performance Benchmark
=============================================================================
Runs rigorous red-team APT simulations, injects poisoned schema data to test
failure tolerance, and runs synthetic loop benchmarks to evaluate module speed.
"""

import sys
import time
import uuid
import logging
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parent.resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.decision_engine import create_engine

# Silence standard logs to focus on test results
logging.getLogger("aegis").setLevel(logging.CRITICAL)

def test_red_team_apt(engine):
    print("\n================================================")
    print("   TEST 1: RED TEAM APT SIMULATION (MULTI-STAGE)")
    print("================================================")
    host = "DC-CORP-SQL-01"
    
    # 5-Stage Attack Simulation
    stages = [
        {"host": host, "event_type": "port_scan", "desc": "Stage 1: Discovery (T1046)"},
        {"host": host, "event_type": "brute_force", "desc": "Stage 2: Initial Access (T1110)"},
        {"host": host, "event_type": "successful_login", "desc": "Stage 3: Valid Accounts (T1078)"},
        {"host": host, "event_type": "credential_dump", "desc": "Stage 4: Credential Access (T1003)"},
        {"host": host, "event_type": "lateral_movement", "desc": "Stage 5: Lateral Movement (T1021)"},
    ]
    
    for i, stg in enumerate(stages):
        evt = {"event_id": str(uuid.uuid4())[:8], "host": stg["host"], "event_type": stg["event_type"], "timestamp": datetime.now(timezone.utc).isoformat()}
        res = engine.analyze(evt)
        dec = res.to_dict()
        score = dec.get("risk_score", 0)
        level = dec.get("threat_level", "UNKNOWN")
        chain = dec.get("event_summary", {}).get("chain_pattern")
        print(f"[{stg['desc']}] => Score: {score} | Level: {level}")
        if chain:
            print(f"    [!] AI CHAIN DETECTED: {chain}")
        time.sleep(0.1)

def test_failure_resilience(engine):
    print("\n================================================")
    print("   TEST 2: ENGINE FAILURE & POISON RESILIENCE   ")
    print("================================================")
    
    poisoned_batch = [
        {}, # Empty dictionary
        "Completely invalid string payload instead of dict",
        {"host": "valid", "event_type": "credential_dump"}, # Valid
        None, # Null Object
        {"event_type": 123456789}, # Invalid types
        {"host": "valid2", "event_type": "ransomware_activity"} # Valid
    ]
    
    try:
        print(f"Injecting {len(poisoned_batch)} corrupted events into batch analyzer...")
        res = engine.analyze_batch(poisoned_batch)
        print(f"[OK] Batch survived! Extracted {len(res)} valid decisions from the poison dump.")
        for r in res:
            print(f"    -> Extracted Target: {r.to_dict().get('event_summary', {}).get('host')}")
    except Exception as e:
        print(f"[CRITICAL FAIL] Engine Crashed on poorly formatted data: {e}")

def test_performance(engine):
    print("\n================================================")
    print("   TEST 3: PERFORMANCE BENCHMARK (1,000 EPS)    ")
    print("================================================")
    
    payloads = []
    events_to_generate = 1000
    for i in range(events_to_generate):
        payloads.append({
            "event_id": str(i),
            "host": f"WS-RANDOM-{i%100}",
            "event_type": "successful_login",
            "timestamp": datetime.now(timezone.utc).isoformat()
        })
    
    print(f"Synthesized {events_to_generate} events. Commencing benchmark...")
    start_time = time.time()
    
    # We turn off inner logging completely
    engine.analyze_batch(payloads)
    
    end_time = time.time()
    duration = end_time - start_time
    eps = events_to_generate / duration
    print(f"[OK] Processed {events_to_generate} events in {duration:.3f} seconds.")
    print(f"[OK] Velocity: {eps:.1f} EPS (Events Per Second)")

def main():
    print("Initializing Enterprise Decision Engine...")
    engine = create_engine(output_dir=None) # We don't need disk saves for tests
    
    test_red_team_apt(engine)
    test_failure_resilience(engine)
    test_performance(engine)
    print("\n[COMPLETE] Enterprise tests finished.")

if __name__ == "__main__":
    main()

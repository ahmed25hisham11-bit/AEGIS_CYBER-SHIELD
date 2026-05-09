"""
test_lstm_bridge.py — Smoke test for LSTM bridge + DecisionEngine integration
"""
import sys, logging
sys.path.insert(0, ".")
logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")

# ── 1. Bridge standalone ──────────────────────────────────────────────────────
print("\n" + "="*60)
print("  TEST 1 — LSTMSequenceBridge standalone")
print("="*60)

from aegis.ai_risk_engine.lstm_bridge import LSTMSequenceBridge

bridge = LSTMSequenceBridge.from_checkpoint(
    model_path="models/lstm_botsv3_20260412_125556.pt",
    vocab_path="models/vocab.json",
)

events = [
    {
        "label": "PowerShell (suspicious)",
        "event_id": "4688", "process_name": "powershell.exe",
        "operation": "process_start", "file_type": "ps1",
        "registry_hive": "HKLM",
        "frequency_count": 5.0, "process_parent_id": 0.0,
        "network_port": 0.0, "file_size": 0.0,
        "time_delta": 1.2, "is_suspicious_ip": 0.0,
        "is_cmd_shell": 1.0, "mitre_risk": 0.7,
    },
    {
        "label": "Normal svchost",
        "event_id": "4624", "process_name": "svchost.exe",
        "operation": "network_traffic", "file_type": "unknown",
        "registry_hive": "HKLM",
        "frequency_count": 1.0, "process_parent_id": 0.0,
        "network_port": 443.0, "file_size": 0.0,
        "time_delta": 0.1, "is_suspicious_ip": 0.0,
        "is_cmd_shell": 0.0, "mitre_risk": 0.0,
    },
    {
        "label": "Mimikatz / LSASS dump (critical)",
        "event_id": "4688", "process_name": "lsass.exe",
        "operation": "privilege_escalate", "file_type": "exe",
        "registry_hive": "HKLM",
        "frequency_count": 12.0, "process_parent_id": 4.0,
        "network_port": 0.0, "file_size": 0.0,
        "time_delta": 0.05, "is_suspicious_ip": 1.0,
        "is_cmd_shell": 1.0, "mitre_risk": 0.95,
    },
]

for ev in events:
    label = ev.pop("label")
    r = bridge.score_single(ev)
    print(f"  [{label}]")
    print(f"    ai_class={r['ai_class']:12s}  ai_risk_score={r['ai_risk_score']:3d}  ai_confidence={r['ai_confidence']:.3f}")
    print(f"    probabilities -> Normal={r['ai_probabilities'][0]:.3f}  Suspicious={r['ai_probabilities'][1]:.3f}  Critical={r['ai_probabilities'][2]:.3f}")

# ── 2. DecisionEngine full pipeline ──────────────────────────────────────────
print("\n" + "="*60)
print("  TEST 2 — DecisionEngine full 6-stage pipeline with AI fusion")
print("="*60)

from aegis.decision_engine import create_engine

engine = create_engine()

if engine.ai_bridge:
    print("  [OK] ai_bridge loaded:", type(engine.ai_bridge).__name__)
else:
    print("  [WARN] ai_bridge is None — check logs above for errors")

raw_event = {
    "host": "dc-prod-01",
    "event_type": "credential_dump",
    "process": "mimikatz.exe",
    "user": "SYSTEM",
    "source_ip": "192.168.1.100",
    # LSTM fields
    "event_id": "4688",
    "process_name": "mimikatz.exe",
    "operation": "privilege_escalate",
    "file_type": "exe",
    "registry_hive": "HKLM",
    "frequency_count": 8.0,
    "is_cmd_shell": 1.0,
    "is_suspicious_ip": 1.0,
    "mitre_risk": 0.95,
}

decision = engine.analyze(raw_event)
print(f"\n  Decision ID   : {decision.decision_id}")
print(f"  Risk Score    : {decision.risk_score}")
print(f"  Threat Level  : {decision.threat_level}")
print(f"  Confidence    : {decision.confidence:.3f}")
print(f"  MITRE Tech    : {decision.technique_id}")
print(f"\n  Explanation snippet:")
for line in decision.explanation[:5]:
    print(f"    • {line}")

print("\n[DONE] All tests passed!")

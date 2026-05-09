# AEGIS Quick Start Guide
## Get Running in 5 Minutes

---

## Installation

```bash
# Copy the aegis package to your project
cp -r aegis/ your_project/

# No external dependencies required!
```

---

## 5-Minute Tutorial

### Step 1: Create a Decision Engine

```python
from aegis.decision_engine import DecisionEngine

# Initialize (creates all sub-engines)
engine = DecisionEngine()
```

### Step 2: Create a Security Event

```python
event = {
    "host": "workstation-01",
    "event_type": "credential_dump",
    "severity": 9,
    "confidence": 0.88,
    "user": "admin",
    "process": "mimikatz.exe",
    "source_ip": "192.168.1.50",
    "timestamp": "2024-01-15T10:30:00Z",
}
```

### Step 3: Analyze the Event

```python
# Full 5-stage pipeline in one call
decision = engine.analyze(event)

# Get results
print(f"Risk Score: {decision.risk_score}/100")
print(f"Threat Level: {decision.threat_level}")
```

### Step 4: Execute Response

```python
from aegis.response_engine import ResponseEngine

response_engine = ResponseEngine()

response = response_engine.execute(
    decision_id=decision.decision_id,
    auto_actions=decision.actions['auto'],
    manual_actions=decision.actions['manual'],
    event_host=event['host'],
    risk_score=decision.risk_score,
    event_type=event['event_type'],
)

print(f"Actions: {response.successful} executed")
```

### Step 5: Detect Anomalies

```python
from aegis.anomaly_detector import AnomalyDetector

detector = AnomalyDetector()

anomaly = detector.detect(
    event_id=event.get('event_id', 'evt-unknown'),
    host=event['host'],
    event_type=event['event_type'],
    risk_score=decision.risk_score,
)

print(f"Anomalous: {anomaly.is_anomalous}")
```

---

## Output Examples

### Decision Output

```json
{
  "decision_id": "dec-2024-01-15-001",
  "risk_score": 92,
  "threat_level": "CRITICAL",
  "confidence": 0.88,
  "technique": "T1003",
  "technique_name": "LSASS Memory",
  "threat": "HIGH",
  "explanation": [
    "Credential access technique detected (T1003)",
    "High frequency: 5 events in 5 minutes (burst detected)",
    "Severity weight for credential_dump: 1.00",
    "Critical asset (workstation-01): multiplier applied"
  ],
  "actions": {
    "auto": [
      {
        "action": "dump_memory",
        "label": "Forensic Memory Dump",
        "description": "Capture volatile memory for analysis"
      },
      {
        "action": "block_ip",
        "label": "Block Source IP",
        "description": "Add source IP to firewall deny"
      }
    ],
    "manual": [
      {
        "action": "kill_process",
        "label": "Terminate Process",
        "requires_approval": true
      }
    ]
  },
  "playbook_name": "Credential Access (T1003)",
  "playbook_escalated": true
}
```

### Response Report

```json
{
  "decision_id": "dec-2024-01-15-001",
  "timestamp": "2024-01-15T10:30:05Z",
  "total_actions": 3,
  "successful": 2,
  "failed": 0,
  "pending_approval": 1,
  "auto_actions_taken": [
    {
      "action_id": "act-001",
      "action": "dump_memory",
      "status": "success",
      "execution_time_ms": 45.2,
      "metrics": {
        "dump_size_mb": 8192,
        "duration_s": 45
      }
    },
    {
      "action_id": "act-002",
      "action": "block_ip",
      "status": "success",
      "metrics": {
        "firewall_updated": true
      }
    }
  ],
  "containment_level": "partial", 
  "total_time_ms": 127.5
}
```

### Anomaly Detection

```json
{
  "event_id": "evt-001",
  "host": "workstation-01",
  "anomaly_score": 0.85,
  "is_anomalous": true,
  "anomaly_type": "behavioral_deviation",
  "explanation": [
    "User behavior anomaly: new process 'mimikatz.exe' (reputation score: 0.95)",
    "Timing anomaly: event at 10:30 (off-hours for this host)",
    "Frequency anomaly: 5 events in 5 minutes (z-score: 3.2)"
  ]
}
```

---

## Common Use Cases

### Use Case 1: Monitor a Single Host

```python
events = get_events_from_host("workstation-01")

for event in events:
    decision = engine.analyze(event)
    
    if decision.threat_level in ["HIGH", "CRITICAL"]:
        response = response_engine.execute(
            decision_id=decision.decision_id,
            auto_actions=decision.actions['auto'],
            manual_actions=decision.actions['manual'],
            event_host=event['host'],
            risk_score=decision.risk_score,
        )
        
        print(f"Action taken | Host: {event['host']} | Risk: {decision.risk_score}")
```

### Use Case 2: Batch Processing with Feedback

```python
all_events = fetch_all_events()

for event in all_events:
    decision = engine.analyze(event)
    response = response_engine.execute(...)
    
    # Check for repeat attacks
    for signal in response_engine.feedback_log:
        if signal.signal_type == "repeat_attack":
            # Escalate
            print(f"⚠️  Repeat attack detected on {signal.decision_id}")
```

### Use Case 3: Anomaly Investigation

```python
risky_events = [e for e in events if decision.risk_score > 70]

for event in risky_events:
    anomaly = detector.detect(
        event_id=event['event_id'],
        host=event['host'],
        event_type=event['event_type'],
        risk_score=70,
    )
    
    if anomaly.is_anomalous:
        print(f"Behavioral anomaly: {anomaly.anomaly_type.value}")
        
        # Force manual investigation
        for action in actions:
            action.requires_approval = True
```

---

## Configuration

### Tune Risk Scoring Weights

```python
from aegis.risk_engine import WeightsConfig, RiskEngine

# Custom weights (must sum to 1.0)
config = WeightsConfig(
    w_severity=0.30,      # ↑ More weight on event severity
    w_frequency=0.25,     # ↑ More weight on frequency/bursts
    w_correlation=0.15,
    w_context=0.20,       # ↑ More weight on asset criticality
    w_mitre=0.10,
)

engine = DecisionEngine(
    risk_engine=RiskEngine(weights=config)
)
```

### Set Anomaly Threshold

```python
from aegis.anomaly_detector import AnomalyDetector

detector = AnomalyDetector(
    anomaly_threshold=0.8,  # 0.0–1.0 (higher = fewer false positives)
)
```

### Enable/Disable Features

```python
response_engine = ResponseEngine(
    enable_mock_execution=True,          # ✓ Safe demo mode
    enable_feedback_loop=True,           # ✓ Track repeat attacks
    enable_anomaly_tracking=True,        # ✓ Collect ML data
)
```

---

## JSON Output Format

All components output JSON-serializable data:

```python
# Decision → JSON
decision_json = decision.to_json(indent=2)

# Response → JSON
response_json = json.dumps(response.to_dict(), indent=2)

# Anomaly → JSON
anomaly_json = json.dumps(anomaly.to_dict(), indent=2)

# Save to file
import json
with open("decision.json", "w") as f:
    json.dump(decision.to_dict(), f, indent=2)
```

---

## Logging Configuration

```python
import logging

# Set log level
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(name)s: %(message)s",
)

# Suppress debug logs
logging.getLogger("aegis").setLevel(logging.WARNING)

# Your analysis code...
```

---

## Next Steps

1. **Run the comprehensive example**:
   ```bash
   python example_comprehensive.py
   ```

2. **Read the full production guide**:
   ```
   COMPLETE_PRODUCTION_GUIDE.md
   ```

3. **Customize for your environment**:
   - Add custom business rules (IntelligenceLayer)
   - Create custom playbooks (PlaybookEngine)
   - Integrate real action executors

4. **Deploy to production**:
   - Add persistent storage (database)
   - Connect to your SIEM/EDR
   - Set up automated alerts/tickets

---

## Troubleshooting

**Q: Why is my event not analyzed?**
A: Check event schema. Must include: `host`, `event_type`, `timestamp`

**Q: Why is risk score so high?**
A: Check factor_breakdown in decision.to_dict(). Likely caused by:
- High frequency (burst)
- Correlation (attack chain detected)
- MITRE technique weight (technique is high-impact)

**Q: How do I add custom actions?**
A: Modify _PLAYBOOK_REGISTRY in aegis/playbook_engine.py or inject custom PlaybookAction objects.

**Q: Can I use real action executors instead of mock?**
A: Yes! Replace _mock_execute() in response_engine.py with real Popen/API calls.

---

## Support

For production issues, refer to:
- **COMPLETE_PRODUCTION_GUIDE.md** — Full architecture & deployment
- **example_comprehensive.py** — Full pipeline demonstration
- **docstrings** — In-code documentation for each class/method

Happy hunting! 🚀

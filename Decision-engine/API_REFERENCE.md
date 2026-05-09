# AEGIS API Reference
## Complete Component Documentation

---

## Table of Contents

1. [DecisionEngine](#decision-engine)
2. [ResponseEngine](#response-engine)
3. [AnomalyDetector](#anomaly-detector)
4. [Data Models](#data-models)

---

## DecisionEngine

### Class: `DecisionEngine`

**Responsibility**: Orchestrate the full 5-stage pipeline for security event analysis.

**Location**: `aegis/decision_engine.py`

#### Constructor

```python
DecisionEngine(
    processor: Optional[EventProcessor] = None,
    mapper: Optional[MitreMapper] = None,
    risk_engine: Optional[RiskEngine] = None,
    intelligence_layer: Optional[IntelligenceLayer] = None,
    playbook_engine: Optional[PlaybookEngine] = None,
    weights: Optional[WeightsConfig] = None,
    output_dir: Optional[Path] = None,
)
```

**Parameters**:
- `processor`: Event normalization engine (default: create new)
- `mapper`: MITRE technique mapper (default: create new)
- `risk_engine`: Risk scoring engine (default: create new)
- `intelligence_layer`: Business rules engine (default: create new)
- `playbook_engine`: SOAR playbook selector (default: create new)
- `weights`: Risk scoring configuration (default: WeightsConfig())
- `output_dir`: Optional directory for auto-saving reports

#### Method: `analyze()`

```python
def analyze(self, raw_event: Dict[str, Any]) -> DecisionOutput:
    """
    Execute full 5-stage pipeline on a security event.
    
    Parameters:
        raw_event: Dictionary with security event data
        
    Returns:
        DecisionOutput with complete risk assessment and actions
    """
```

**Input Format**:
```python
event = {
    "event_id": "evt-123",              # Optional, auto-generated if missing
    "host": "workstation-01",           # Required
    "event_type": "credential_dump",    # Required (see KNOWN_EVENT_TYPES)
    "timestamp": "2024-01-15T10:30Z",   # ISO 8601 format
    "severity": 9,                      # 1–10
    "confidence": 0.88,                 # 0.0–1.0
    "source_ip": "192.168.1.50",        # Optional
    "dest_ip": "10.0.0.1",              # Optional
    "process": "mimikatz.exe",          # Optional
    "user": "admin",                    # Optional
    # ... any additional fields for context
}
```

**Output**: `DecisionOutput` object with:
- `risk_score`: Integer 0–100
- `threat_level`: "LOW", "MEDIUM", "HIGH", "CRITICAL"
- `confidence`: Float 0.0–1.0
- `actions`: Dict with 'auto' and 'manual' action lists
- `explanation`: List of human-readable reasoning
- `factor_breakdown`: Risk component analysis

**Example**:
```python
engine = DecisionEngine()
decision = engine.analyze({
    "host": "dc-01",
    "event_type": "ransomware_activity",
    "severity": 10,
    "confidence": 0.95,
})
print(decision.to_json(indent=2))
```

---

### Class: `DecisionOutput`

**Responsibility**: Structured output contract for all downstream consumers.

**Location**: `aegis/decision_engine.py`

#### Attributes

```python
@dataclass
class DecisionOutput:
    decision_id: str                # Unique decision identifier (UUID)
    generated_at: str               # ISO 8601 timestamp
    risk_score: int                 # 0–100 (integer)
    threat_level: str               # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    confidence: float               # 0.0–1.0
    
    technique_id: Optional[str]     # e.g., "T1003"
    technique_name: Optional[str]   # e.g., "LSASS Memory"
    tactic: Optional[str]           # e.g., "Credential Access"
    tactic_weight: Optional[float]  # Technique severity weight
    all_techniques: List[Dict]      # All mapped techniques
    
    explanation: List[str]          # Top reasons (ordered by impact)
    actions: Dict[str, List[Dict]]  # {"auto": [...], "manual": [...]}
    
    playbook_name: str              # SOAR playbook used
    playbook_escalated: bool        # Escalation triggered?
    
    intelligence: Dict[str, Any]    # Business rule overrides applied
    event_summary: Dict[str, Any]   # Event context for reference
    factor_breakdown: Dict[str, Any] # Risk score components
```

#### Methods

##### `to_dict()`
```python
def to_dict(self) -> Dict[str, Any]:
    """Convert to plain dictionary (JSON-serializable)."""
```

**Returns**: Flat dictionary with all fields

##### `to_json()`
```python
def to_json(self, indent: int = 2) -> str:
    """Convert to JSON string."""
```

**Parameters**:
- `indent`: JSON indentation (default: 2)

**Returns**: JSON string with proper formatting

---

## ResponseEngine

### Class: `ResponseEngine`

**Responsibility**: Execute SOAR actions and manage feedback loops.

**Location**: `aegis/response_engine.py`

#### Constructor

```python
ResponseEngine(
    enable_mock_execution: bool = True,
    enable_feedback_loop: bool = True,
    enable_anomaly_tracking: bool = True,
)
```

**Parameters**:
- `enable_mock_execution`: Use mock implementations (safe demo mode)
- `enable_feedback_loop`: Track attack recurrence and mitigation effectiveness
- `enable_anomaly_tracking`: Collect ML-ready anomaly data

#### Method: `execute()`

```python
def execute(
    self,
    decision_id: str,
    auto_actions: List[Any],
    manual_actions: List[Any],
    event_host: str,
    event_type: str = "",
    risk_score: int = 0,
    threat_level: str = "MEDIUM",
    time_to_detect: float = 0.0,
) -> ResponseReport:
    """
    Execute a response playbook.
    
    Parameters:
        decision_id: Link back to decision
        auto_actions: Actions to execute immediately
        manual_actions: Actions requiring analyst approval
        event_host: Target hostname
        event_type: Type of security event
        risk_score: Current risk (for contextualization)
        threat_level: CRITICAL/HIGH/MEDIUM/LOW
        time_to_detect: Seconds from event to detection
        
    Returns:
        ResponseReport with execution details
    """
```

**Example**:
```python
response = response_engine.execute(
    decision_id="dec-2024-001",
    auto_actions=decision.actions['auto'],
    manual_actions=decision.actions['manual'],
    event_host="dc-prod-01",
    event_type="ransomware_activity",
    risk_score=95,
    threat_level="CRITICAL",
)

print(f"✓ {response.successful} actions succeeded")
print(f"⏳ {response.pending_approval} actions await approval")
```

---

### Class: `ResponseReport`

**Responsibility**: Aggregated result of action execution.

**Location**: `aegis/response_engine.py`

#### Attributes

```python
@dataclass
class ResponseReport:
    decision_id: str                  # Link to decision
    timestamp: datetime               # Report timestamp
    total_actions: int                # Total actions (auto + manual)
    successful: int                   # Actions that succeeded
    failed: int                        # Actions that failed
    skipped: int                       # Actions deduplicated/skipped
    pending_approval: int              # Manual actions awaiting approval
    
    auto_actions_taken: List[ActionExecution]
    manual_actions_pending: List[ActionExecution]
    
    feedback_signals: List[FeedbackSignal]  # Repeat attack, failure, etc.
    anomaly_data: Optional[AnomalyData]
    
    total_time_ms: float              # Total execution time
    containment_level: str            # "none" | "partial" | "full"
```

#### Methods

##### `to_dict()`
```python
def to_dict(self) -> Dict[str, Any]:
    """JSON-serializable dictionary."""
```

---

### Class: `ActionExecution`

**Responsibility**: Record of a single action execution.

**Location**: `aegis/response_engine.py`

#### Attributes

```python
@dataclass
class ActionExecution:
    action_id: str                    # Unique execution UUID
    decision_id: str                  # Parent decision
    action: str                       # Action identifier (e.g., "kill_process")
    label: str                        # Human-readable name
    
    timestamp_queued: datetime
    timestamp_executed: Optional[datetime]
    
    status: ActionStatus              # pending | executing | success | failure | ...
    outcome: Optional[ActionOutcome]  # threat_contained | evidence_preserved | ...
    
    target_host: Optional[str]        # Affected hostname
    target_process: Optional[str]     # Affected process
    target_ip: Optional[str]          # Affected IP address
    target_user: Optional[str]        # Affected user account
    
    success: bool                     # Did action succeed?
    error_message: Optional[str]      # If failed, why?
    execution_time_ms: float          # How long it took
    
    metrics: Dict[str, Any]           # Action-specific metrics
    reason: str                       # Why was this action taken?
```

#### Methods

##### `to_dict()`
```python
def to_dict(self) -> Dict[str, Any]:
    """JSON-serializable representation."""
```

---

## AnomalyDetector

### Class: `AnomalyDetector`

**Responsibility**: Statistical behavioral anomaly detection.

**Location**: `aegis/anomaly_detector.py`

#### Constructor

```python
AnomalyDetector(
    anomaly_threshold: float = 0.7,
    enable_ml_placeholders: bool = True,
)
```

**Parameters**:
- `anomaly_threshold`: Score above which event is flagged (0.0–1.0)
- `enable_ml_placeholders`: Include TODO marks for ML integration

#### Method: `detect()`

```python
def detect(
    self,
    event_id: str,
    host: str,
    event_type: str,
    user: Optional[str] = None,
    process: Optional[str] = None,
    ip: Optional[str] = None,
    timestamp: Optional[datetime] = None,
    risk_score: int = 0,
    frequency: int = 1,
) -> AnomalyScore:
    """
    Detect anomalies in a security event.
    
    Parameters:
        event_id: Unique event identifier
        host: Hostname
        event_type: Type of security event
        user: Username (optional)
        process: Process name (optional)
        ip: IP address (optional)
        timestamp: Event timestamp (default: now)
        risk_score: Current risk score for context
        frequency: How often this event occurs in window
        
    Returns:
        AnomalyScore with detection results
    """
```

**Example**:
```python
detector = AnomalyDetector(anomaly_threshold=0.75)

anomaly = detector.detect(
    event_id="evt-123",
    host="ws-01",
    event_type="process_creation",
    process="mimikatz.exe",
    risk_score=80,
)

if anomaly.is_anomalous:
    print(f"Type: {anomaly.anomaly_type.value}")
    for reason in anomaly.explanation:
        print(f"  - {reason}")
```

#### Method: `update_baseline()`

```python
def update_baseline(
    self,
    host: str,
    event_type: str,
    frequency: int,
    user: Optional[str] = None,
    process: Optional[str] = None,
    ip: Optional[str] = None,
) -> None:
    """
    Update behavioral baseline (incremental learning).
    Call this for confirmed benign events to tune detection.
    """
```

---

### Class: `AnomalyScore`

**Responsibility**: Result of anomaly detection analysis.

**Location**: `aegis/anomaly_detector.py`

#### Attributes

```python
@dataclass
class AnomalyScore:
    event_id: str                    # Reference to event
    host: str
    event_type: str
    
    anomaly_score: float             # 0.0–1.0 (higher = more anomalous)
    anomaly_type: Optional[AnomalyType]  # Type of anomaly detected
    is_anomalous: bool               # Above threshold?
    
    explanation: List[str]           # Human-readable reasons
    timestamp: datetime
    
    features: Dict[str, Any]         # Feature values (for ML)
    baseline_metrics: Dict[str, Any] # Baseline comparison
    confidence: float                # Detection confidence
```

#### Possible `anomaly_type` Values

```
BEHAVIORAL_DEVIATION      # Outside normal pattern
FREQUENCY_SPIKE           # More events than usual
TIMING_ANOMALY           # Unusual time of day
CORRELATION_ANOMALY      # Unexpected event combination
TEMPORAL_ANOMALY         # Sudden score spike
OUTLIER                  # Statistical outlier
```

---

## Data Models

### Supported Event Types

```python
KNOWN_EVENT_TYPES = {
    # Authentication
    "failed_login", "successful_login",
    
    # Privilege & Execution
    "privilege_escalation", "process_creation", "powershell_execution",
    
    # Persistence & Evasion
    "service_installation", "scheduled_task", "registry_modification",
    "defense_evasion", "persistence",
    
    # Discovery & Lateral Movement
    "port_scan", "lateral_movement",
    
    # Collection & Exfiltration
    "file_access", "credential_dump", "data_exfiltration",
    
    # Impact
    "ransomware_activity",
    
    # Network
    "network_connection", "brute_force",
}
```

### Risk Score Thresholds

```python
score < 35:  threat_level = "LOW"        # Green
35 ≤ score < 60:  threat_level = "MEDIUM"  # Yellow
60 ≤ score < 80:  threat_level = "HIGH"    # Orange
score ≥ 80:  threat_level = "CRITICAL"   # Red
```

### MITRE Tactics (Examples)

```
Reconnaissance, Resource Development, Initial Access,
Execution, Persistence, Privilege Escalation,
Defense Evasion, Credential Access, Discovery,
Lateral Movement, Collection, Command & Control,
Exfiltration, Impact
```

---

## Error Handling

All methods return structured results (no exceptions):

```python
try:
    decision = engine.analyze(event)
except Exception as e:
    logger.error(f"Analysis failed: {e}")
    # Return default low-risk decision or None
```

**Common Issues**:
- **Missing required fields**: `host`, `event_type`, `timestamp`
  → Event rejected, logged as invalid
- **Unknown event type**: Falls back to "other" with neutral scoring
- **Malformed timestamp**: Auto-converted to current UTC time
- **Extreme values**: Clamped to valid ranges

---

## Configuration Reference

### WeightsConfig

```python
@dataclass
class WeightsConfig:
    w_severity: float = 0.25         # 0.0–1.0
    w_frequency: float = 0.20
    w_correlation: float = 0.20
    w_context: float = 0.15
    w_mitre: float = 0.20            # Sum must = 1.0
    
    freq_scale: float = 10.0         # Brute-force threshold
    sigmoid_k: float = 10.0          # Sigmoid steepness
    sigmoid_mid: float = 0.50        # Sigmoid midpoint
    
    decay_half_lives: Dict = {        # Temporal decay (hours)
        "CRITICAL": 72.0,
        "HIGH": 48.0,
        "MEDIUM": 24.0,
        "LOW": 12.0,
    }
    
    allowlist_penalty: float = 0.50  # Known-good process penalty
    decay_floor: float = 0.20        # Minimum decay multiplier
```

---

## Performance Characteristics

| Metric | Value |
|--------|-------|
| Single event latency | 5–15 ms |
| Throughput | 100+ events/sec |
| Memory per event | ~500 bytes |
| History window (per host) | 5 minutes |
| Max history entries | 200/host |

---

## Logging

```python
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)

# Suppress verbose logs
logging.getLogger("aegis.event_processor").setLevel(logging.WARNING)

# Your code here
```

**Log Levels**:
- `DEBUG`: Detailed internal state (history, calculations)
- `INFO`: Major pipeline events (decision made, action taken)
- `WARNING`: Anomalies detected, failures, escalations
- `ERROR`: Fatal errors (should not happen in production)

---

## JSON Schema Examples

### DecisionOutput JSON

```json
{
  "decision_id": "dec-2024-01-15-abc123",
  "generated_at": "2024-01-15T10:30:05Z",
  "risk_score": 92,
  "threat_level": "CRITICAL",
  "confidence": 0.88,
  "technique": "T1003",
  "technique_name": "LSASS Memory",
  "explanation": [
    "Credential access technique (T1003)",
    "High frequency burst (5 events/5 min)"
  ],
  "actions": {
    "auto": [
      {
        "action": "dump_memory",
        "label": "Forensic Memory Dump"
      }
    ],
    "manual": []
  },
  "playbook_name": "Credential Access",
  "playbook_escalated": true
}
```

### ResponseReport JSON

```json
{
  "decision_id": "dec-2024-01-15-abc123",
  "timestamp": "2024-01-15T10:30:05Z",
  "total_actions": 2,
  "successful": 2,
  "failed": 0,
  "containment_level": "partial",
  "total_time_ms": 125.4
}
```

---

## Next Steps

- [Quick Start Guide](QUICK_START.md)
- [Complete Production Guide](COMPLETE_PRODUCTION_GUIDE.md)
- [Example: Comprehensive Demo](example_comprehensive.py)

---

**Version**: 2.0.0  
**Last Updated**: 2024-01-15  
**Maintainer**: AEGIS Core Team

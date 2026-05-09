# AEGIS Risk Fusion Engine

**AEGIS** is an AI-Driven XDR (Extended Detection and Response) and DFIR (Digital Forensics and Incident Response) platform. 
The **Risk Fusion Engine** is the core brain of the platform, responsible for analyzing raw security events, applying multi-factor dynamic scoring, enforcing business-aware intelligence rules, and orchestrating SOAR (Security Orchestration, Automation, and Response) playbooks.

Built from scratch with zero external dependencies, it provides real-time, explainable, and context-aware security decisions.

---

## 🧠 Architecture Overview

The engine processes events through a strictly defined **5-stage pipeline**:

```mermaid
graph TD
    A[Raw JSON Event] --> B(Stage 1: Event Processor)
    B -->|EventContext| C(Stage 2: MITRE Mapper)
    C -->|Techniques| D(Stage 3: Risk Engine)
    D -->|RiskResult| E(Stage 4: Intelligence Layer)
    E -->|Business Overrides| F(Stage 5: Playbook Engine)
    F -->|Actions| G(Decision Engine Orchestrator)
    G --> H[DecisionOutput JSON]
```

### 1. `event_processor.py` (Normalization & Correlation)
- **Sliding-window history** per host for frequency and burst detection.
- **Event Deduplication** to suppress repeated identical alerts.
- **Attack Chain Detection** using behavioral kill-chain patterns (e.g., Brute Force → Lateral Movement).
- **Asset Tier Classification** (CRITICAL, HIGH, STANDARD) based on server hostnames.

### 2. `mitre_mapper.py` (Knowledge Layer)
- Maps normalized events to **MITRE ATT&CK** techniques.
- Hierarchical weighting system for tactics and techniques.
- Acts as a semantic knowledge base triggering specific severity weights based on adversary behavior.

### 3. `risk_engine.py` (Multi-factor Scoring)
- Calculates a dynamic risk score (`0-100`) using mathematical **Sigmoid Normalization**.
- Multi-factor fusion algorithm:
  `Score = Severity + Frequency + Correlation + Context + MITRE`
- Applies **Temporal decay** (half-life) to reduce the risk score of aging events.

### 4. `intelligence_layer.py` (Business-Aware Intelligence)
- The rule engine that marries technical risk with **business/operational impact**.
- **Example Rules:**
  - `RANSOMWARE_ON_CRITICAL_ASSET` → Forces immediate network isolation.
  - `LSASS_DUMP_ON_DC` → Bypasses human approval and revokes user sessions.
- Modifies the risk score, overrides threat levels, and forces critical containment operations based on the exact combination of asset criticality and technique.

### 5. `playbook_engine.py` (SOAR Automation)
- Selects the appropriate response playbook based on the MITRE technique.
- Splits actions into:
  - **Auto Actions** (Immediate execution, non-destructive like enhanced monitoring).
  - **Manual Actions** (Require analyst gate approval, destructive like process termination).
- **Escalation Logic:** Pushes manual actions to automatic when specific frequency thresholds (burst attacks) are crossed.

---

## 📊 The Scoring Formula

Unlike traditional static thresholds (`IF event=X THEN score=Y`), AEGIS uses a dynamic multi-factor fusion formula:

```text
Raw Score = (0.25 × Severity) 
          + (0.20 × Logarithmic Frequency) 
          + (0.20 × Kill-chain Correlation) 
          + (0.15 × Asset Context) 
          + (0.20 × MITRE Weight)

Final Score = Sigmoid(Raw Score × Temporal Decay) × 100
```
*(Weights are fully configurable via the `WeightsConfig` class).*

---

## 🚀 Installation & Usage

### Requirements
- Python 3.8+
- `colorama` (Optional, required only for colored terminal output in the Windows demo). Install via: `pip install colorama`

### Running the Demo
A fully self-contained demonstration is available in `main.py`, simulating 6 different real-world attack scenarios (Kill chains, Ransomware, Reconnaissance) to show how the engine reacts dynamically.

```bash
python main.py
```

### Example Decision Output
The system outputs a highly structured JSON object (or beautifully formatted terminal text) that explains every factor. For example:

* **Scenario: Single Failed Login** → Score: **13/100 (LOW)**
* **Scenario: Ransomware on Domain Controller** → Score: **100/100 (CRITICAL)**. The intelligence layer detects the critical asset, bypasses human approval, and forces **Host Isolation**.

All generated decisions are automatically saved as `decision_*.json` files in the `output/decisions/` directory, ready to be ingested by a SIEM, analytics dashboard, or long-term storage.

---

## 🔌 Integration with AEGIS Core

Integrating this engine into the live event pipeline is extremely simple. The `DecisionEngine` handles all state and orchestration:

```python
from aegis.decision_engine import create_engine
from pathlib import Path

# 1. Initialize the engine (loads all 5 stages)
engine = create_engine(output_dir=Path("output/decisions"))

# 2. Ingest a raw dictionary event from your Windows ingestion script or SIEM
raw_siem_event = {
    "host": "dc-prod-01",
    "event_id": 4625,
    "event_type": "failed_login",
    "timestamp": "2026-04-09T01:00:00+00:00",
    "source_ip": "10.0.0.50",
    "process": "sshd"
}

# 3. Run the full 5-stage pipeline
decision = engine.analyze(raw_siem_event)

# 4. Use the structured decision object to trigger actions
print(f"Risk Score: {decision.risk_score}")
print(f"Level: {decision.threat_level}")
print(f"Auto Actions: {decision.actions['auto']}")

# For debugging / explainability
for reason in decision.explanation:
    print(f"- {reason}")
```

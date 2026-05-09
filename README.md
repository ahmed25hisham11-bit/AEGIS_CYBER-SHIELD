# AEGIS — AI-Powered XDR & Digital Forensics Platform

> **Graduation Project**  
> An end-to-end Extended Detection & Response (XDR) framework combining digital forensics
> collection, multi-stage AI threat correlation, SOAR automation, and a real-time web dashboard.

---

## 🌟 What's New in the Latest Release

- **New Visual Identity**: Integrated a custom-designed high-tech cybersecurity logo for the AEGIS XDR platform dashboard and authentication interfaces.
- **Enhanced Network Analysis**: Upgraded the network acquisition logic to provide granular, meaningful forensic information including destination IPs, process associations, and service identification.
- **Advanced AI Risk Fusion Integration**: The "Advanced Offline AI" engine's insights are now seamlessly integrated into the core Risk Fusion Engine, normalizing AI classification data into actionable security events that drive the final risk score and attack graph.
- **Robust PDF Export Pipeline**: Optimized the server-side PDF forensic report generation. Implemented a robust authenticated download mechanism capable of handling large evidence datasets (100MB+) efficiently while preserving session cookies.
- **Hash Analyzer Improvements**: Resolved skipped execution bugs, ensuring the Hash Analyzer reliably executes during the Evidence Analysis phase.
- **GitHub & Deployment Optimization**: Configured `.gitignore` to elegantly handle Git file size limitations (files > 100MB) while preserving critical code, ML models, and configuration files for smooth deployment.
- **File System Forensics (DFIR Extension)**: Three new modules complete a full file-system investigation loop:
  - `file_inventory.py`, `deleted_files_detector.py`, and `file_analyzer.py` mapping to MITRE ATT&CK.
- **Dynamic Live CLI Execution**: Real-time `Rich` CLI dashboard that monitors module progress, streams output, and shows elapsed time for forensic tasks.
- **Sequence-Aware AI Risk Fusion**: LSTM models for sequence-aware attack chain scoring and dynamic weight adjustment.
- **Fusion SIEM Dashboard UI**: Finalized production-ready SIEM visual components including Risk Gauges, Dynamic Attack Chains, and Top Event metrics.

---

## Architecture Overview

```text
┌─────────────────────────────────────────────────────────────────────┐
│                      AEGIS 10-Phase Pipeline                        │
│             (Interactive Live Orchestration by aegis_cli.py)        │
│                                                                     │
│  Phase 1–2: Data Acquisition Orchestrator                           │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │ Volatile → Non-Volatile Forensics Collection                  │  │
│  │ (Memory, Processes, Network, Registry, Logs, Hashes,          │  │
│  │  File Inventory ★NEW, Deleted Files Detection ★NEW)           │  │
│  │   ↳ Cryptographic Manifests & Chain of Custody                │  │
│  │   ↳ Standardized HTML Summary Report                          │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                              ↓ JSON artifacts                       │
│  Phase 3–4: Evidence Analysis                                       │
│  ┌──────────┬──────────┬───────────┬──────────┬─────────────────┐  │
│  │Hash Anlz │Proc Anlz │ Net Anlz  │Timeline  │Mem / Persist     │  │
│  │                  File System Analyzer ★NEW                    │  │
│  └──────────┴──────────┴───────────┴──────────┴─────────────────┘  │
│              ↓ analysis_results.json + file_analysis_results.json   │
│  Phase 5–6: Classification                                          │
│  ┌──────────────────────────┬────────────────────────────────────┐  │
│  │  Correlation Engine      │  Incident Detection Engine         │  │
│  └──────────────────────────┴────────────────────────────────────┘  │
│                              ↓ threat_report.json                  │
│  Phase 7: Risk Fusion Engine (connector_fusion.py)                  │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  EventProcessor → MitreMapper → RiskEngine                     │  │
│  │  File Forensics Events ★NEW (mass_file_deletion,               │  │
│  │    indicator_removal, ransomware_activity, shadow_copy…)        │  │
│  │       ↕                                                        │  │
│  │  ┌──────────────────┐   ← lstm_botsv3_*.pt (trained model)    │  │
│  │  │ LSTM AI Bridge   │   Sequence-aware attack chain scoring    │  │
│  │  └──────────────────┘                                          │  │
│  │       ↓                                                        │  │
│  │  IntelligenceLayer → PlaybookEngine → fusion_report.json       │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                              ↓                                      │
│  Phase 8: Decision Engine / SOAR (connector_decision.py)            │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  Interactive CLI Approval → ResponseEngine                     │  │
│  │  AnomalyDetector ←→ FeedbackLearningLoop                      │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                              ↓                                      │
│  Phase 9: Dashboard Feed & Web UI                                   │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  dashboard_feed.py → dashboard/data/*.json                     │  │
│  │  Fusion SIEM UI: Risk Gauge, Attack Chain, Top Events ★NEW     │  │
│  │  Flask API (app.py) → http://localhost:5000                    │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                              ↓                                      │
│  Phase 10: Advanced Offline AI Engine                               │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  AI_AEGIS_Final/main.py                                        │  │
│  │  Deep Historical Threat Correlation & Machine Learning         │  │
│  └────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Python | 3.9+ | Must be in PATH |
| Windows OS | 10/11 | Required for forensic collection modules |
| Administrator | Required | Event Logs, Registry, Memory Dump require elevation |
| PyTorch | ≥ 2.0 | For LSTM AI Risk Fusion |
| Volatility3 | 2.27.0 | For memory forensics |

---

## 🚀 Quick Start Guide (طريقة التحميل والتشغيل)

### 1. Download from GitHub (التحميل)

```bash
# Clone the official repository
git clone https://github.com/ahmed25hisham11-bit/AEGIS_CYBER-SHIELD.git

# Navigate to the project directory
cd "AEGIS_CYBER-SHIELD/AEGIS final"
# Or if you are already in the directory:
# cd "AEGIS final"

# Install all dependencies (unified, de-duplicated)
pip install -r requirements.txt

# Verify PyTorch and Rich CLI installation
python -c "import torch; print('PyTorch', torch.__version__)"
python -c "from rich.console import Console; Console().print('[green]rich OK[/green]')"
```

### 2. Running the AEGIS Pipeline (التشغيل)

> ⚠️ **IMPORTANT**: You MUST run your terminal (Command Prompt or PowerShell) as **Administrator** for the forensic collection modules to work properly.

```bash
# Run the FULL 10-phase pipeline with Live Interactive CLI:
python aegis_cli.py

# Evidence collection only (Phases 1–2)
python aegis_cli.py --collect-only

# Analyze existing data only, no new collection (Phases 3–10)
python aegis_cli.py --analyze-only

# Run a specific module
python aegis_cli.py --module hash_analyzer

# Launch dashboard with existing analysis data
python aegis_cli.py --dashboard-only --port 5000
```

### 3. Accessing the Dashboard (لوحة التحكم)

```bash
# To run the dashboard manually:
cd dashboard
python app.py
```
- Open your browser and navigate to: **`http://localhost:5000`**
- **Username**: `admin`
- **Password**: `aegis2024`

---

## Running Individual Services

### Web Dashboard
```bash
cd dashboard
python app.py
# → http://localhost:5000   (Login: admin / aegis2024 — change via .env)
```

### PDF Forensic Report
```bash
# From the Dashboard UI:
#   Navigate to Reports → Click "Export as PDF"
#
# Or via API:
curl -H "X-Auth-Token: <token>" http://localhost:5000/api/export/pdf -o report.pdf
```

### Risk Fusion Engine (standalone)
```bash
cd Decision-engine
python connector_fusion.py
# Output: Decision-engine/cache/fusion_report.json
#         Decision-engine/attack_graph_live.html  (opens in browser)
```

### SOAR Decision Engine (standalone interactive)
```bash
cd Decision-engine
python connector_decision.py
# Reads: Decision-engine/cache/fusion_report.json
# Prompts analyst for action approval (y/n)
```

### Train / Retrain LSTM Model
```bash
cd Decision-engine
python train_sequence_models.py        # train on botsv3 dataset
python dump_vocab.py                   # rebuild vocab.json after training
# New model checkpoint: Decision-engine/models/lstm_botsv3_<timestamp>.pt
```

### LightGBM Classifier (standalone)
```bash
cd "AI_AEGIS_Final"
python train.py                        # supervised training
python classify_batch.py               # batch classification
```

---

## Project Structure

```text
AEGIS final/
├── aegis_cli.py                  # Main CLI orchestrator with Dynamic Live Stream
├── dashboard_feed.py             # Transforms backend outputs → dashboard JSON UI feed
├── requirements.txt              # Unified dependencies list
├── README.md                     # You are here
│
├── Data Acquisition/             # Phase 1-2: Robust Data Collection Pipeline
│   ├── acquisition_orchestrator.py  # 9-stage pipeline controller
│   ├── chain_of_custody.py       # Cryptographic hashing & manifests
│   ├── case_config.py
│   └── README.md
│
├── Digital Evidence/             # Collection scripts (invoked by Orchestrator)
│   ├── Running Processes/
│   ├── Browser History/
│   ├── Network Connections/
│   ├── Registry (Windows)/
│   ├── Event_Logs_Syslogs/
│   ├── Ram Dump/                 # WinPMEM based memory dumping
│   └── File System/ ★NEW        # File System Forensics Collectors
│       ├── file_inventory.py     # Recursive SHA-256 filesystem scanner
│       ├── deleted_files_detector.py  # Recycle Bin + MFTECmd hybrid
│       └── cache/                # Runtime output directory
│           ├── file_inventory.json
│           └── deleted_files.json
│
├── Evidence Analysis/            # Phase 3-4: Forensic Analysis Modules
│   ├── hash analyzer/
│   ├── process analysis/
│   ├── network analyzer/
│   ├── timeline analysis/
│   ├── memory_analysis/          # Volatility 3 JSON parsers
│   ├── persistence_analyzer/
│   └── file_analysis/ ★NEW      # File System Forensics Analyzer
│       └── file_analyzer.py      # 7-rule detection engine with MITRE mapping
│           # → file_analysis_results.json  (runtime output)
│
├── classification/               # Phase 5-6: ML Classification
│   ├── correlation_engine/
│   └── incident_detection_engine/
│
├── Decision-engine/              # Phase 7-8: AI Fusion & SOAR Core
│   ├── aegis/                    # Python package — the XDR brain
│   │   ├── decision_engine.py    # SOAR orchestrator
│   │   ├── risk_engine.py        # Multi-factor scoring
│   │   ├── mitre_mapper.py       # MITRE ATT&CK mappings (★ file forensics rules added)
│   │   ├── playbook_engine.py    # Remediation actions
│   │   └── ai_risk_engine/       # LSTM Deep Learning Sequence Models
│   ├── connector_fusion.py       # ★ now consumes file_analysis events
│   ├── models/                   # Auto-loaded trained weights (lstm_botsv3_*.pt)
│   ├── cache/                    # fusion_report.json outputs
│   ├── attack_graph_live.html    # Generated dynamic graph UI
│   └── connector_decision.py     # Analyst SOAR approval loop
│
├── dashboard/                    # Phase 9: XDR Web UI
│   ├── app.py                    # Flask API server (★ /api/file-forensics added)
│   ├── dashboard.html            # Main UI Template (Fusion SIEM components ★NEW)
│   ├── login.html                # Protected Auth Screen
│   └── data/                     # Output JSONs for real-time dashboard plotting
│       ├── file_forensics.json ★NEW
│       └── evidence.json         # ★ now includes file forensics findings
│
└── AI_AEGIS_Final/               # Phase 10: Advanced Offline AI Engine
    ├── main.py                   # Entry point for deep offline analysis
    └── models/                   # LightGBM classifiers
```

---

## 🔍 File System Forensics (DFIR)

The new **File System Forensics** subsystem extends AEGIS into a full DFIR platform.

### Collectors (Phase 1–2)

| Module | Output | Description |
|--------|--------|-------------|
| `file_inventory.py` | `file_inventory.json` | Recursive SHA-256 scan of C:\Users, ProgramData, Temp (50k file cap) |
| `deleted_files_detector.py` | `deleted_files.json` | Hybrid: Recycle Bin `$I` parsing + optional MFTECmd MFT analysis |

### Analyzer Detection Rules (Phase 3–4)

| Rule | Trigger | MITRE | Severity |
|------|---------|-------|----------|
| `mass_file_deletion` | >20 deletions in ≤1 hour | T1485, T1486 | High |
| `system_file_deletion` | System32/SysWOW64 file deleted | T1070.004 | Critical |
| `log_file_deletion` | .log/.evtx or \Logs\ deleted | T1070, T1070.001 | High |
| `shadow_copy_deletion` | VSS/ShadowCopy path deleted | T1490 | Critical |
| `executable_deletion` | Non-system .exe/.dll/.sys deleted | T1070.004 | Medium |
| `high_entropy_deleted` | Inventory file with entropy >7.5 deleted | T1027 | High |
| `recent_mass_creation` | >50 same-ext files created in ≤5 min | T1486 | High |

### Configuration

```bash
# Override scan roots (semicolon-separated)
set AEGIS_SCAN_ROOTS=C:\Users;C:\ProgramData;D:\Data

# Point to MFTECmd.exe for MFT analysis
set AEGIS_MFTECMD_PATH=C:\Tools\MFTECmd.exe

# Run collectors standalone
python "Digital Evidence/File System/file_inventory.py"
python "Digital Evidence/File System/deleted_files_detector.py" --no-mft

# Run analyzer standalone
python "Evidence Analysis/file_analysis/file_analyzer.py"

# Query the dashboard API
curl -H "X-Auth-Token: <token>" http://localhost:5000/api/file-forensics
curl -H "X-Auth-Token: <token>" http://localhost:5000/api/file-forensics?source=raw
```

> **SSD TRIM Note**: This system is detection-focused. Deletion metadata (timestamps, paths) is
> preserved in Recycle Bin `$I` files and MFT records even when SSD TRIM has erased the file data.

---

## Default Credentials

| Service | Username | Password |
|---------|----------|----------|
| Dashboard Web UI | `admin` | `aegis2024` |

> ⚠️ **Change the default password** via Dashboard → Settings after first login, or set `AEGIS_ADMIN_HASH` in `.env`.

---

## AI Models

| Model | File Pattern | Metrics |
|-------|-------------|---------|
| LSTM Sequence Risk Encoder | `Decision-engine/models/lstm_botsv3_*.pt` | Val-F1: 0.79 · ROC-AUC: 0.87 |
| LightGBM Classifier | `AI_AEGIS_Final/models/` | >0.90 ROC-AUC (BOTS v3) |

The LSTM model is **auto-discovered at startup** — the most recently dated `.pt` checkpoint in `models/` is loaded automatically. No configuration needed.

---

## Known Issues & Limitations (المشاكل والقيود الحالية)

- **Windows only**: Collection phase strictly uses Windows APIs (`pywin32`, registry, event logs) and will not work on Linux/macOS.
- **Memory Forensics Symbols (Volatility 3)**: If analyzing a very recent Windows 11 build, Volatility 3 might require downloading PDB symbols from Microsoft's symbol server, which temporarily breaks the "100% Offline" capability.
- **Performance Bottleneck**: Processing extremely large Windows Event Logs (`.evtx`) or running a full filesystem SHA-256 scan takes significant CPU time and can be slow on older hardware.
- **Dashboard Refresh**: The Dashboard UI currently requires a manual page refresh to fetch the latest JSON data; it does not yet support WebSocket for live auto-refreshing.
- **False Positives**: The rule-based engines (especially File System Forensics) might occasionally flag legitimate massive system updates (like Windows Update) as suspicious `mass_file_deletion` or `mass_creation`.
- **Single-user Session**: Dashboard session store is in-memory; not suited for multi-worker setups or concurrent analyst logins.
- **Detection over Recovery**: The file forensics module detects deletion patterns but cannot recover the actual file content (it preserves only metadata and deletion events).
- **No GPU training by default**: LSTM training runs on CPU by default; set `device="cuda"` in `train_sequence_models.py` for GPU acceleration.

---

## License

This project is submitted as an academic graduation project. All rights reserved.
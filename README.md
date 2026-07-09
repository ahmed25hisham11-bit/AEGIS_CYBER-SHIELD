# AEGIS — AI-Powered XDR & Digital Forensics Platform

> **Graduation Project**  
> An end-to-end Extended Detection & Response (XDR) framework combining digital forensics
> collection, multi-stage AI threat correlation, SOAR automation, and a real-time web dashboard.

🔗 **[Download Full Project (Google Drive)](https://drive.google.com/file/d/1t4UvVtkgM9oEy5N2GCqfzg3NRw0VB92e/view?usp=sharing)**

---

## 🌟 What's New in the Latest Release

- **File System Forensics (DFIR Extension)**: Three new modules complete a full file-system investigation loop:
  - `file_inventory.py` — Recursive SHA-256 filesystem scanner (C:\Users, ProgramData, Temp)
  - `deleted_files_detector.py` — Hybrid Recycle Bin + MFTECmd deleted file detection
  - `file_analyzer.py` — 7 detection rules (mass deletion, shadow copy deletion, log clearing, etc.) with MITRE ATT&CK mapping and timeline reconstruction
  - Results feed into the AI Risk Fusion Engine and appear in the dashboard Evidence tab
- **Data Acquisition Orchestrator**: Upgraded the evidence collection phase with a robust orchestrator that enforces volatile-to-non-volatile order, generates cryptographic chain-of-custody manifests, and outputs an interactive HTML summary report.
- **Dynamic Live CLI Execution**: Replaced silent execution with a real-time `Rich` CLI dashboard. Monitors module progress, streams output without flooding the console, and shows elapsed time for forensic tasks.
- **Hardened Memory Forensics Pipeline**: Migrated from brittle string parsing to a robust Volatility 3 JSON-based memory analysis pipeline (`-r json`), improving detection of hidden processes and network anomalies.
- **Sequence-Aware AI Risk Fusion**: Upgraded the AI engine to use LSTM models for sequence-aware attack chain scoring and dynamic weight adjustment, improving detection of advanced persistent threats.
- **Advanced Offline AI Engine**: Integrated a deep historical threat correlation engine into the classification pipeline. This provides deeper post-incident analysis.
- **Fusion SIEM Dashboard UI**: Finalized production-ready SIEM visual components including Risk Gauges, Dynamic Attack Chains, and Top Event metrics for advanced data visibility.
- **PDF Forensic Report Export**: Added server-side PDF report generation (`/api/export/pdf`) accessible from the Dashboard Reports page. Includes system info, pipeline timing, per-phase breakdown, severity distribution, executive summary, and evidence manifest. Works fully offline using `xhtml2pdf`.
- **Open-Access Dashboard**: Completely removed the authentication layer to allow direct, unauthenticated access to the SIEM dashboard for demonstration and local operation.
- **Database Backend Integration**: Integrated MongoDB, Redis, and Neo4j into the decision and response pipelines to transition from in-memory data structures to persistent, scalable storage, complete with a unified database manager and graceful fallback mechanisms.

---

## Architecture Overview

```text
┌─────────────────────────────────────────────────────────────────────┐
│                      AEGIS 9-Phase Pipeline                         │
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
│  Advanced Offline AI Engine (Part of Classification)                │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  classification/advanced_ai_engine/main.py                     │  │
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

## Installation

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd "AEGIS final"

# 2. Install all dependencies (unified, de-duplicated)
pip install -r requirements.txt

# 3. Verify PyTorch
python -c "import torch; print('PyTorch', torch.__version__)"

# 4. Verify rich CLI library
python -c "from rich.console import Console; Console().print('[green]rich OK[/green]')"
```

---

## Running the Full Pipeline

> ⚠️ **Run from `AEGIS final/` as Administrator** (right-click PowerShell → "Run as Admin")

```bash
# FULL 9-phase pipeline with Live Status Stream:
python aegis_cli.py

# Evidence collection only (Phases 1–2)
python aegis_cli.py --collect-only

# Analyze existing data only, no new collection (Phases 3–9)
python aegis_cli.py --analyze-only

# Run a specific module
python aegis_cli.py --module hash_analyzer
python aegis_cli.py --module memory_analysis
python aegis_cli.py --module correlation

# Launch dashboard with existing analysis data (no pipeline)
python aegis_cli.py --dashboard-only --port 5000

# Feed dashboard and launch server manually
python dashboard_feed.py --launch
```

---

## Running Individual Services

### Web Dashboard
```bash
cd dashboard
python app.py
# → http://localhost:5000   (Direct Open Access - No Login Required)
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
cd "classification/advanced_ai_engine"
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
│   ├── app_backup.py             # Backup of the original authenticated app
│   └── data/                     # Output JSONs for real-time dashboard plotting
│       ├── file_forensics.json ★NEW
│       └── evidence.json         # ★ now includes file forensics findings
│
└── classification/               # Phase 5-6: ML Classification
    ├── correlation_engine/
    ├── incident_detection_engine/
    └── advanced_ai_engine/       # Advanced Offline AI Engine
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

## Dashboard Access

The AEGIS Dashboard has been configured to operate without authentication mechanisms for ease of use during the graduation project demonstration. 
Simply navigate to `http://localhost:5000` after starting `app.py` to gain full access to the SIEM features.

---

## AI Models

| Model | File Pattern | Metrics |
|-------|-------------|---------|
| LSTM Sequence Risk Encoder | `Decision-engine/models/lstm_botsv3_*.pt` | Val-F1: 0.79 · ROC-AUC: 0.87 |
| LightGBM Classifier | `classification/advanced_ai_engine/models/` | >0.90 ROC-AUC (BOTS v3) |

The LSTM model is **auto-discovered at startup** — the most recently dated `.pt` checkpoint in `models/` is loaded automatically. No configuration needed.

---

## Known Issues & Limitations (المشاكل والقيود الحالية)

- **Windows only**: Collection phase strictly uses Windows APIs (`pywin32`, registry, event logs) and will not work on Linux/macOS.
- **Memory Forensics Symbols (Volatility 3)**: If analyzing a very recent Windows 11 build, Volatility 3 might require downloading PDB symbols from Microsoft's symbol server, which temporarily breaks the "100% Offline" capability.
- **Performance Bottleneck**: Processing extremely large Windows Event Logs (`.evtx`) or running a full filesystem SHA-256 scan takes significant CPU time and can be slow on older hardware.
- **Dashboard Refresh**: The Dashboard UI currently requires a manual page refresh to fetch the latest JSON data; it does not yet support WebSocket for live auto-refreshing.
- **False Positives**: The rule-based engines (especially File System Forensics) might occasionally flag legitimate massive system updates (like Windows Update) as suspicious `mass_file_deletion` or `mass_creation`.
- **Detection over Recovery**: The file forensics module detects deletion patterns but cannot recover the actual file content (it preserves only metadata and deletion events).
- **No GPU training by default**: LSTM training runs on CPU by default; set `device="cuda"` in `train_sequence_models.py` for GPU acceleration.

---

## License

This project is submitted as an academic graduation project. All rights reserved.
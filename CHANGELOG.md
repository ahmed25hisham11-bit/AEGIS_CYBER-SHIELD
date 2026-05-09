# Changelog

All notable changes to the AEGIS project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [2.0.0] - 2026-05-05

### Added
- **File System Forensics (DFIR Extension)**: Three new modules for full file-system investigation (`file_inventory.py`, `deleted_files_detector.py`, `file_analyzer.py`)
- **Data Acquisition Orchestrator**: Robust 9-stage pipeline with volatile-to-non-volatile collection order, cryptographic manifests, and HTML summary reports
- **Dynamic Live CLI Execution**: Real-time `Rich` CLI dashboard with module progress streaming
- **Sequence-Aware AI Risk Fusion**: LSTM models for sequence-aware attack chain scoring
- **Phase 10 Advanced Offline AI Engine**: Deep historical threat correlation with LightGBM
- **Fusion SIEM Dashboard UI**: Risk Gauges, Dynamic Attack Chains, and Top Event metrics
- **PDF Forensic Report Export**: Server-side PDF generation via `/api/export/pdf`
- **Dashboard Security Audit**: Brute-force protection, bcrypt authentication, secure sessions
- **Project metadata**: `pyproject.toml`, `LICENSE`, `CHANGELOG.md`, `.gitignore`

### Changed
- **Memory Forensics Pipeline**: Migrated from string parsing to Volatility 3 JSON-based analysis
- **Directory naming**: Standardized all directory and file names (removed typos and special characters)
- **Credential handling**: Moved hardcoded credentials to `.env` file with pre-computed bcrypt hash
- **Dashboard settings**: Corrected authentication label from "SHA256" to "bcrypt"

### Fixed
- Silent `except: pass` patterns now log errors properly
- Dead code removed (`HAS_COLOR`, empty `hr()`, redundant imports)
- Missing `_sse_clients` module-level declaration in `app.py`
- Stale documentation references updated

### Removed
- Runtime artifacts from version control (RAM dumps, training data, log files)
- Duplicate `requirements.txt` files in sub-modules (unified in root)

## [1.0.0] - 2025-01-01

### Added
- Initial 5-phase pipeline: Data Acquisition, Evidence Manifest, Evidence Analysis, Summary, Classification
- Core forensic collectors: Process Monitor, Browser History, Network Connections, Registry, Event Logs, RAM Dump
- Analysis modules: Hash Analyzer, Process Analyzer, Network Analyzer, Timeline Analysis, Log Analyzer, Memory Analysis, Persistence Analyzer
- Correlation Engine and Incident Detection Engine
- Flask-based web dashboard with authentication
- LightGBM classifier for threat classification

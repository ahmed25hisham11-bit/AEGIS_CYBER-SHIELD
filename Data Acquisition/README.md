# 🛡️ AEGIS — Data Acquisition (Phase 1)

> **Forensic Data Acquisition Module** — Collects volatile and non-volatile digital evidence from a live system in the correct forensic order, with full Chain of Custody and cryptographic integrity verification.

---

## 📁 Module Structure

```
Data Acquisition/
├── acquisition_orchestrator.py   ← 🚀 Main entry point (run this)
├── case_config.py                ← Case metadata & examiner info
├── chain_of_custody.py           ← Forensic custody tracking
├── acquisition_manifest.py       ← Artifact registry + hash verification
└── reports/                      ← Auto-generated output
    ├── CASE-XXX_manifest.json
    ├── CASE-XXX_chain_of_custody.json
    └── CASE-XXX_acquisition_report.html
```

---

## 🔄 Acquisition Order (Volatile → Non-Volatile)

| # | Phase | Collector | What it collects |
|---|-------|-----------|-----------------|
| 1 | 🔴 Volatile | Running Processes | PIDs, hashes, cmdlines, network connections |
| 2 | 🔴 Volatile | Network Connections | Outbound / Inbound / Listening / External |
| 3 | 🔴 Volatile | RAM Dump | Full physical memory image (WinPmem) |
| 4 | 🟡 Semi-Volatile | Event Logs / Syslogs | System, Application, Security, Firewall logs |
| 5 | 🟡 Semi-Volatile | Registry (Windows) | Persistence keys, autoruns, user activity |
| 6 | 🟢 Non-Volatile | System Information | OS, users, firewall, BIOS |
| 7 | 🟢 Non-Volatile | Browser History | Chrome, Firefox, Edge, Brave, Opera |
| 8 | 🟢 Non-Volatile | File Hashes | SHA-256/MD5 of executables in risk locations |

---

## 🚀 Usage

### Full Acquisition (Interactive)
```bash
python "Data Acquisition/acquisition_orchestrator.py"
```

### Silent / Automated Mode
```bash
python "Data Acquisition/acquisition_orchestrator.py" --silent
```

### Skip Specific Collectors
```bash
# Skip RAM dump (e.g. when Memory Integrity is ON)
python "Data Acquisition/acquisition_orchestrator.py" --skip ram_dump

# Skip multiple
python "Data Acquisition/acquisition_orchestrator.py" --skip ram_dump file_hashes
```

### Verify Artifact Integrity (Post-Acquisition)
```bash
python "Data Acquisition/acquisition_orchestrator.py" --verify-only
```

---

## 📋 Output Files

After each run, three files are created inside `reports/`:

| File | Purpose |
|------|---------|
| `CASE-XXX_manifest.json` | All artifacts + SHA-256 + MD5 + sizes |
| `CASE-XXX_chain_of_custody.json` | Step-by-step custody record |
| `CASE-XXX_acquisition_report.html` | Human-readable HTML summary |

---

## 🔐 Chain of Custody Fields

Each step in the custody log records:

```json
{
  "step": 1,
  "collector_name": "Running Processes",
  "phase": "volatile",
  "status": "SUCCESS",
  "output_file": "...process_running.json",
  "sha256_at_collection": "abc123...",
  "file_size_bytes": 245760,
  "duration_seconds": 8.2,
  "timestamp": "2026-04-25T11:00:08"
}
```

---

## 🔗 Integration with AEGIS Pipeline

```
[Data Acquisition]  →  [Evidence Analysis]  →  [Decision Engine]  →  [Dashboard]
   (Phase 1)              (Phase 2)               (Phase 3)           (Phase 4)
```

The output JSON files from this phase are consumed directly by the **Evidence Analysis** analyzers (memory_analysis, log_analysis, network_analyzer, etc.).

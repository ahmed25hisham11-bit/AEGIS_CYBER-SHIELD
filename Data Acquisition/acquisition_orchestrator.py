#!/usr/bin/env python3
"""
acquisition_orchestrator.py
══════════════════════════════════════════════════════════════════════════════
AEGIS Data Acquisition — Central Acquisition Orchestrator

Single entry-point that runs all 8 forensic collectors in the correct
forensic order:  Volatile → Semi-Volatile → Non-Volatile

Manages:
  • Case metadata   (case_config.py)
  • Chain of Custody (chain_of_custody.py)
  • Artifact Manifest (acquisition_manifest.py)
  • Final HTML Report (reports/)

Usage
-----
  python acquisition_orchestrator.py                  # interactive
  python acquisition_orchestrator.py --silent         # non-interactive
  python acquisition_orchestrator.py --verify-only    # integrity check only
  python acquisition_orchestrator.py --skip ram_dump  # skip a collector
══════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Optional

# Force UTF-8 on Windows console to avoid UnicodeEncodeError for box-drawing chars
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# ── Local modules ─────────────────────────────────────────────────────────────
SCRIPT_DIR   = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent          # "AEGIS final/"
DE_ROOT      = PROJECT_ROOT / "Digital Evidence"
REPORTS_DIR  = SCRIPT_DIR / "reports"

sys.path.insert(0, str(SCRIPT_DIR))

from case_config        import collect_case_metadata, load_config
from chain_of_custody   import ChainOfCustody
from acquisition_manifest import AcquisitionManifest


# ══════════════════════════════════════════════════════════════════════════════
#  Acquisition Pipeline Definition
#  ─────────────────────────────────────────────────────────────────────
#  Each entry is a dict describing one collector:
#    key          : short machine-readable id (used for --skip)
#    name         : human label shown in reports
#    phase        : "volatile" | "semi-volatile" | "non-volatile"
#    script_path  : Path relative to PROJECT_ROOT
#    run_fn       : name of the function to call inside the script
#                   (if None, __main__ block is executed via subprocess)
#    output_file  : Path of the JSON the collector writes (for hashing)
# ══════════════════════════════════════════════════════════════════════════════

# Evidence importance tiers — used for overall status determination
EVIDENCE_IMPORTANCE = {
    "ram_dump":       "CRITICAL",   # 🔴 Loss = unrecoverable forensic gap
    "processes":      "HIGH",       # 🔴 Core volatile evidence
    "network":        "MEDIUM",     # 🟠 Important but reconstructable
    "event_logs":     "MEDIUM",
    "registry":       "MEDIUM",
    "sysinfo":        "LOW",        # 🟡 Supplementary
    "browser":        "LOW",
    "file_hashes":    "LOW",
    "file_inventory": "MEDIUM",     # 🟠 File system baseline for forensics
    "deleted_files":  "LOW",        # 🟡 Detection-only; tool optional
}

PIPELINE = [
    # ── Phase 1: Volatile ────────────────────────────────────────────────────
    {
        "key":         "processes",
        "name":        "Running Processes",
        "phase":       "volatile",
        "evidence_type": "VOLATILE",
        "importance":  "HIGH",
        "script_path": DE_ROOT / "Running Processes" / "process_monitor.py",
        "run_fn":      "main",
        "output_file": DE_ROOT / "Running Processes" / "cache" / "process_running.json",
        "description": "Captures all running processes, PIDs, hashes, and per-process network connections.",
    },
    {
        "key":         "network",
        "name":        "Network Connections",
        "phase":       "volatile",
        "evidence_type": "NETWORK",
        "importance":  "MEDIUM",
        "script_path": DE_ROOT / "Network Connections" / "network_connection.py",
        "run_fn":      "run_from_orchestrator",
        "output_file": DE_ROOT / "Network Connections" / "external_connections.json",
        "description": "Extracts and classifies all network connections (outbound, inbound, listening).",
    },
    {
        "key":         "ram_dump",
        "name":        "RAM Dump",
        "phase":       "volatile",
        "evidence_type": "MEMORY",
        "importance":  "CRITICAL",
        "script_path": DE_ROOT / "Ram Dump" / "mem_dump.py",
        "run_fn":      "main",
        "output_file": None,   # raw dump — no single JSON output path
        "description": "Acquires a full physical memory image using WinPmem/AVML.",
    },
    # ── Phase 2: Semi-Volatile ───────────────────────────────────────────────
    {
        "key":         "event_logs",
        "name":        "Event Logs / Syslogs",
        "phase":       "semi-volatile",
        "evidence_type": "SYSTEM",
        "importance":  "MEDIUM",
        "script_path": DE_ROOT / "Event_Logs_Syslogs" / "windows_logs.py",
        "run_fn":      "main",
        "output_file": DE_ROOT / "Event_Logs_Syslogs" / "event_logs" / "windows_event_logs.json",
        "description": "Collects Windows Event Logs (System, Application, Security, Setup, Firewall).",
    },
    {
        "key":         "registry",
        "name":        "Registry (Windows)",
        "phase":       "semi-volatile",
        "evidence_type": "SYSTEM",
        "importance":  "MEDIUM",
        "script_path": DE_ROOT / "Registry (Windows)" / "Registry (Windows).py",
        "run_fn":      None,   # uses __main__ via dynamic import
        "output_file": DE_ROOT / "Registry (Windows)" / "cache" / "windows_registry.json",
        "description": "Collects forensically-relevant Windows Registry keys and persistence mechanisms.",
    },
    # ── Phase 3: Non-Volatile ────────────────────────────────────────────────
    {
        "key":         "sysinfo",
        "name":        "System Information",
        "phase":       "non-volatile",
        "evidence_type": "SYSTEM",
        "importance":  "LOW",
        "script_path": DE_ROOT / "System information" / "critical_sys_sec_info.py",
        "run_fn":      "collect_all_info",
        "output_file": DE_ROOT / "System information" / "cache" / "system_security_info.json",
        "description": "Collects OS info, user accounts, firewall settings, BIOS data.",
    },
    {
        "key":         "browser",
        "name":        "Browser History",
        "phase":       "non-volatile",
        "evidence_type": "APPLICATION",
        "importance":  "LOW",
        "script_path": DE_ROOT / "Browser History" / "browser_history_windows.py",
        "run_fn":      None,
        "output_file": DE_ROOT / "Browser History" / "cache" / "browser_history.json",
        "description": "Reads browser history from Chrome, Firefox, Edge, Brave, Opera.",
    },
    {
        "key":         "file_hashes",
        "name":        "File Hashes",
        "phase":       "non-volatile",
        "evidence_type": "STORAGE",
        "importance":  "LOW",
        "script_path": DE_ROOT / "File Hashes" / "hash_scanner.py",
        "run_fn":      None,
        "output_file": DE_ROOT / "File Hashes" / "scan_results.json",
        "description": "Scans high-risk directories and computes SHA-256/MD5 for executables.",
    },
    # ── Phase 3: File System Forensics ──────────────────────────────────────
    {
        "key":          "file_inventory",
        "name":         "File System Inventory",
        "phase":        "non-volatile",
        "evidence_type": "STORAGE",
        "importance":   "MEDIUM",
        "script_path":  DE_ROOT / "File System" / "file_inventory.py",
        "run_fn":       "main",
        "output_file":  DE_ROOT / "File System" / "cache" / "file_inventory.json",
        "description":  "Recursively inventories the filesystem with SHA-256 hashes (C:\\Users, ProgramData, Temp).",
    },
    {
        "key":          "deleted_files",
        "name":         "Deleted Files Detection",
        "phase":        "non-volatile",
        "evidence_type": "STORAGE",
        "importance":   "LOW",
        "script_path":  DE_ROOT / "File System" / "deleted_files_detector.py",
        "run_fn":       "main",
        "output_file":  DE_ROOT / "File System" / "cache" / "deleted_files.json",
        "description":  "Detects deleted files via Recycle Bin analysis and optional MFTECmd MFT parsing.",
    },
]


# ══════════════════════════════════════════════════════════════════════════════
#  Dynamic Script Runner
# ══════════════════════════════════════════════════════════════════════════════

def _load_module(script_path: Path):
    """Dynamically load a Python script as a module."""
    spec   = importlib.util.spec_from_file_location("_aegis_mod", str(script_path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _extract_error_code(error: Optional[str]) -> Optional[str]:
    """
    Extract a short machine-readable error code from the error string.
    Collectors that return a dict with error= already set a code;
    for raw exception tracebacks we derive a best-guess code.
    """
    if not error:
        return None
    # Known structured codes returned by collectors as dict["error"]
    known_codes = [
        "MISSING_BINARY", "REQUIRES_ADMIN", "FILE_NOT_FOUND",
        "ARGPARSE_CONFLICT", "UNKNOWN_ERROR",
    ]
    for code in known_codes:
        if code in error:
            return code
    # Detect argparse failure (exit code 2 = argument error)
    if "exit with code 2" in error or "exit code 2" in error:
        return "ARGPARSE_CONFLICT"
    if "FileNotFoundError" in error:
        return "FILE_NOT_FOUND"
    if "PermissionError" in error or "Access is denied" in error:
        return "PERMISSION_DENIED"
    if "ModuleNotFoundError" in error or "ImportError" in error:
        return "IMPORT_ERROR"
    return "RUNTIME_ERROR"


def _extract_exit_code(error: Optional[str]) -> Optional[int]:
    """Parse the integer exit code from an error string like 'Collector exited with code 1'."""
    if not error:
        return None
    import re
    m = re.search(r"exited? with code (\d+)", error)
    if m:
        return int(m.group(1))
    return None


def _run_collector(entry: dict) -> tuple[str, float, Optional[str]]:
    """
    Run a single collector entry.

    Returns
    -------
    (status, duration_seconds, error_message)
      status  : "SUCCESS" | "FAILED" | "SKIPPED"

    IMPORTANT: We check the actual return value OR SystemExit code.
    sys.exit(0) = success, sys.exit(non-zero) = FAILED.
    A collector returning a dict with status=="FAILED" is also treated as FAILED.
    """
    script_path: Path = entry["script_path"]
    run_fn: Optional[str] = entry.get("run_fn")

    if not script_path.exists():
        return "SKIPPED", 0.0, f"Script not found: {script_path}"

    # Retry config based on evidence type / key
    if entry.get("key") == "ram_dump":
        max_retries = 1
    elif entry.get("key") == "network":
        max_retries = 3
    elif entry.get("key") == "event_logs":
        max_retries = 5
    else:
        max_retries = 3

    t0 = time.perf_counter()
    
    for attempt in range(max_retries):
        try:
            module = _load_module(script_path)
            result = None
            if run_fn and hasattr(module, run_fn):
                result = getattr(module, run_fn)()
            elif hasattr(module, "main"):
                result = module.main()
            # else: script ran via exec_module (top-level code)

            duration = time.perf_counter() - t0

            # ── Check return value if collector returns a dict ─────────────────
            if isinstance(result, dict):
                ret_status = result.get("status", "SUCCESS").upper()
                if ret_status in ("FAILED", "ERROR"):
                    err_msg = result.get("error") or result.get("message", "Collector reported FAILED")
                    if attempt < max_retries - 1:
                        time.sleep(2)
                        continue
                    return "FAILED", duration, err_msg

            return "SUCCESS", duration, None

        except SystemExit as exc:
            duration = time.perf_counter() - t0
            code = exc.code
            if code is None or code == 0:
                return "SUCCESS", duration, None
            if attempt < max_retries - 1:
                time.sleep(2)
                continue
            return "FAILED", duration, f"Collector exited with code {code}"

        except Exception:
            duration = time.perf_counter() - t0
            if attempt < max_retries - 1:
                time.sleep(2)
                continue
            return "FAILED", duration, traceback.format_exc()



# ══════════════════════════════════════════════════════════════════════════════
#  HTML Report Generator
# ══════════════════════════════════════════════════════════════════════════════

def _generate_html_report(
    case_config: dict,
    pipeline_results: list,
    manifest_path: Path,
    coc_path: Path,
) -> Path:
    """Generate a clean HTML acquisition summary report."""

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    safe_case = case_config.get("case_number", "CASE").replace(" ", "_").replace(":", "-")
    html_path = REPORTS_DIR / f"{safe_case}_acquisition_report.html"

    ts = case_config.get("target_system", {})
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    success_count = sum(1 for r in pipeline_results if r["status"] == "SUCCESS")
    failed_count  = sum(1 for r in pipeline_results if r["status"] == "FAILED")
    skipped_count = sum(1 for r in pipeline_results if r["status"] == "SKIPPED")
    total_count   = len(pipeline_results)
    confidence    = (success_count / total_count * 100) if total_count > 0 else 0.0

    # Determine overall acquisition integrity status
    critical_failed = [r for r in pipeline_results
                       if r["status"] == "FAILED" and r.get("importance") == "CRITICAL"]
    high_failed     = [r for r in pipeline_results
                       if r["status"] == "FAILED" and r.get("importance") == "HIGH"]
    if critical_failed:
        overall_status = "COMPROMISED"
        overall_color  = "#dc2626"
        overall_icon   = "🚨"
    elif high_failed or failed_count > 0:
        overall_status = "DEGRADED"
        overall_color  = "#f59e0b"
        overall_icon   = "⚠️"
    else:
        overall_status = "COMPLETE"
        overall_color  = "#22c55e"
        overall_icon   = "✅"

    importance_badge_color = {"CRITICAL": "#dc2626", "HIGH": "#f97316", "MEDIUM": "#f59e0b", "LOW": "#64748b"}

    rows = ""
    for i, r in enumerate(pipeline_results, 1):
        status_color = {"SUCCESS": "#22c55e", "FAILED": "#ef4444", "SKIPPED": "#f59e0b"}.get(r["status"], "#888")
        badge = f'<span style="background:{status_color};color:#fff;padding:2px 10px;border-radius:99px;font-size:12px">{r["status"]}</span>'
        imp   = r.get("importance", "LOW")
        imp_c = importance_badge_color.get(imp, "#64748b")
        imp_badge = f'<span style="background:{imp_c};color:#fff;padding:1px 7px;border-radius:99px;font-size:11px">{imp}</span>'
        # Highlight failed rows
        row_bg = ' style="background:rgba(239,68,68,0.08)"' if r["status"] == "FAILED" else ""
        rows += f"""
        <tr{row_bg}>
          <td style="padding:10px 8px;border-bottom:1px solid #334155">{i}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155">{r['phase'].upper()}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155"><b>{r['name']}</b><br>
            <small style="color:#94a3b8">{r.get('description','')}</small></td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155">{badge}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155">{imp_badge}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155">{r['duration']:.1f}s</td>
          <td style="padding:10px 8px;border-bottom:1px solid #334155;font-size:11px;color:#94a3b8">{r.get('error') or '—'}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS Data Acquisition Report — {case_config.get('case_number','')}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; padding: 40px 20px; }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  .header {{ background: linear-gradient(135deg, #1e3a5f 0%, #0f2d4a 100%); border: 1px solid #2563eb; border-radius: 16px; padding: 32px; margin-bottom: 28px; }}
  .header h1 {{ font-size: 26px; font-weight: 700; color: #93c5fd; margin-bottom: 4px; }}
  .header .sub {{ color: #64748b; font-size: 14px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 28px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; }}
  .card .label {{ color: #64748b; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 6px; }}
  .card .value {{ font-size: 22px; font-weight: 700; color: #f1f5f9; }}
  .card.green .value {{ color: #22c55e; }}
  .card.red   .value {{ color: #ef4444; }}
  .card.yellow .value {{ color: #f59e0b; }}
  .section {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; margin-bottom: 24px; overflow: hidden; }}
  .section-title {{ padding: 16px 20px; background: #162032; font-weight: 600; font-size: 15px; color: #93c5fd; border-bottom: 1px solid #334155; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 10px 8px; color: #64748b; font-weight: 600; background: #0f172a; border-bottom: 2px solid #334155; }}
  .meta-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0; }}
  .meta-item {{ padding: 12px 20px; border-bottom: 1px solid #334155; display: flex; gap: 12px; }}
  .meta-item .k {{ color: #64748b; min-width: 150px; font-size: 13px; }}
  .meta-item .v {{ color: #f1f5f9; font-size: 13px; }}
  .footer {{ text-align: center; color: #334155; font-size: 12px; margin-top: 32px; }}
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div class="header">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px">
      <div style="font-size:36px">🛡️</div>
      <div>
        <h1>AEGIS — Data Acquisition Report</h1>
        <div class="sub">Generated: {now}</div>
      </div>
    </div>
  </div>

  <!-- Overall Status Banner -->
  <div style="background:{overall_color}22;border:1px solid {overall_color};border-radius:12px;padding:16px 24px;margin-bottom:20px;display:flex;align-items:center;gap:16px">
    <div style="font-size:28px">{overall_icon}</div>
    <div>
      <div style="font-size:20px;font-weight:700;color:{overall_color}">Acquisition Status: {overall_status}</div>
      <div style="color:#94a3b8;font-size:13px;margin-top:2px">
        {f'⚠️ CRITICAL evidence missing: ' + ', '.join(r["name"] for r in critical_failed) if critical_failed else
         f'Some evidence collectors failed — review the table below.' if failed_count > 0 else
         'All evidence collected successfully. Chain of custody intact.'}
      </div>
    </div>
  </div>

  <!-- Summary Cards -->
  <div class="grid">
    <div class="card"><div class="label">Case Number</div><div class="value" style="font-size:16px">{case_config.get('case_number','—')}</div></div>
    <div class="card green"><div class="label">Successful</div><div class="value">{success_count}</div></div>
    <div class="card red"><div class="label">Failed</div><div class="value">{failed_count}</div></div>
    <div class="card yellow"><div class="label">Skipped</div><div class="value">{skipped_count}</div></div>
    <div class="card" style="border-color:#3b82f6"><div class="label">Confidence Score</div><div class="value" style="color:#60a5fa">{confidence:.1f}%</div></div>
  </div>

  <!-- Case Metadata -->
  <div class="section">
    <div class="section-title">📋 Case Metadata</div>
    <div class="meta-grid">
      <div class="meta-item"><span class="k">Case Number</span><span class="v">{case_config.get('case_number','—')}</span></div>
      <div class="meta-item"><span class="k">Examiner</span><span class="v">{case_config.get('examiner_name','—')}</span></div>
      <div class="meta-item"><span class="k">Organization</span><span class="v">{case_config.get('examiner_org','—')}</span></div>
      <div class="meta-item"><span class="k">Acquisition Type</span><span class="v">{case_config.get('acquisition_type','—')}</span></div>
      <div class="meta-item"><span class="k">Target Hostname</span><span class="v">{ts.get('hostname','—')}</span></div>
      <div class="meta-item"><span class="k">IP Address</span><span class="v">{ts.get('ip_address','—')}</span></div>
      <div class="meta-item"><span class="k">OS</span><span class="v">{ts.get('os','—')} — {ts.get('os_version','')}</span></div>
      <div class="meta-item"><span class="k">Architecture</span><span class="v">{ts.get('architecture','—')}</span></div>
      <div class="meta-item" style="grid-column:1/-1"><span class="k">Notes</span><span class="v">{case_config.get('notes','—')}</span></div>
    </div>
  </div>

  <!-- Collector Results -->
  <div class="section">
    <div class="section-title">⚙️ Collector Execution Results</div>
    <table>
      <thead>
        <tr>
          <th>#</th><th>Phase</th><th>Collector</th><th>Status</th><th>Importance</th><th>Duration</th><th>Notes</th>
        </tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
  </div>

  <!-- Output Files -->
  <div class="section">
    <div class="section-title">📁 Output Artifacts</div>
    <div class="meta-grid">
      <div class="meta-item"><span class="k">Manifest JSON</span><span class="v">{manifest_path.name}</span></div>
      <div class="meta-item"><span class="k">Chain of Custody</span><span class="v">{coc_path.name}</span></div>
    </div>
  </div>

  <div class="footer">AEGIS XDR Platform — Data Acquisition Module v1.0 &nbsp;|&nbsp; Confidential</div>
</div>
</body>
</html>"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return html_path


# ══════════════════════════════════════════════════════════════════════════════
#  Main Orchestrator
# ══════════════════════════════════════════════════════════════════════════════

def run_acquisition(skip_keys: list[str] = None, silent: bool = False) -> None:
    """
    Run the full Data Acquisition pipeline.

    Parameters
    ----------
    skip_keys : list of collector keys to skip (e.g. ["ram_dump"])
    silent    : if True, skips interactive case config prompts
    """
    skip_keys = skip_keys or []

    # ── Step 1: Case Metadata ─────────────────────────────────────────────────
    case_config = collect_case_metadata(interactive=not silent)

    # ── Step 2: Init CoC & Manifest ───────────────────────────────────────────
    coc      = ChainOfCustody(case_config)
    manifest = AcquisitionManifest(case_config)
    coc.start_session()

    pipeline_results: list[dict] = []

    # Track evidence IDs for relationship correlation
    evidence_ids_by_phase: dict[str, list[str]] = {
        "volatile": [], "semi-volatile": [], "non-volatile": []
    }

    # ── Step 3: Run Pipeline ──────────────────────────────────────────────────
    phases = ["volatile", "semi-volatile", "non-volatile"]
    _current_phase = ""

    for phase in phases:
        phase_entries = [e for e in PIPELINE if e["phase"] == phase]
        if not phase_entries:
            continue

        for entry in phase_entries:
            key  = entry["key"]
            name = entry["name"]

            # Print phase header once
            if phase != _current_phase:
                _current_phase = phase
                label = phase.upper().replace("-", " ")
                print(f"\n  ── {label} ──")

            if key in skip_keys:
                status, duration, error = "SKIPPED", 0.0, "Explicitly skipped"
                error_code, exit_code = "SKIPPED", None
                print(f"  ⊘  {name:<26} SKIP")
            else:
                status, duration, error = _run_collector(entry)
                error_code = _extract_error_code(error)
                exit_code  = _extract_exit_code(error)

                if status == "SUCCESS":
                    print(f"  ✓  {name:<26} {duration:5.1f}s")
                else:
                    short_err = error_code or "error"
                    print(f"  ✗  {name:<26} FAIL  ({short_err})")

            output_file = entry.get("output_file")
            importance  = entry.get("importance", "LOW")

            # Record in CoC and Manifest
            related_evidence = evidence_ids_by_phase[phase].copy()

            step_record = coc.record_step(
                collector_name=name,
                phase=phase,
                output_file=str(output_file) if output_file else None,
                status=status,
                evidence_type=entry.get("evidence_type", "UNKNOWN"),
                related_evidence=related_evidence,
                duration_seconds=duration,
                notes=error or "",
                error_code=error_code,
                exit_code=exit_code,
                importance=importance,
            )
            evidence_id = step_record.get("evidence_id")

            # Add to linked list if successfully acquired
            if evidence_id and status == "SUCCESS":
                evidence_ids_by_phase[phase].append(evidence_id)

            manifest.register_artifact(
                collector_name=name,
                phase=phase,
                output_file=str(output_file) if output_file else None,
                status=status,
                evidence_id=evidence_id,
                extra_meta={"evidence_type": entry.get("evidence_type", "UNKNOWN")},
                error_code=error_code,
                exit_code=exit_code,
                importance=importance,
            )

            pipeline_results.append({
                "key":         key,
                "name":        name,
                "phase":       phase,
                "status":      status,
                "importance":  importance,
                "error_code":  error_code,
                "duration":    duration,
                "error":       error,
                "description": entry.get("description", ""),
            })

    # ── Step 4: Close session & save artifacts ────────────────────────────────
    coc.close_session()
    coc_path      = coc.save()
    manifest_path = manifest.save()

    # ── Step 5: Package Evidence into .raw container and hash it ──────────────
    import zipfile
    import hashlib
    
    safe_case = case_config.get("case_number", "CASE").replace(" ", "_").replace(":", "-")
    raw_evidence_path = REPORTS_DIR / f"{safe_case}_evidence.raw"
    print(f"\n  [*] Packaging evidence into forensic container: {raw_evidence_path.name}")
    
    with zipfile.ZipFile(raw_evidence_path, 'w', zipfile.ZIP_DEFLATED) as raw_zip:
        for a in manifest.artifacts:
            output_file = a.get("output_file")
            if output_file and os.path.exists(output_file):
                raw_zip.write(output_file, arcname=os.path.basename(output_file))
        
        # Add manifest and CoC to the container
        if coc_path and coc_path.exists():
            raw_zip.write(coc_path, arcname=coc_path.name)
        if manifest_path and manifest_path.exists():
            raw_zip.write(manifest_path, arcname=manifest_path.name)
            
    # Calculate SHA-256 of the new .raw container
    sha256_hash = hashlib.sha256()
    with open(raw_evidence_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    container_hash = sha256_hash.hexdigest()
    
    # Save the hash to a JSON file
    hash_record_path = REPORTS_DIR / f"{safe_case}_evidence.raw.hash.json"
    with open(hash_record_path, "w", encoding="utf-8") as f:
        json.dump({
            "container_file": raw_evidence_path.name,
            "sha256": container_hash,
            "timestamp": datetime.now().isoformat()
        }, f, indent=4)
        
    print(f"  [*] Container SHA-256: {container_hash}")

    # ── Step 6: Generate HTML Report ─────────────────────────────────────────
    html_path = _generate_html_report(
        case_config, pipeline_results, manifest_path, coc_path
    )

    # ── Step 7: Final summary ─────────────────────────────────────────────────
    success = sum(1 for r in pipeline_results if r["status"] == "SUCCESS")
    failed  = sum(1 for r in pipeline_results if r["status"] == "FAILED")
    total   = len(pipeline_results)
    critical_failed_final = [r for r in pipeline_results
                             if r["status"] == "FAILED" and r.get("importance") == "CRITICAL"]

    print()
    if critical_failed_final:
        names = ", ".join(r["name"] for r in critical_failed_final)
        print(f"  🚨 ACQUISITION COMPROMISED — missing: {names}")
    elif failed > 0:
        print(f"  ⚠️  Acquisition done — {success}/{total} OK, {failed} failed")
    else:
        print(f"  ✅ Acquisition complete — {success}/{total} collectors OK")
    print()


def run_verify_only() -> None:
    """Re-verify all artifact hashes from a previously saved manifest."""
    # Find the latest manifest
    manifests = sorted(REPORTS_DIR.glob("*_manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not manifests:
        print("[!] No manifest found in reports/. Run acquisition first.")
        return

    manifest_path = manifests[0]
    print(f"\n[*] Verifying manifest: {manifest_path.name}")

    with open(manifest_path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    case_config = {
        "case_number": doc.get("case_number", "CASE-UNKNOWN"),
        "examiner_name": doc.get("examiner_name", ""),
        "examiner_org": doc.get("examiner_org", ""),
        "acquisition_type": doc.get("acquisition_type", ""),
        "target_system": doc.get("target_system", {}),
    }
    m = AcquisitionManifest(case_config)
    m.artifacts = doc.get("artifacts", [])
    m.verify_all()


def run_self_test() -> None:
    """Run a self-validation check to ensure Manifest and CoC generation/verification work."""
    print("\n" + "═" * 70)
    print("  🧪 AEGIS SYSTEM SELF-TEST MODE")
    print("═" * 70)
    
    dummy_dir = REPORTS_DIR / "self_test_run"
    dummy_dir.mkdir(parents=True, exist_ok=True)
    
    dummy_proc = dummy_dir / "processes.json"
    dummy_proc.write_text('{"processes": []}', encoding="utf-8")
    
    dummy_net = dummy_dir / "network.json"
    dummy_net.write_text('{"connections": []}', encoding="utf-8")
    
    case_config = {
        "case_number": "TEST-000",
        "examiner_name": "Autobot",
        "acquisition_type": "Self-Test",
    }
    
    coc = ChainOfCustody(case_config)
    manifest = AcquisitionManifest(case_config)
    coc.start_session()
    
    e1 = coc.record_step("Processes (Test)", "volatile", str(dummy_proc), "SUCCESS", "VOLATILE", [], 0.5)
    manifest.register_artifact("Processes (Test)", "volatile", str(dummy_proc), "SUCCESS", e1["evidence_id"], {"evidence_type": "VOLATILE"})
    
    e2 = coc.record_step("Network (Test)", "volatile", str(dummy_net), "SUCCESS", "NETWORK", [e1["evidence_id"]], 0.3)
    manifest.register_artifact("Network (Test)", "volatile", str(dummy_net), "SUCCESS", e2["evidence_id"], {"evidence_type": "NETWORK"})
    
    coc.close_session()
    coc_path = coc.save()
    manifest_path = manifest.save()
    
    print("\n  [*] Verifying constructed manifest...")
    manifest_results = manifest.verify_all()
    manifest_ok = all(r.get("match") for r in manifest_results if r["integrity_status"] != "NOT_APPLICABLE")
    
    print("\n  [*] Verifying chain of custody...")
    coc_results = coc.verify_integrity()
    coc_ok = all(r.get("match") for r in coc_results if r.get("status") != "SKIPPED")
    
    if manifest_ok and coc_ok:
        print("\n  ✅ SELF-TEST PASSED: Integrity pipeline is functional.")
    else:
        print("\n  ❌ SELF-TEST FAILED: Integrity compromised.")
        sys.exit(1)

# ══════════════════════════════════════════════════════════════════════════════
#  CLI Entry Point
# ══════════════════════════════════════════════════════════════════════════════

def _parse_args():
    ap = argparse.ArgumentParser(
        description="AEGIS Data Acquisition Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python acquisition_orchestrator.py
  python acquisition_orchestrator.py --silent
  python acquisition_orchestrator.py --skip ram_dump
  python acquisition_orchestrator.py --verify-only
  python acquisition_orchestrator.py --self-test
        """
    )
    ap.add_argument(
        "--silent", action="store_true",
        help="Non-interactive mode — use env vars or defaults for case config"
    )
    ap.add_argument(
        "--skip", nargs="+", metavar="KEY",
        default=[],
        help="Collector key(s) to skip. Choices: " + ", ".join(e["key"] for e in PIPELINE)
    )
    ap.add_argument(
        "--verify-only", action="store_true",
        help="Re-verify artifact hashes from the latest manifest (no new acquisition)"
    )
    ap.add_argument(
        "--self-test", action="store_true",
        help="Run system self-validation to verify manifest and chain of custody workflows"
    )
    return ap.parse_args()


if __name__ == "__main__":
    args = _parse_args()

    if args.self_test:
        run_self_test()
    elif args.verify_only:
        run_verify_only()
    else:
        run_acquisition(skip_keys=args.skip, silent=args.silent)

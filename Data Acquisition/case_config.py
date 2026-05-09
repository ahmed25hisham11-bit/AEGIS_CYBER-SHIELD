#!/usr/bin/env python3
"""
case_config.py
══════════════════════════════════════════════════════
AEGIS Data Acquisition — Case Configuration Module

Collects case metadata (case number, examiner, notes)
at the start of every acquisition session and persists
it to case_config.json for use by all other modules.
══════════════════════════════════════════════════════
"""

import os
import sys
import json
import platform
import socket
from datetime import datetime
from pathlib import Path

# Force UTF-8 on Windows console (avoids UnicodeEncodeError for box-drawing chars)
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# ─────────────────────────────────────────────────────────────────────────────
#  Paths
# ─────────────────────────────────────────────────────────────────────────────
SCRIPT_DIR  = Path(__file__).parent
CONFIG_FILE = SCRIPT_DIR / "case_config.json"


# ─────────────────────────────────────────────────────────────────────────────
#  Auto-detect target system info
# ─────────────────────────────────────────────────────────────────────────────
def _get_system_info() -> dict:
    """Collect basic system information automatically."""
    try:
        hostname = platform.node()
    except Exception:
        hostname = "unknown"

    try:
        ip_address = socket.gethostbyname(hostname)
    except Exception:
        ip_address = "unknown"

    return {
        "hostname":   hostname,
        "ip_address": ip_address,
        "os":         platform.system(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Interactive Case Setup
# ─────────────────────────────────────────────────────────────────────────────
def collect_case_metadata(interactive: bool = True) -> dict:
    """
    Prompt the examiner for case details and return a structured
    case metadata dictionary.

    Parameters
    ----------
    interactive : bool
        If True, prompts the user via stdin.
        If False, returns a default/skeleton config (for automated runs).
    """
    print("\n" + "═" * 60)
    print("  AEGIS — Data Acquisition  |  Case Setup")
    print("═" * 60)

    if interactive:
        case_number      = input("  Case Number   [e.g. CASE-2026-001] : ").strip() or "CASE-UNKNOWN"
        examiner_name    = input("  Examiner Name                        : ").strip() or "Unknown"
        examiner_org     = input("  Organization / Lab                   : ").strip() or "AEGIS Lab"
        acquisition_type = _prompt_acquisition_type()
        notes            = input("  Notes (optional)                     : ").strip()
    else:
        # Non-interactive defaults (used when called from orchestrator in silent mode)
        case_number      = os.environ.get("AEGIS_CASE_NUMBER", "CASE-AUTO")
        examiner_name    = os.environ.get("AEGIS_EXAMINER",    "Automated")
        examiner_org     = os.environ.get("AEGIS_ORG",         "AEGIS Lab")
        acquisition_type = "Live"
        notes            = "Automated acquisition run"

    system_info = _get_system_info()

    config = {
        "case_number":      case_number,
        "examiner_name":    examiner_name,
        "examiner_org":     examiner_org,
        "acquisition_type": acquisition_type,   # "Live" | "Post-Mortem"
        "notes":            notes,
        "session_start":    datetime.now().isoformat(timespec="microseconds"),
        "target_system":    system_info,
        "aegis_version":    "AEGIS-DataAcq-1.0",
    }

    # Persist to disk
    _save_config(config)

    print(f"\n  [✓] Case config saved → {CONFIG_FILE}")
    print(f"  [*] Case   : {case_number}")
    print(f"  [*] Target : {system_info['hostname']} ({system_info['ip_address']})")
    print("═" * 60 + "\n")

    return config


def _prompt_acquisition_type() -> str:
    """Prompt for acquisition type with validation."""
    while True:
        raw = input("  Acquisition Type  [1=Live / 2=Post-Mortem]  : ").strip()
        if raw in ("1", "live", "Live", "LIVE"):
            return "Live"
        if raw in ("2", "post", "Post-Mortem", "postmortem"):
            return "Post-Mortem"
        print("  [!] Please enter 1 or 2.")


# ─────────────────────────────────────────────────────────────────────────────
#  Load / Save
# ─────────────────────────────────────────────────────────────────────────────
def _save_config(config: dict) -> None:
    SCRIPT_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)


def load_config() -> dict:
    """
    Load the current session's case config.
    Returns an empty dict if not yet created.
    """
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


# ─────────────────────────────────────────────────────────────────────────────
#  __main__
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    collect_case_metadata(interactive=True)

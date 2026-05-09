#!/usr/bin/env python3
"""
AEGIS – Digital Forensics Orchestrator CLI
==========================================
Runs the full pipeline in 5 phases:
  Phase 1 : Digital Evidence collection
  Phase 2 : Gather collected evidence (manifest)
  Phase 3 : Evidence Analysis
  Phase 4 : Final results summary
  Phase 5 : Correlation-Based Threat Classification

Usage
-----
  python aegis_cli.py                   # full pipeline (all phases)
  python aegis_cli.py --collect-only    # Phase 1 + 2 only
  python aegis_cli.py --analyze-only    # Phase 3 + 4 + 5
  python aegis_cli.py --module <name>   # single module (use 'correlation' for Phase 5)
  python aegis_cli.py --help
"""

import argparse
import ctypes
import json
import os
import socket
import subprocess
import platform
import sys
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed  # [FIX-4]
from datetime import datetime
from pathlib import Path

# ─── Console encoding fix for Windows ──────────────────────────────────────────
if sys.platform == "win32":
    import io
    # Forcing UTF-8 to handle Unicode banners and symbols on Windows
    # We re-wrap the buffer to avoid codec errors if terminal is not UTF-8
    try:
        if sys.stdout.encoding != 'utf-8':
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        if sys.stderr.encoding != 'utf-8':
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    except Exception:
        pass

# ─── rich console setup ───────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.align import Align
    from rich.live import Live
    from rich.spinner import Spinner
    import rich.box as box
    console = Console()
except ImportError:
    print("FATAL: Please install 'rich' to run the AEGIS CLI: pip install rich")
    sys.exit(1)



# ─── root dir ─────────────────────────────────────────────────────────────────
ROOT = Path(__file__).parent.resolve()
DE_ROOT  = ROOT / "Digital Evidence"
EA_ROOT  = ROOT / "Evidence Analysis"
PYTHON   = sys.executable          # same interpreter that launched this script

# ─── Correlation Engine paths ─────────────────────────────────────────────────
CORR_ENGINE_SCRIPT = ROOT / "classification" / "correlation_engine" / "correlation_engine" / "main.py"
CORR_ENGINE_CWD    = ROOT / "classification" / "correlation_engine" / "correlation_engine"
CORR_ENGINE_OUTPUT = CORR_ENGINE_CWD / "output" / "threat_report.json"


# ─── Incident Detection Engine (IDE) paths ────────────────────────────────────
IDE_SCRIPT  = ROOT / "classification" / "incident_detection_engine" / "main.py"
IDE_CWD     = ROOT / "classification" / "incident_detection_engine"
IDE_OUTPUT  = IDE_CWD / "output" / "threat_report.json"


# ─── Decision Engine (Risk Fusion & Interactive) paths ────────────────────────
RISK_FUSION_SCRIPT = ROOT / "Decision-engine" / "connector_fusion.py"
DECISION_ENGINE_SCRIPT = ROOT / "Decision-engine" / "connector_decision.py"
DECISION_ENGINE_CWD    = ROOT / "Decision-engine"
RISK_FUSION_OUTPUT = DECISION_ENGINE_CWD / "cache" / "fusion_report.json"
DECISION_ENGINE_OUTPUT = DECISION_ENGINE_CWD / "cache" / "decision_engine_report.json"


# ─── Module registry ──────────────────────────────────────────────────────────
# Each entry:  (alias, display_name, script_path, cwd_override_or_None)
COLLECTION_MODULES = [
    (
        "processes",
        "Running Processes",
        DE_ROOT / "Running Processes" / "process_monitor.py",
        DE_ROOT / "Running Processes",
    ),
    (
        "browser",
        "Browser History",
        DE_ROOT / "Browser History" / "browser_history_windows.py",
        DE_ROOT / "Browser History",
    ),
    (
        "network_conn",
        "Network Connections",
        DE_ROOT / "Network Connections" / "network_connection.py",
        DE_ROOT / "Network Connections",
    ),
    (
        "registry",
        "Registry (Windows)",
        DE_ROOT / "Registry (Windows)" / "Registry (Windows).py",
        DE_ROOT / "Registry (Windows)",
    ),
    (
        "apps",
        "Applications & Persistence",
        DE_ROOT / "System information" / "applications_persistence.py",
        DE_ROOT / "System information",
    ),
    (
        "sysinfo",
        "Critical Sys & Sec Info",
        DE_ROOT / "System information" / "critical_sys_sec_info.py",
        DE_ROOT / "System information",
    ),
    (
        "netid",
        "Network & Identification",
        DE_ROOT / "System information" / "network_identification.py",
        DE_ROOT / "System information",
    ),
    (
        "sysstate",
        "System State & Activity",
        DE_ROOT / "System information" / "system_state_activity.py",
        DE_ROOT / "System information",
    ),
    (
        "event_logs",
        "Event Logs",
        DE_ROOT / "Event_Logs_Syslogs" / "windows_logs.py",
        DE_ROOT / "Event_Logs_Syslogs",
    ),
    (
        "ram_dump",
        "Memory Dump",
        DE_ROOT / "Ram Dump" / "mem_dump.py",
        DE_ROOT / "Ram Dump",
    ),
    (
        "hash_scanner",
        "File Hash Scanner",
        DE_ROOT / "File Hashes" / "hash_scanner.py",
        DE_ROOT / "File Hashes",
    ),
]

ANALYSIS_MODULES = [
    (
        "hash_analyzer",
        "Hash Analyzer",
        EA_ROOT / "hash analyzer" / "hash_analyzer.py",
        EA_ROOT / "hash analyzer",
    ),
    (
        "process_analysis",
        "Process Analysis",
        EA_ROOT / "process analysis" / "process_analyzer.py",
        EA_ROOT / "process analysis",
    ),
    (
        "network_analyzer",
        "Network Analyzer",
        EA_ROOT / "network analyzer" / "network_analyzer.py",
        EA_ROOT / "network analyzer",
        # network_analyzer needs --file argument; handled specially below
    ),
    (
        "timeline",
        "Timeline Analysis",
        EA_ROOT / "timeline analysis" / "timeline_analysis.py",
        EA_ROOT / "timeline analysis",
    ),
    (
        "log_analyzer",
        "Log Analysis",
        EA_ROOT / "log Analysis" / "log_analyzer.py",
        EA_ROOT / "log Analysis",
    ),
    (
        "memory_analysis",
        "Memory Analysis",
        EA_ROOT / "memory_analysis" / "mem++_analyse.py",
        EA_ROOT / "memory_analysis",
    ),
    (
        "persistence_analyzer",
        "Persistence Analyzer",
        EA_ROOT / "persistence_analyzer" / "persistence_analyzer.py",
        EA_ROOT / "persistence_analyzer",
    ),
    (
        "file_analysis",
        "File System Analysis",
        EA_ROOT / "file_analysis" / "file_analyzer.py",
        EA_ROOT / "file_analysis",
    ),
]

# ─── Helpers ──────────────────────────────────────────────────────────────────

# ── Module → output file mapping ─────────────────────────────────────────────
MODULE_OUTPUT_FILES = {
    # Collection modules
    "processes":        DE_ROOT / "Running Processes" / "cache" / "process_running.json",
    "browser":          DE_ROOT / "Browser History" / "cache" / "browser_history.json",
    "network_conn":     DE_ROOT / "Network Connections" / "external_connections.json",
    "registry":         DE_ROOT / "Registry (Windows)" / "cache" / "registry_data.json",
    "apps":             DE_ROOT / "System information" / "applications.json",
    "sysinfo":          DE_ROOT / "System information" / "critical_sys_info.json",
    "netid":            DE_ROOT / "System information" / "network_identification.json",
    "sysstate":         DE_ROOT / "System information" / "system_state.json",
    "event_logs":       DE_ROOT / "Event_Logs_Syslogs" / "event_logs",
    "hash_scanner":     DE_ROOT / "File Hashes" / "scan_results.json",
    # Analysis modules
    "hash_analyzer":    EA_ROOT / "hash analyzer" / "analysis_results.json",
    "process_analysis": EA_ROOT / "process analysis" / "analysis_results.json",
    "network_analyzer": EA_ROOT / "network analyzer" / "network_analysis_results.json",
    "timeline":         EA_ROOT / "timeline analysis" / "timeline_report.json",
    "log_analyzer":     EA_ROOT / "log Analysis" / "incidents.json",
    "memory_analysis":  EA_ROOT / "memory_analysis" / "mem_report" / "mem_analysis_summary.json",
    "persistence_analyzer": EA_ROOT / "persistence_analyzer" / "persistence_analysis.json",
    "file_analysis":    EA_ROOT / "file_analysis" / "file_analysis_results.json",
    # Engine modules
    "correlation":      CORR_ENGINE_OUTPUT,
    "incident_detection": IDE_OUTPUT,
    "risk_fusion":      RISK_FUSION_OUTPUT,
    "decision_engine":  DECISION_ENGINE_OUTPUT,
}


def check_admin_privileges():
    """Check if running as Administrator and show alert if not."""
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False

    if is_admin:
        console.print(
            Panel(
                "[bold green]✔  Running as Administrator[/bold green]  "
                "[dim green]— full forensic access granted[/dim green]",
                border_style="green",
                padding=(0, 2),
                width=72,
            )
        )
    else:
        console.print(
            Panel(
                "[bold yellow]⚠  Not running as Administrator[/bold yellow]\n"
                "[dim]Some forensic modules require elevated privileges.\n"
                "Re-launch:[/dim] [white]Right-click → Run as Administrator[/white]",
                title="[bold red]🔒  Privilege Error[/bold red]",
                border_style="red",
                padding=(1, 2),
                width=72,
            )
        )
        console.print()
        console.print("  [bold red]✖  Aborting — Administrator privileges required.[/bold red]")
        console.print()
        sys.exit(1)
    console.print()
    return is_admin




def banner():
    ascii_art = (
        " █████╗ ███████╗ ██████╗ ██╗███████╗\n"
        "██╔══██╗██╔════╝██╔════╝ ██║██╔════╝\n"
        "███████║█████╗  ██║  ███╗██║███████╗\n"
        "██╔══██║██╔══╝  ██║   ██║██║╚════██║\n"
        "██║  ██║███████╗╚██████╔╝██║███████║\n"
        "╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝"
    )

    content = Text(justify="center")
    content.append("\n")
    content.append(ascii_art, style="bold bright_cyan")
    content.append("\n\n")
    content.append("━" * 38 + "\n", style="dim cyan")
    content.append(" AI-Driven XDR & DFIR Platform  \n", style="bold white")
    content.append("  Advanced Evidence & Threat Pipeline  \n", style="dim white")
    content.append("━" * 38 + "\n", style="dim cyan")
    content.append(f"\n  🕒  {datetime.now().strftime('%Y-%m-%d   %H:%M:%S')}", style="dim white")
    content.append("          v2.0\n", style="dim cyan")

    console.print(
        Panel(
            Align.center(content),
            border_style="bright_cyan",
            padding=(1, 4),
            width=72,
        )
    )
    console.print()

def section(title, color="cyan"):
    console.print()
    
    # Map old variables to Rich string colors
    c = "cyan"
    if "blue" in color.lower() or color == "": c = "blue"
    if "magenta" in color.lower(): c = "magenta"
    if "yellow" in color.lower(): c = "yellow"
    if "green" in color.lower(): c = "green"
    if "red" in color.lower(): c = "red"
    # Fallback to the argument itself if it's already a valid rich color
    if color in ["cyan", "blue", "magenta", "yellow", "green", "red", "white"]:
        c = color

    console.rule(f"[bold {c}]{title}[/bold {c}]", style=c)
    console.print()

def status_ok(name, elapsed="", out_label=""):
    time_tag  = f" [dim]({elapsed})[/dim]" if elapsed else ""
    console.print(
        f"  [bold green][ OK ][/bold green]  [white]{name}[/white]{time_tag}"
    )
    if out_label:
        console.print(f"         [dim]↳ output:[/dim] [dim cyan]{out_label}[/dim cyan]")

def status_fail(name, reason=""):
    tag = f"  [dim red]{reason}[/dim red]" if reason else ""
    console.print(f"  [bold red][FAIL][/bold red]  [red]{name}[/red]{tag}")

def status_skip(name, reason=""):
    tag = f"  [dim yellow]{reason}[/dim yellow]" if reason else ""
    console.print(f"  [yellow][SKIP][/yellow]  [dim]{name}[/dim]{tag}")

def _get_module_output_label(alias: str) -> str:
    """Return a short, human-readable label for the output file of a module."""
    out = MODULE_OUTPUT_FILES.get(alias)
    if out is None:
        return ""
    out = Path(out)
    # If it's a directory, show the directory
    if out.is_dir():
        try:
            return str(out.relative_to(ROOT))
        except ValueError:
            return str(out)
    # Otherwise show the filename (basename) + relative path
    try:
        rel = str(out.relative_to(ROOT))
    except ValueError:
        rel = str(out)
    return rel


def run_module(alias, display, script: Path, cwd: Path, extra_args=None, timeout=300, interactive=False) -> bool:
    """Run a Python script as a subprocess. Returns True on success."""
    if alias == "hash_scanner":
        timeout = 1800
    if not script.exists():
        status_skip(display, f"script not found: {script.name}")
        return False

    cmd = [PYTHON, str(script)] + (extra_args or [])

    start = time.time()
    try:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"

        if interactive:
            # ── Interactive mode: pass-through stdin/stdout ─────────────────
            console.print(
                Panel(
                    f"[bold yellow]⟳  RUNNING[/bold yellow]  [white]{display}[/white]\n"
                    f"[dim]Script :[/dim] [dim cyan]{script.name}[/dim cyan]\n"
                    f"[dim]Mode   :[/dim] [dim]Interactive (stdin pass-through)[/dim]",
                    border_style="yellow",
                    padding=(0, 2),
                    width=72,
                )
            )
            result = subprocess.run(cmd, cwd=str(cwd), env=env)
            elapsed = time.time() - start
            if result.returncode == 0:
                out_label = _get_module_output_label(alias)
                status_ok(f"{display:<28}", elapsed=f"{elapsed:.1f}s", out_label=out_label)
                return True
            else:
                status_fail(display, f"exit code {result.returncode}")
                return False

        # ── Non-interactive: compact live panel (no scroll flood) ────────────
        _TAIL = 6          # how many output lines to show at once
        _MAX_W = 68        # max chars per displayed line

        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

        output_lines: list[str] = []   # full log (for error reporting)
        tail_lines:   list[str] = []   # last N lines for live display
        deadline = start + timeout

        def _build_live_panel(elapsed_now: float) -> Panel:
            """Build the compact in-place panel shown during execution."""
            body = Text()
            body.append(f"⟳  RUNNING  ", style="bold yellow")
            body.append(f"{display}\n", style="white")
            body.append(f"Script : ", style="dim")
            body.append(f"{script.name}\n", style="dim cyan")
            body.append(f"Elapsed: ", style="dim")
            body.append(f"{elapsed_now:.1f}s", style="dim green")
            body.append(f"   Lines: ", style="dim")
            body.append(f"{len(output_lines)}\n", style="dim")
            if tail_lines:
                body.append("─" * 50 + "\n", style="dim")
                for tl in tail_lines:
                    # truncate long lines so the panel stays compact
                    display_line = tl[:_MAX_W] + ("…" if len(tl) > _MAX_W else "")
                    body.append(f"  {display_line}\n", style="dim white")
            return Panel(body, border_style="yellow", padding=(0, 1), width=72)

        with Live(_build_live_panel(0.0), console=console,
                  refresh_per_second=8, transient=True) as live:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\n\r")
                output_lines.append(line)
                if line.strip():          # skip blank lines in tail
                    tail_lines.append(line)
                    if len(tail_lines) > _TAIL:
                        tail_lines.pop(0)
                elapsed_now = time.time() - start
                live.update(_build_live_panel(elapsed_now))
                if elapsed_now > (deadline - start):
                    proc.kill()
                    status_fail(display, f"timed out after {timeout // 60} min")
                    return False

        proc.wait()
        elapsed = time.time() - start

        if proc.returncode == 0:
            out_label = _get_module_output_label(alias)
            status_ok(f"{display:<28}", elapsed=f"{elapsed:.1f}s", out_label=out_label)
            if alias == "orchestrator":
                for line in output_lines:
                    if any(char in line for char in ["✓", "✗", "──", "⊘", "│", "┌", "└"]):
                        console.print(f"         [dim]{line.strip()}[/dim]")
            return True
        else:
            # On failure show last 20 lines so the analyst has context
            err_tail = "\n".join(output_lines[-20:]) or "No output"
            console.print(Panel(
                err_tail,
                title=f"[bold red]Error — {display}[/bold red]",
                border_style="red",
                width=72,
            ))
            status_fail(display, f"exit code {proc.returncode}")
            return False

    except subprocess.TimeoutExpired:
        status_fail(display, f"timed out after {timeout // 60} min")
        return False
    except Exception as exc:
        status_fail(display, str(exc))
        return False


NOISE_DIRS = {".mypy_cache", "__pycache__", ".git", "node_modules", "volcache"}

# Folder-name prefixes that belong to internal tool infrastructure, not AEGIS evidence
_TOOL_DIR_PREFIXES = ("volatility3",)


def _is_tool_internal(path: Path) -> bool:
    """Return True if any component of *path* is a known internal tool directory."""
    for part in path.parts:
        if part in NOISE_DIRS:
            return True
        if any(part.lower().startswith(pfx) for pfx in _TOOL_DIR_PREFIXES):
            return True
    return False


# Directories inside Evidence Analysis that hold AEGIS-generated output (allow-list)
_EA_OUTPUT_DIRS = {
    "file_analysis",
    "hash analyzer",
    "log Analysis",
    "memory_analysis",
    "network analyzer",
    "persistence_analyzer",
    "process analysis",
    "timeline analysis",
}


def find_cache_files() -> list:
    """
    Walk DE_ROOT for AEGIS-generated JSON evidence files.
    Excludes config files and Volatility3 internal files.
    """
    found = []

    # ── Digital Evidence: collect every JSON under cache/ sub-folders ──────────
    for cache_dir in DE_ROOT.rglob("cache"):
        if cache_dir.is_dir() and not _is_tool_internal(cache_dir):
            for jf in cache_dir.glob("*.json"):
                if "config" not in jf.name.lower():
                    found.append(jf)

    # Also pick up JSONs written directly in known DE sub-folders (e.g. event_logs/)
    for jf in DE_ROOT.rglob("*.json"):
        if not _is_tool_internal(jf) and "cache" not in jf.parts:
            if "config" not in jf.name.lower():
                found.append(jf)

    return list(dict.fromkeys(found))   # deduplicate, preserve order


def _find_local_vol3() -> str:
    """Locate the volatility3 folder inside memory_analysis/ or the project root."""
    mem_dir = EA_ROOT / "memory_analysis"
    
    # 1. Primary check in memory_analysis
    for candidate in ["volatility3-develop", "volatility3"]:
        p = mem_dir / candidate
        if p.is_dir() and (p / "vol.py").exists():
            return str(p)
            
    if mem_dir.exists():
        for entry in mem_dir.iterdir():
            if entry.is_dir() and entry.name.lower().startswith("volatility3") and (entry / "vol.py").exists():
                return str(entry)
                
    # 2. Deep fallback: search in the entire project ROOT for a folder containing vol.py
    try:
        for p in ROOT.rglob("vol.py"):
            if "volatility3" in p.parent.name.lower() or "volatility" in p.parent.name.lower():
                return str(p.parent)
    except Exception:
        pass
        
    return ""


def print_evidence_table(files: list):
    """Print a table of collected evidence files using Rich."""
    if not files:
        console.print("  [yellow]No evidence files found yet.[/yellow]")
        return

    table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE_HEAVY)
    table.add_column("File Name", style="cyan")
    table.add_column("Size", justify="right", style="green")

    total_size = 0
    for f in files:
        try:
            sz = f.stat().st_size
            total_size += sz
            size_str = f"{sz:,} B" if sz < 1024 else f"{sz//1024:,} KB"
        except OSError:
            size_str = "[red]Error[/red]"
            
        rel = str(f.relative_to(ROOT))
        if len(rel) > 60:
            rel = "…" + rel[-59:]
        table.add_row(rel, size_str)

    tot_size_str = f"{total_size:,} B" if total_size < 1024 else f"{total_size//1024:,} KB"
    table.add_row("[bold white]Total Items:[/bold white] " + str(len(files)), f"[bold white]{tot_size_str}[/bold white]")
    
    console.print(table)


def print_results_summary(results: dict):
    """Print final summary using rich."""
    section("Pipeline Execution Summary", "magenta")

    total   = results.get("total_modules", 0)
    passed  = results.get("passed", 0)
    failed  = results.get("failed", 0)
    skipped = results.get("skipped", 0)
    out_count = len(results.get("output_files", []))

    tbl = Table(box=box.ROUNDED, border_style="cyan", width=72,
                show_header=False, padding=(0, 2))
    tbl.add_column("Metric", style="bold white", ratio=3)
    tbl.add_column("Value", justify="right", ratio=1)

    tbl.add_row("Modules Executed", f"[bold white]{total}[/bold white]")
    tbl.add_row("Passed", f"[bold green]{passed}[/bold green]")
    if failed:
        tbl.add_row("Failed", f"[bold red]{failed}[/bold red]")
    if skipped:
        tbl.add_row("Skipped", f"[dim yellow]{skipped}[/dim yellow]")
    tbl.add_section()
    tbl.add_row("Output Files Generated", f"[bold cyan]{out_count}[/bold cyan]")

    console.print(tbl)
# ─── Pipeline phases ──────────────────────────────────────────────────────────

def phase1_collect(module_filter=None) -> dict:
    section("Phase 1 – Data Acquisition (Orchestrator)", "blue")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    # If user passed specific module filters that don't include collection, we might skip
    # (The main loop already handles skipping Phase 1 if not needed).
    
    da_script = ROOT / "Data Acquisition" / "acquisition_orchestrator.py"
    if not da_script.exists():
        status_fail("Data Acquisition Orchestrator", "not found")
        stats["failed"] += 1
        return stats

    extra_args = ["--silent"]
    ok = run_module(
        "orchestrator", "Data Acquisition Pipeline",
        da_script, ROOT / "Data Acquisition",
        extra_args=extra_args, timeout=3600, interactive=False
    )
    if ok:
        stats["passed"] += 1  # Count orchestrator as single pipeline unit
    else:
        stats["failed"] += 1

    return stats


def phase2_gather() -> list:
    section("Phase 2 – Evidence Manifest", "yellow")
    files = find_cache_files()
    console.print(f"  [bold green]Found {len(files)} evidence file(s)[/bold green]")
    print_evidence_table(files)
    return files



def phase3_analyze(module_filter=None) -> dict:
    section("Phase 3 – Evidence Analysis", "green")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    # ── network_analyzer: search Network Connections + System information (Network & identification)
    net_conn_json = None
    for search_dir in [
        DE_ROOT / "Network Connections",
        DE_ROOT / "System information",
    ]:
        if search_dir.exists():
            candidates = [f for f in search_dir.rglob("*.json")
                          if not any(p in NOISE_DIRS for p in f.parts)]
            if candidates:
                best = max(candidates, key=lambda p: p.stat().st_mtime)
                # prefer the Network Connections one over System information
                if net_conn_json is None or search_dir == DE_ROOT / "Network Connections":
                    net_conn_json = best

    for entry in ANALYSIS_MODULES:
        alias, display, script, cwd = entry[0], entry[1], entry[2], entry[3]

        if module_filter and alias not in module_filter:
            continue

        extra = []

        # ── Build extra args per module
        if alias == "process_analysis":
            # Find latest JSON from Running Processes cache
            proc_dir = DE_ROOT / "Running Processes" / "cache"
            proc_file = None
            if proc_dir.exists():
                jsons = sorted(proc_dir.glob("*.json"),
                               key=lambda x: x.stat().st_mtime, reverse=True)
                if jsons:
                    proc_file = jsons[0]
            # Also check directly in Running Processes folder
            if not proc_file:
                proc_dir2 = DE_ROOT / "Running Processes"
                if proc_dir2.exists():
                    jsons = sorted(
                        [f for f in proc_dir2.glob("*.json")
                         if not any(p in NOISE_DIRS for p in f.parts)],
                        key=lambda x: x.stat().st_mtime, reverse=True
                    )
                    if jsons:
                        proc_file = jsons[0]
            if proc_file:
                extra = [
                    "-i", str(proc_file),
                    "-o", str(EA_ROOT / "process analysis" / "analysis_results.json"),
                    "-c", str(EA_ROOT / "process analysis" / "config.json"),
                ]
            else:
                status_skip(display, "no process JSON found in Running Processes")
                stats["skipped"] += 1
                continue

        elif alias == "network_analyzer":
            net_out = str(EA_ROOT / "network analyzer" / "network_analysis_results.json")
            if net_conn_json:
                extra = ["--input", str(net_conn_json), "--output", net_out]
            else:
                status_skip(display, "no input JSON found for network analyzer")
                stats["skipped"] += 1
                continue

        elif alias == "timeline":
            evt_logs_dir = DE_ROOT / "Event_Logs_Syslogs" / "event_logs"
            log_candidates = []
            if evt_logs_dir.exists():
                log_candidates = sorted(evt_logs_dir.glob("*.json"),
                                        key=lambda x: x.name)
            if not log_candidates and (DE_ROOT / "Event_Logs_Syslogs").exists():
                log_candidates = [f for f in (DE_ROOT / "Event_Logs_Syslogs").rglob("*.json")
                                  if not any(p in NOISE_DIRS for p in f.parts)]
            if log_candidates:
                # Pass all event log files as positional arguments
                extra = [str(f) for f in log_candidates]
            else:
                any_log = next(
                    (f for f in DE_ROOT.rglob("*.json") if "log" in f.name.lower()),
                    None
                )
                if any_log:
                    extra = [str(any_log)]
                else:
                    status_skip(display, "no log JSON found for timeline analysis")
                    stats["skipped"] += 1
                    continue

        elif alias == "log_analyzer":
            evt_dir = DE_ROOT / "Event_Logs_Syslogs" / "event_logs"
            log_files_found = []
            if evt_dir.exists():
                log_files_found = sorted(evt_dir.glob("*.json"),
                                         key=lambda x: x.name)
            if log_files_found:
                # Pass ALL event log files — one --file flag per file
                extra = []
                for lf in log_files_found:
                    extra += ["--file", str(lf)]
                extra += ["--output", str(EA_ROOT / "log Analysis" / "incidents.json")]
            else:
                status_skip(display, "no event logs found")
                stats["skipped"] += 1
                continue

        elif alias == "memory_analysis":
            ram_dir = DE_ROOT / "Ram Dump"
            raw_file = None
            if ram_dir.exists():
                # Search inside Forensic_Dump subdirs first
                dumps = sorted(
                    [d for d in ram_dir.iterdir()
                     if d.is_dir() and d.name.startswith("Forensic_Dump")],
                    key=lambda x: x.stat().st_mtime, reverse=True
                )
                for dump in dumps:
                    for ext in ("*.raw", "*.lime", "*.bin"):
                        found = list(dump.glob(ext))
                        if found:
                            raw_file = found[0]
                            break
                    if raw_file:
                        break
                # Also check directly in Ram Dump folder
                if not raw_file:
                    for ext in ("*.raw", "*.lime", "*.bin"):
                        found = list(ram_dir.glob(ext))
                        if found:
                            raw_file = found[0]
                            break
            if raw_file:
                extra = ["--file", str(raw_file)]
                # Pass local Volatility3 path so mem++_analyse.py can use it
                vol3_path = _find_local_vol3()
                if vol3_path:
                    extra += ["--vol-path", vol3_path]
                    console.print(f"  [dim cyan][vol3][/dim cyan]  Using local Volatility3")
                else:
                    console.print(f"  [dim yellow][vol3][/dim yellow]  No local Volatility3 — string-only analysis")
            else:
                status_skip(display, "no memory dump (.raw/.lime/.bin) found")
                stats["skipped"] += 1
                continue

        elif alias == "persistence_analyzer":
            reg_dir = DE_ROOT / "Registry (Windows)" / "cache"
            reg_file = None
            if reg_dir.exists():
                jsons = sorted(reg_dir.glob("*.json"),
                               key=lambda x: x.stat().st_mtime, reverse=True)
                if jsons:
                    reg_file = jsons[0]
            if reg_file:
                extra = ["--json", str(reg_file),
                         "--output", str(EA_ROOT / "persistence_analyzer" / "persistence_analysis.json")]
            else:
                status_skip(display, "no registry JSON found")
                stats["skipped"] += 1
                continue

        elif alias == "hash_analyzer":
            hash_dir = DE_ROOT / "File Hashes"
            hash_file = None
            if hash_dir.exists():
                jsons = sorted(hash_dir.glob("scan_results*.json"),
                               key=lambda x: x.stat().st_mtime, reverse=True)
                if jsons:
                    hash_file = jsons[0]
            if hash_file:
                extra = [
                    "--json", str(hash_file),
                    "--output", str(EA_ROOT / "hash analyzer" / "analysis_results.json"),
                    "--entropy-output", str(EA_ROOT / "hash analyzer" / "entropy_results.json"),
                ]
            else:
                status_skip(display, "no hash scan JSON found")
                stats["skipped"] += 1
                continue

        elif alias == "file_analysis":
            # Pass explicit paths so file_analyzer works regardless of cwd
            inv_file = DE_ROOT / "File System" / "cache" / "file_inventory.json"
            del_file = DE_ROOT / "File System" / "cache" / "deleted_files.json"
            out_file = EA_ROOT / "file_analysis" / "file_analysis_results.json"
            (EA_ROOT / "file_analysis").mkdir(parents=True, exist_ok=True)
            extra = ["--output", str(out_file)]
            if inv_file.exists():
                extra += ["--inventory", str(inv_file)]
            if del_file.exists():
                extra += ["--deleted", str(del_file)]
            if not inv_file.exists() and not del_file.exists():
                status_skip(display, "no file_inventory.json or deleted_files.json found")
                stats["skipped"] += 1
                continue

        module_timeout = 3600 if alias in ["hash_analyzer", "memory_analysis", "timeline", "file_analysis"] else 300
        ok = run_module(alias, display, script, cwd, extra, timeout=module_timeout)
        if ok:
            stats["passed"] += 1
        elif not script.exists():
            stats["skipped"] += 1
        else:
            stats["failed"] += 1

    return stats


# ─── Phase 5 – Correlation Engine ─────────────────────────────────────────────

def phase5_correlate(module_filter=None) -> dict:
    section("Phase 5 – Correlation-Based Threat Classification", "red")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    if module_filter and "correlation" not in module_filter:
        status_skip("Correlation Engine", "not in module filter")
        stats["skipped"] += 1
        return stats

    if not CORR_ENGINE_SCRIPT.exists():
        status_skip("Correlation Engine", f"script not found: {CORR_ENGINE_SCRIPT}")
        stats["skipped"] += 1
        return stats

    event_logs_dir = str(DE_ROOT / "Event_Logs_Syslogs" / "event_logs")
    browser_hist_dir = str(DE_ROOT / "Browser History" / "cache")
    running_proc_dir = str(DE_ROOT / "Running Processes" / "cache" / "process_running.json")
    registry_dir = str(DE_ROOT / "Registry (Windows)" / "cache")
    
    CORR_ENGINE_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    extra = [
        "--logs", event_logs_dir, browser_hist_dir, running_proc_dir, registry_dir,
        "--output", str(CORR_ENGINE_OUTPUT),
    ]
    ok = run_module(
        "correlation", "Correlation Engine",
        CORR_ENGINE_SCRIPT, CORR_ENGINE_CWD,
        extra_args=extra, timeout=600,
    )
    if ok:
        stats["passed"] += 1
    else:
        stats["failed"] += 1
    return stats


# ─── Phase 6 – Incident Detection Engine ──────────────────────────────────────

def phase6_incident_detection(module_filter=None) -> dict:
    section("Phase 6 – Incident Detection Engine", "red")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    if module_filter and "incident_detection" not in module_filter:
        status_skip("Incident Detection Engine", "not in module filter")
        stats["skipped"] += 1
        return stats

    if not IDE_SCRIPT.exists():
        status_skip("Incident Detection Engine", f"script not found: {IDE_SCRIPT}")
        stats["skipped"] += 1
        return stats

    event_logs_dir   = str(DE_ROOT / "Event_Logs_Syslogs" / "event_logs")
    browser_hist_dir = str(DE_ROOT / "Browser History" / "cache")
    running_proc_dir = str(DE_ROOT / "Running Processes" / "cache" / "process_running.json")
    registry_dir     = str(DE_ROOT / "Registry (Windows)" / "cache")

    IDE_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    extra = [
        "--logs", event_logs_dir, browser_hist_dir, running_proc_dir, registry_dir,
        "--output", str(IDE_OUTPUT),
        "--min-score", "40",
    ]
    ok = run_module(
        "incident_detection", "Incident Detection Engine",
        IDE_SCRIPT, IDE_CWD,
        extra_args=extra, timeout=600,
    )
    if ok:
        stats["passed"] += 1
    else:
        stats["failed"] += 1
    return stats


# ─── Phase 7 – Risk Fusion Engine ──────────────────────────────────────────────

def phase7_risk_fusion(module_filter=None) -> dict:
    section("Phase 7 – Risk Fusion Engine", "magenta")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    if module_filter and "risk_fusion" not in module_filter:
        status_skip("Risk Fusion Engine", "not in module filter")
        stats["skipped"] += 1
        return stats

    if not RISK_FUSION_SCRIPT.exists():
        status_skip("Risk Fusion Engine", f"script not found: {RISK_FUSION_SCRIPT}")
        stats["skipped"] += 1
        return stats

    RISK_FUSION_OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    ok = run_module(
        "risk_fusion", "Risk Fusion Engine",
        RISK_FUSION_SCRIPT, DECISION_ENGINE_CWD,
        extra_args=[], timeout=300,
    )
    if ok:
        stats["passed"] += 1
        # ── Auto-open the live dashboard if it was generated ──────────
        dashboard = ROOT / "dashboard" / "attack_graph_live.html"
        if dashboard.exists():
            console.print(f"  [bold green][ OK ][/bold green]  Attack Dashboard → [dim cyan]{dashboard.name}[/dim cyan]")
            webbrowser.open(dashboard.as_uri())
    else:
        stats["failed"] += 1
    return stats


# ─── Phase 8 – Decision Engine (Interactive Action Approval) ──────────────────────

def phase8_decision_engine(module_filter=None) -> dict:
    section("Phase 8 – Decision Engine (Interactive Approval)", "yellow")
    stats = {"passed": 0, "failed": 0, "skipped": 0}

    if module_filter and "decision_engine" not in module_filter:
        status_skip("Decision Engine", "not in module filter")
        stats["skipped"] += 1
        return stats

    if not DECISION_ENGINE_SCRIPT.exists():
        status_skip("Decision Engine", f"script not found: {DECISION_ENGINE_SCRIPT}")
        stats["skipped"] += 1
        return stats

    DECISION_ENGINE_OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    # Use interactive=True so the user can interact via stdin
    ok = run_module(
        "decision_engine", "Decision Engine (Approval)",
        DECISION_ENGINE_SCRIPT, DECISION_ENGINE_CWD,
        extra_args=[], timeout=600, interactive=True,
    )
    if ok:
        stats["passed"] += 1
    else:
        stats["failed"] += 1
    return stats



def display_critical_threats():
    """Parse analysis results and display critical threats using rich."""
    section("Threat Intelligence Summary", "red")

    # ── Collect threat counts from all engines ─────────────────────────────────
    engines = []   # list of (name, critical_count, high_count, details_list)

    # 1. Hash Analyzer
    hash_res = EA_ROOT / "hash analyzer" / "analysis_results.json"
    if hash_res.exists():
        try:
            with open(hash_res, "r", encoding="utf-8") as f:
                data = json.load(f)
            sev = data.get("threats_by_severity", {})
            c, h = len(sev.get("critical", [])), len(sev.get("high", []))
            if c or h:
                engines.append(("Hash Analyzer", c, h, []))
        except Exception:
            pass

    # 2. Network Analyzer
    net_res = EA_ROOT / "network analyzer" / "network_analysis_results.json"
    if net_res.exists():
        try:
            with open(net_res, "r", encoding="utf-8") as f:
                data = json.load(f)
            suspicious = data.get("suspicious_ips", [])
            c = sum(1 for x in suspicious if str(x.get("severity", "")).upper() == "CRITICAL")
            h = sum(1 for x in suspicious if str(x.get("severity", "")).upper() == "HIGH")
            if c or h:
                engines.append(("Network Analyzer", c, h, []))
        except Exception:
            pass

    # 3. Memory Analysis
    mem_summary = EA_ROOT / "memory_analysis" / "mem_report" / "mem_analysis_summary.json"
    if mem_summary.exists():
        try:
            with open(mem_summary, "r", encoding="utf-8") as f:
                data = json.load(f)
            c = len(data.get("critical_indicators", []))
            h = len(data.get("high_indicators", []))
            risk = data.get("risk_level", "LOW")
            score = data.get("total_risk_score", 0)
            label = f"Memory Analysis (risk={risk}, score={score})"
            if c or h or risk in ("HIGH", "CRITICAL"):
                engines.append((label, c, h, []))
        except Exception:
            pass

    # 4. Correlation Engine
    if CORR_ENGINE_OUTPUT.exists():
        try:
            with open(CORR_ENGINE_OUTPUT, "r", encoding="utf-8") as f:
                corr_data = json.load(f)
            threats = corr_data if isinstance(corr_data, list) else corr_data.get("threats", [])
            c = sum(1 for t in threats if str(t.get("severity", "")).upper() == "CRITICAL")
            h = sum(1 for t in threats if str(t.get("severity", "")).upper() == "HIGH")
            details = [t.get("name", t.get("rule_id", "Unknown")) for t in threats
                       if str(t.get("severity", "")).upper() in ("CRITICAL", "HIGH")][:5]
            if c or h:
                engines.append(("Correlation Engine", c, h, details))
        except Exception:
            pass

    # 5. Incident Detection Engine
    if IDE_OUTPUT.exists():
        try:
            with open(IDE_OUTPUT, "r", encoding="utf-8") as f:
                ide_data = json.load(f)
            meta = ide_data.get("report_metadata", {})
            sev_bd = meta.get("severity_breakdown", {})
            c, h = sev_bd.get("CRITICAL", 0), sev_bd.get("HIGH", 0)
            details = [t.get("scenario_name", t.get("source_name", "Unknown"))
                       for t in ide_data.get("threats", [])
                       if str(t.get("severity", "")).upper() in ("CRITICAL", "HIGH")][:5]
            if c or h:
                engines.append(("Incident Detection", c, h, details))
        except Exception:
            pass

    # 6. Decision Engine
    if DECISION_ENGINE_OUTPUT.exists():
        try:
            with open(DECISION_ENGINE_OUTPUT, "r", encoding="utf-8") as f:
                fusion_data = json.load(f)
            decisions = fusion_data.get("decisions", [])
            c = sum(1 for d in decisions if d.get("risk_score", 0) >= 80)
            h = sum(1 for d in decisions if 60 <= d.get("risk_score", 0) < 80)
            if c or h:
                engines.append(("Risk Fusion", c, h, []))
        except Exception:
            pass

    # 7. Advanced AI Engine
    ai_res_path = ROOT / "AI_AEGIS_Final" / "classification_report.json"
    if ai_res_path.exists():
        try:
            with open(ai_res_path, "r", encoding="utf-8") as f:
                ai_data = json.load(f)
            c = sum(1 for res in ai_data if res.get("status") == "success" and res.get("classification") == "malware" and res.get("confidence", 0) >= 0.85)
            h = sum(1 for res in ai_data if res.get("status") == "success" and res.get("classification") == "malware" and 0.60 <= res.get("confidence", 0) < 0.85)
            details = [res.get("malware_type", "Malware") for res in ai_data if res.get("status") == "success" and res.get("classification") == "malware"][:5]
            if c or h:
                engines.append(("Advanced AI Engine", c, h, details))
        except Exception:
            pass

    # ── Render ─────────────────────────────────────────────────────────────────
    if not engines:
        console.print(
            Panel("[bold green]✔  No Critical or High threats detected.[/bold green]",
                  border_style="green", padding=(0, 2), width=72)
        )
        return

    tbl = Table(box=box.ROUNDED, border_style="red", width=72,
                title="[bold red]⚠  Active Threats[/bold red]", title_style="bold red")
    tbl.add_column("Engine", style="white", ratio=4)
    tbl.add_column("Critical", justify="center", style="bold red", ratio=1)
    tbl.add_column("High", justify="center", style="bold yellow", ratio=1)

    total_c = total_h = 0
    for name, c, h, _ in engines:
        tbl.add_row(name, str(c) if c else "—", str(h) if h else "—")
        total_c += c
        total_h += h
    tbl.add_section()
    tbl.add_row("[bold white]TOTAL[/bold white]",
                f"[bold red]{total_c}[/bold red]",
                f"[bold yellow]{total_h}[/bold yellow]")
    console.print(tbl)
    console.print()

def save_critical_threats() -> str:
    """Extract Critical and High threats from all analysers and save to critical_threats.json."""

    threats_data = {
        "generated_at": datetime.now().isoformat(),
        "summary": {"critical": 0, "high": 0},
        "details": {
            "hash_analysis": [],
            "network_analysis": [],
            "memory_analysis": [],
            "correlation_engine": [],
            "incident_detection": [],
            "decision_engine": [],
            "ai_engine": [],
        }
    }

    # 1. Hash Analyzer
    hash_res = EA_ROOT / "hash analyzer" / "analysis_results.json"
    if hash_res.exists():
        try:
            with open(hash_res, "r", encoding="utf-8") as f:
                data = json.load(f)
                sev_threats = data.get("threats_by_severity", {})
                crit_items = sev_threats.get("critical", [])
                high_items = sev_threats.get("high", [])
                threats_data["summary"]["critical"] += len(crit_items)
                threats_data["summary"]["high"] += len(high_items)
                if crit_items or high_items:
                    threats_data["details"]["hash_analysis"] = {
                        "critical": crit_items,
                        "high": high_items
                    }
        except Exception:
            pass

    # 2. Network Analyzer
    net_res = EA_ROOT / "network analyzer" / "network_analysis_results.json"
    if net_res.exists():
        try:
            with open(net_res, "r", encoding="utf-8") as f:
                data = json.load(f)
                suspicious = data.get("suspicious_ips", [])
                crit_items = [x for x in suspicious if str(x.get("severity", "")).upper() == "CRITICAL"]
                high_items = [x for x in suspicious if str(x.get("severity", "")).upper() == "HIGH"]
                threats_data["summary"]["critical"] += len(crit_items)
                threats_data["summary"]["high"] += len(high_items)
                if crit_items or high_items:
                    threats_data["details"]["network_analysis"] = {
                        "critical": crit_items,
                        "high": high_items
                    }
        except Exception:
            pass

    # 3. Memory Analysis (Volatility3 + strings)
    mem_summary_path = EA_ROOT / "memory_analysis" / "mem_report" / "mem_analysis_summary.json"
    if mem_summary_path.exists():
        try:
            with open(mem_summary_path, "r", encoding="utf-8") as f:
                mem_data = json.load(f)
            crit_items = mem_data.get("critical_indicators", [])
            high_items = mem_data.get("high_indicators", [])
            threats_data["summary"]["critical"] += len(crit_items)
            threats_data["summary"]["high"] += len(high_items)
            threats_data["details"]["memory_analysis"] = {
                "risk_level": mem_data.get("risk_level", "LOW"),
                "total_risk_score": mem_data.get("total_risk_score", 0),
                "volatility3_used": mem_data.get("volatility3_used", False),
                "target_os_detected": mem_data.get("target_os_detected", "unknown"),
                "strings_summary": mem_data.get("strings_summary", {}),
                "critical": crit_items,
                "high": high_items,
            }
        except Exception:
            pass

    # 4. Correlation Engine
    if CORR_ENGINE_OUTPUT.exists():
        try:
            with open(CORR_ENGINE_OUTPUT, "r", encoding="utf-8") as f:
                corr_data = json.load(f)
            # corr_data can be a list or dict with "threats" key — guard both
            threats_list = corr_data if isinstance(corr_data, list) else corr_data.get("threats", [])
            crit_items = [x for x in threats_list if str(x.get("severity", "")).upper() == "CRITICAL"]
            high_items = [x for x in threats_list if str(x.get("severity", "")).upper() == "HIGH"]
            threats_data["summary"]["critical"] += len(crit_items)
            threats_data["summary"]["high"] += len(high_items)
            if crit_items or high_items:
                threats_data["details"]["correlation_engine"] = {
                    "critical": crit_items,
                    "high": high_items
                }
        except Exception:
            pass

    # 5. Incident Detection Engine
    if IDE_OUTPUT.exists():
        try:
            with open(IDE_OUTPUT, "r", encoding="utf-8") as f:
                ide_data = json.load(f)
            threats = ide_data.get("threats", [])
            crit_items = [x for x in threats if str(x.get("severity", "")).upper() == "CRITICAL"]
            high_items = [x for x in threats if str(x.get("severity", "")).upper() == "HIGH"]
            threats_data["summary"]["critical"] += len(crit_items)
            threats_data["summary"]["high"] += len(high_items)
            if crit_items or high_items:
                threats_data["details"]["incident_detection"] = {
                    "critical": crit_items,
                    "high": high_items
                }
        except Exception:
            pass

    # 6. Decision Engine (Risk Fusion)
    if DECISION_ENGINE_OUTPUT.exists():
        try:
            with open(DECISION_ENGINE_OUTPUT, "r", encoding="utf-8") as f:
                fusion_data = json.load(f)
            decisions = fusion_data.get("decisions", [])
            # Decisions are considered "critical" if risk_score >= 80, "high" if >= 60
            crit_items = [x for x in decisions if x.get("risk_score", 0) >= 80]
            high_items = [x for x in decisions if 60 <= x.get("risk_score", 0) < 80]
            
            # We don't double count summary stats for fusion (since they represent aggregated risks)
            # but we include them in details.
            if crit_items or high_items:
                threats_data["details"]["decision_engine"] = {
                    "critical": crit_items,
                    "high": high_items,
                    "total_generated": len(decisions)
                }
        except Exception:
            pass

    # 7. Advanced AI Engine
    ai_res_path = ROOT / "AI_AEGIS_Final" / "classification_report.json"
    if ai_res_path.exists():
        try:
            with open(ai_res_path, "r", encoding="utf-8") as f:
                ai_data = json.load(f)
            crit_items = [res for res in ai_data if res.get("status") == "success" and res.get("classification") == "malware" and res.get("confidence", 0) >= 0.85]
            high_items = [res for res in ai_data if res.get("status") == "success" and res.get("classification") == "malware" and 0.60 <= res.get("confidence", 0) < 0.85]
            threats_data["summary"]["critical"] += len(crit_items)
            threats_data["summary"]["high"] += len(high_items)
            if crit_items or high_items:
                threats_data["details"]["ai_engine"] = {
                    "critical": crit_items,
                    "high": high_items
                }
        except Exception:
            pass

    out_path = ROOT / "critical_threats.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(threats_data, f, indent=4, ensure_ascii=False)

    return str(out_path)

def save_final_report(collect_stats: dict, analyze_stats: dict) -> str:
    """Collect all generated JSON output files and save a consolidated aegis_report.json."""

    output_files = find_cache_files()
    report_data = {}

    for jf in output_files:
        try:
            with open(jf, "r", encoding="utf-8") as f:
                report_data[str(jf.relative_to(ROOT))] = json.load(f)
        except Exception as exc:
            report_data[str(jf.relative_to(ROOT))] = {"error": str(exc)}

    report = {
        "aegis_report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "collection_stats": collect_stats,
            "analysis_stats":   analyze_stats,
            "total_output_files": len(output_files),
        },
        "evidence_and_analysis": report_data,
    }

    out_path = ROOT / "aegis_report.json"

    # Archive previous report before overwriting — prevents data loss on re-runs
    archive_dir = ROOT / "reports" / "archive"
    if out_path.exists():
        try:
            archive_dir.mkdir(parents=True, exist_ok=True)
            ts_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
            archive_path = archive_dir / f"aegis_report_{ts_tag}.json"
            out_path.rename(archive_path)
        except Exception:
            pass  # Archive failed — proceed with overwrite anyway

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)

    return str(out_path)


def phase4_summary(collect_stats: dict, analyze_stats: dict, evidence_files: list,
                   corr_stats: dict = None, ide_stats: dict = None, decision_stats: dict = None):
    corr_stats = corr_stats or {}
    ide_stats  = ide_stats or {}
    decision_stats = decision_stats or {}
    total   = (collect_stats.get("passed",0) + collect_stats.get("failed",0) +
               analyze_stats.get("passed",0) + analyze_stats.get("failed",0) +
               corr_stats.get("passed",0) + corr_stats.get("failed",0) +
               ide_stats.get("passed",0) + ide_stats.get("failed",0) +
               decision_stats.get("passed",0) + decision_stats.get("failed",0))
    passed  = (collect_stats.get("passed",0) + analyze_stats.get("passed",0) +
               corr_stats.get("passed",0) + ide_stats.get("passed",0) +
               decision_stats.get("passed",0))
    failed  = (collect_stats.get("failed",0) + analyze_stats.get("failed",0) +
               corr_stats.get("failed",0) + ide_stats.get("failed",0) +
               decision_stats.get("failed",0))
    skipped = (collect_stats.get("skipped",0) + analyze_stats.get("skipped",0) +
               corr_stats.get("skipped",0) + ide_stats.get("skipped",0) +
               decision_stats.get("skipped",0))

    # Gather final output JSON files
    output_files = find_cache_files()

    results = {
        "total_modules": total,
        "passed":  passed,
        "failed":  failed,
        "skipped": skipped,
        "output_files": [str(f) for f in output_files],
    }
    display_critical_threats()
    
    # Save Critical Threats isolated JSON
    try:
        crit_path = save_critical_threats()
        console.print(f"  [bold green][ OK ][/bold green]  Critical threats → [dim cyan]{Path(crit_path).name}[/dim cyan]")
    except Exception as exc:
        console.print(f"  [yellow][WARN][/yellow]  Could not save critical threats: {exc}")

    print_results_summary(results)

    # Save consolidated JSON report
    console.print(f"\n  [dim]Saving consolidated report ...[/dim]")
    try:
        report_path = save_final_report(collect_stats, analyze_stats)
        console.print(f"  [bold green][ OK ][/bold green]  Report saved → [dim cyan]{Path(report_path).name}[/dim cyan]")
    except Exception as exc:
        console.print(f"  [yellow][WARN][/yellow]  Could not save report: {exc}")

    console.print()
    if failed == 0:
        console.print(
            Panel("[bold green]✔  Pipeline finished successfully![/bold green]",
                  border_style="green", padding=(0, 2), width=72)
        )
    else:
        console.print(
            Panel(f"[bold yellow]⚠  Pipeline finished with {failed} failure(s).[/bold yellow]",
                  border_style="yellow", padding=(0, 2), width=72)
        )
    console.print()




# ─── Phase 9 – Dashboard Feed & Launch ─────────────────────────────────────────

def is_port_open(port: int) -> bool:
    """Check if a given local port is already in use."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0

def phase9_dashboard(collect_stats: dict, analyze_stats: dict,
                     corr_stats: dict = None, ide_stats: dict = None,
                     fusion_stats: dict = None, decision_stats: dict = None, port: int = 5000):
    """Feed analysis results into dashboard data files, then launch the server."""
    section("Phase 9 – Dashboard Feed & Launch", "magenta")

    # ── Import and run dashboard feed ──────────────────────────────────────────
    try:
        sys.path.insert(0, str(ROOT))
        from dashboard_feed import feed_dashboard

        console.print("  [dim cyan]Transforming analysis results for dashboard ...[/dim cyan]")
        stats = {
            "collection": collect_stats,
            "analysis": analyze_stats,
            "correlation": corr_stats or {},
            "incident_detection": ide_stats or {},
            "decision_engine": decision_stats or {},
        }
        results = feed_dashboard(stats=stats, verbose=False)
        total = sum(results.values())
        console.print(f"  [bold green][ OK ][/bold green]  Dashboard feed complete: [bold]{total} items[/bold] exported")
    except Exception as exc:
        console.print(f"  [bold red][FAIL][/bold red]  Dashboard feed error: {exc}")
        return

    # ── Launch dashboard server ────────────────────────────────────────────────
    dash_app = ROOT / "dashboard" / "app.py"
    if not dash_app.exists():
        console.print(f"  [yellow][SKIP][/yellow]  Dashboard app not found")
        return

    url = f"http://127.0.0.1:{port}"
    if is_port_open(port):
        console.print(f"  [yellow]Dashboard already running on port {port}[/yellow]")
        console.print(f"  [bold green][ OK ][/bold green]  Opening [bold]{url}[/bold]")
        webbrowser.open(url)
        return
        
    console.print(f"  [dim cyan]Starting dashboard server on port {port} ...[/dim cyan]")
    try:
        proc = subprocess.Popen(
            [PYTHON, str(dash_app)],
            cwd=str(ROOT / "dashboard")
        )
        time.sleep(2)  # Wait for Flask to start

        console.print(
            Panel(
                f"[bold green]✔  Dashboard is live![/bold green]\n\n"
                f"  [bold white]URL   :[/bold white]  [bold cyan]{url}[/bold cyan]\n"
                f"  [bold white]Login :[/bold white]  admin / aegis2024\n"
                f"  [bold white]PID   :[/bold white]  {proc.pid}\n\n"
                f"  [dim]Press Ctrl+C to stop[/dim]",
                border_style="green",
                title="[bold green]🌐  AEGIS Dashboard[/bold green]",
                padding=(1, 3),
                width=72,
            )
        )

        webbrowser.open(url)

        # Keep the CLI alive while the dashboard runs
        proc.wait()
    except KeyboardInterrupt:
        console.print(f"\n  [yellow]Dashboard stopped by user.[/yellow]")
        proc.terminate()
    except Exception as exc:
        console.print(f"  [bold red][FAIL][/bold red]  Could not launch dashboard: {exc}")


# ─── System info collector ──────────────────────────────────────────────────────
def _collect_system_info() -> dict:
    """Gather host machine details for the forensic report."""
    info = {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()} (build {platform.version()})",
        "architecture": platform.machine(),
        "cpu": platform.processor() or "Unknown",
        "username": os.getlogin() if hasattr(os, 'getlogin') else os.environ.get('USERNAME', 'N/A'),
    }
    try:
        import psutil
        info["ram_gb"] = round(psutil.virtual_memory().total / (1024 ** 3), 1)
    except ImportError:
        info["ram_gb"] = "N/A"
    try:
        info["ip_address"] = socket.gethostbyname(socket.gethostname())
    except Exception:
        info["ip_address"] = "N/A"
    return info


def _save_pipeline_metadata(meta: dict):
    """Persist pipeline execution metadata for the PDF report generator."""
    out_path = ROOT / "pipeline_metadata.json"
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, ensure_ascii=False, default=str)
        console.print(f"  [bold green][ OK ][/bold green]  Pipeline metadata saved → [dim cyan]{out_path.name}[/dim cyan]")
    except Exception as exc:
        console.print(f"  [yellow][WARN][/yellow]  Could not save pipeline metadata: {exc}")


# ─── Phase 10 – Advanced Offline AI Engine ─────────────────────────────────────
def phase10_ai() -> dict:
    """Run the Advanced Offline AI Engine."""
    section("Phase 10 – Advanced AI (Deep Offline Analysis)", "cyan")
    stats = {"passed": 0, "failed": 0, "skipped": 0}
    
    ai_main = ROOT / "AI_AEGIS_Final" / "main.py"
    if not ai_main.exists():
        status_skip("Advanced Offline AI Engine", "AI_AEGIS_Final/main.py not found")
        stats["skipped"] += 1
        return stats
        
    # Use the robust run_module for consistent UI, timeout handling, and live streaming
    ok = run_module(
        alias="offline_ai",
        display="Advanced Offline AI Engine",
        script=ai_main,
        cwd=ROOT / "AI_AEGIS_Final",
        timeout=1800,  # 30 minutes limit for deep analysis
        interactive=False
    )
    
    if ok:
        stats["passed"] += 1
    else:
        stats["failed"] += 1
        
    return stats

# ─── Main ─────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aegis_cli.py",
        description=(
            "AEGIS – Digital Forensics Orchestrator\n"
            "Runs Digital Evidence collection then Evidence Analysis."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python aegis_cli.py                     # full pipeline\n"
            "  python aegis_cli.py --collect-only      # collection only\n"
            "  python aegis_cli.py --analyze-only      # analysis only\n"
            "  python aegis_cli.py --module processes  # single module\n"
            "  python aegis_cli.py --list-modules      # list available modules\n"
        ),
    )
    p.add_argument(
        "--collect-only",
        action="store_true",
        help="Run Phase 1 (collection) + Phase 2 (manifest) only",
    )
    p.add_argument(
        "--analyze-only",
        action="store_true",
        help="Run Phase 3 (analysis) + Phase 4 (summary) only",
    )
    p.add_argument(
        "--module",
        metavar="NAME",
        nargs="+",
        help="Run only specific module(s) by alias (see --list-modules)",
    )
    p.add_argument(
        "--list-modules",
        action="store_true",
        help="List all available module aliases and exit",
    )
    p.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Do not launch dashboard after analysis",
    )
    p.add_argument(
        "--dashboard-only",
        action="store_true",
        help="Only launch dashboard using existing data",
    )
    p.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Port for the dashboard server (default: 5000)",
    )
    return p

def list_modules():
    console.print()
    table = Table(show_header=True, header_style="bold cyan", box=box.SIMPLE)
    table.add_column("Type", style="dim")
    table.add_column("Alias", style="bold green")
    table.add_column("Display Name")
    for alias, name, _, _ in COLLECTION_MODULES:
        table.add_row("Collection", alias, name)
    for alias, name, _, _ in ANALYSIS_MODULES:
        table.add_row("Analysis", alias, name)
    table.add_row("Engine", "correlation", "Correlation Engine")
    table.add_row("Engine", "incident_detection", "Incident Detection Engine")
    table.add_row("Engine", "risk_fusion", "Risk Fusion Engine")
    table.add_row("Engine", "decision_engine", "Decision Engine (Interactive)")
    console.print(table)
    console.print()

def main():
    parser = build_parser()
    args   = parser.parse_args()

    banner()
    check_admin_privileges()

    if args.list_modules:
        list_modules()
        sys.exit(0)

    # ── Dashboard-only mode: just feed + launch ───────────────────────────────
    if args.dashboard_only:
        collect_stats  = {"passed": 0, "failed": 0, "skipped": 0}
        analyze_stats  = {"passed": 0, "failed": 0, "skipped": 0}
        decision_stats = {"passed": 0, "failed": 0, "skipped": 0}
        phase9_dashboard(collect_stats, analyze_stats, decision_stats=decision_stats, port=args.port)
        sys.exit(0)

    if args.module:
        # Support comma-separated strings inside list
        flat_modules = []
        for m in args.module:
            flat_modules.extend(m.split(","))
        module_filter = set(m.strip() for m in flat_modules if m.strip())
        
        # When --module is used, we disable all phases by default
        # and only enable those that are in the filter or needed.
        run_collect   = any(m in [x[0] for x in COLLECTION_MODULES] for m in module_filter)
        run_analyze   = any(m in [x[0] for x in ANALYSIS_MODULES] for m in module_filter)
        run_correlate = "correlation" in module_filter
        run_ide       = "incident_detection" in module_filter
        run_fusion    = "risk_fusion" in module_filter
        run_decision  = "decision_engine" in module_filter
        
    else:
        module_filter = None
        run_collect   = not args.analyze_only
        run_analyze   = not args.collect_only
        run_correlate = not args.collect_only
        run_ide       = not args.collect_only
        run_fusion    = not args.collect_only
        run_decision  = not args.collect_only
        run_phase10   = not args.collect_only

    # ── Pipeline timing metadata ────────────────────────────────────────────────
    pipeline_start = datetime.now()
    phase_timings = []

    collect_stats  = {"passed": 0, "failed": 0, "skipped": 0}
    analyze_stats  = {"passed": 0, "failed": 0, "skipped": 0}
    corr_stats     = {"passed": 0, "failed": 0, "skipped": 0}
    ide_stats      = {"passed": 0, "failed": 0, "skipped": 0}
    fusion_stats   = {"passed": 0, "failed": 0, "skipped": 0}
    decision_stats = {"passed": 0, "failed": 0, "skipped": 0}
    evidence_files = []

    if run_collect:
        _ps = datetime.now()
        collect_stats  = phase1_collect(module_filter)
        evidence_files = phase2_gather()
        phase_timings.append({"name": "Phase 1-2: Data Acquisition & Manifest", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": collect_stats})

    if run_analyze:
        _ps = datetime.now()
        analyze_stats  = phase3_analyze(module_filter)
        evidence_files = find_cache_files()          # refresh after analysis
        phase_timings.append({"name": "Phase 3-4: Evidence Analysis", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": analyze_stats})

    if run_correlate:
        _ps = datetime.now()
        corr_stats = phase5_correlate(module_filter)
        phase_timings.append({"name": "Phase 5: Correlation Engine", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": corr_stats})

    if run_ide:
        _ps = datetime.now()
        ide_stats = phase6_incident_detection(module_filter)
        phase_timings.append({"name": "Phase 6: Incident Detection", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": ide_stats})

    if locals().get("run_phase10", False) or (module_filter and "offline_ai" in module_filter):
        _ps = datetime.now()
        phase10_stats = phase10_ai()
        phase_timings.append({"name": "Phase 10: Advanced Offline AI", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": phase10_stats})

    if run_fusion:
        _ps = datetime.now()
        fusion_stats = phase7_risk_fusion(module_filter)
        phase_timings.append({"name": "Phase 7: Risk Fusion Engine", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": fusion_stats})

    if run_decision:
        _ps = datetime.now()
        decision_stats = phase8_decision_engine(module_filter)
        phase_timings.append({"name": "Phase 8: Decision Engine", "start": _ps.isoformat(), "end": datetime.now().isoformat(), "duration_seconds": round((datetime.now() - _ps).total_seconds()), "stats": decision_stats})

    phase4_summary(collect_stats, analyze_stats, evidence_files, corr_stats, ide_stats, decision_stats)

    # ── Save pipeline metadata for PDF report ──────────────────────────────────
    pipeline_end = datetime.now()
    _save_pipeline_metadata({
        "pipeline_start": pipeline_start.isoformat(),
        "pipeline_end": pipeline_end.isoformat(),
        "duration_seconds": round((pipeline_end - pipeline_start).total_seconds()),
        "system_info": _collect_system_info(),
        "phases": phase_timings,
    })

    # ── Phase 9: Dashboard ─────────────────────────────
    if not args.no_dashboard and not args.collect_only:
        phase9_dashboard(collect_stats, analyze_stats, corr_stats, ide_stats, fusion_stats, decision_stats, port=args.port)


if __name__ == "__main__":
    main()

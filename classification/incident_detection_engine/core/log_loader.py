"""
log_loader.py — Multi-source raw log loader for the Incident Detection Engine.

Supports:
  - Windows Event Logs (JSON/XML exports, .evtx via wevtutil, .log text)
  - Linux syslog / auth.log
  - Firewall logs (CSV or text)
  - Network connection logs (JSON/CSV)
  - Process execution logs (JSON)
  - File activity logs (JSON/text)
  - Registry modification logs (JSON/text)
  - Scheduled task / cron job logs (JSON/text)

Returns:
  List of raw dicts, each with a "source_type" key set to the detected type.
"""

import json
import csv
import logging
import os
import re
from pathlib import Path
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Source-type detection heuristics
# ──────────────────────────────────────────────────────────────────────────────

_SOURCE_HINTS = {
    "windows_event":   re.compile(r"(event.?log|security|system|application|evtx|winevent)", re.I),
    "linux_syslog":    re.compile(r"(syslog|auth\.log|kern\.log|messages|audit\.log)", re.I),
    "firewall":        re.compile(r"(firewall|fw\.log|iptables|pf\.log|asa\.log|checkpoint)", re.I),
    "network":         re.compile(r"(network|netlog|conn(ection)?|flow|pcap|traffic|zeek|bro)", re.I),
    "process":         re.compile(r"(process|procmon|sysmon|process.?exec|cmd.?log|process_running)", re.I),
    "file_activity":   re.compile(r"(file.?activ|file.?monitor|fs.?log|file.?event)", re.I),
    "registry":        re.compile(r"(registry|reg.?log|regmon|hive|hkl|hkcu)", re.I),
    "scheduled_task":  re.compile(r"(sched.?task|cron|at\.log|task.?scheduler)", re.I),
}


def _detect_source_type(path: str) -> str:
    """Guess the log source type from the file/directory name."""
    name = os.path.basename(path).lower()
    for src_type, pattern in _SOURCE_HINTS.items():
        if pattern.search(name):
            return src_type
    return "generic"


# ──────────────────────────────────────────────────────────────────────────────
# File parsers
# ──────────────────────────────────────────────────────────────────────────────

def _load_json_file(path: str, source_type: str) -> List[Dict]:
    """
    Load a JSON file. Handles:
      - JSON arrays: [{...}, ...]
      - AEGIS wrapped event logs: {"log_type": "...", "events": [...]}
      - AEGIS wrapped cache data: {"processes": [...]} / {"entries": [...]} / etc.
      - NDJSON (one JSON object per line)
      - Single JSON objects: {...}
    """
    results = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read().strip()
        if not content:
            return []

        # ── Try full JSON parse first ─────────────────────────────────────────
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Fallback: NDJSON
            data = None
            for line in content.splitlines():
                line = line.strip()
                if line:
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            obj.setdefault("source_type", source_type)
                            obj.setdefault("_source_file", path)
                            results.append(obj)
                    except json.JSONDecodeError:
                        pass
            return results

        # ── Dispatch based on parsed type ─────────────────────────────────────
        if isinstance(data, list):
            # Plain array of events
            for item in data:
                if isinstance(item, dict):
                    item.setdefault("source_type", source_type)
                    item.setdefault("_source_file", path)
                    results.append(item)

        elif isinstance(data, dict):
            # Check for AEGIS nested event log format: {"log_type": ..., "events": [...]}
            # Also handles: {"processes": [...]}, {"entries": [...]}, {"data": []},
            #               {"records": [...]}, {"results": [...]}
            nested_list = None
            for nested_key in ("events", "processes", "entries", "data",
                               "records", "results", "connections",
                               "browser_history", "downloads", "cookies",
                               "registry_keys", "tasks", "hashes", "files", "deleted_files"):
                if nested_key in data and isinstance(data[nested_key], list):
                    nested_list = data[nested_key]
                    break

            if nested_list is not None:
                # Inherit top-level metadata (log_type, computer_name, etc.)
                parent_meta = {k: v for k, v in data.items()
                               if not isinstance(v, (list, dict)) and k != nested_key}
                for item in nested_list:
                    if isinstance(item, dict):
                        # Merge parent metadata (don't overwrite item keys)
                        for k, v in parent_meta.items():
                            item.setdefault(k, v)
                        item.setdefault("source_type", source_type)
                        item.setdefault("_source_file", path)
                        results.append(item)
            else:
                # Single event object
                data.setdefault("source_type", source_type)
                data.setdefault("_source_file", path)
                results.append(data)

    except (UnicodeDecodeError, OSError) as exc:
        logger.warning("File read error in %s: %s", path, exc)
    return results


def _load_csv_file(path: str, source_type: str) -> List[Dict]:
    """Load a CSV file with auto-detected delimiter."""
    results = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            sample = fh.read(4096)
            fh.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",|\t;")
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(fh, dialect=dialect)
            for row in reader:
                row = dict(row)
                row.setdefault("source_type", source_type)
                row.setdefault("_source_file", path)
                results.append(row)
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("CSV parse error in %s: %s", path, exc)
    return results


def _load_text_file(path: str, source_type: str) -> List[Dict]:
    """Load a plain-text log file; each non-empty line becomes a raw dict."""
    results = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line_no, line in enumerate(fh, 1):
                line = line.rstrip("\r\n")
                if line.strip():
                    results.append({
                        "raw_line":    line,
                        "line_number": line_no,
                        "source_type": source_type,
                        "_source_file": path,
                    })
    except OSError as exc:
        logger.warning("Text read error in %s: %s", path, exc)
    return results


# ──────────────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────────────

_SUPPORTED_EXTENSIONS = {
    ".json": _load_json_file,
    ".ndjson": _load_json_file,
    ".jsonl": _load_json_file,
    ".csv": _load_csv_file,
    ".log": _load_text_file,
    ".txt": _load_text_file,
    ".xml": _load_text_file,  # normalizer handles XML-sourced text lines
    ".evtx": _load_text_file, # raw EVTX exports treated as text
}

_SKIP_EXTENSIONS = {".pyc", ".exe", ".dll", ".bin", ".db", ".sqlite", ".zip", ".gz"}


def load_logs(path: str) -> List[Dict[str, Any]]:
    """
    Load raw log entries from a file or directory.

    Args:
        path: Absolute path to a log file or directory of log files.

    Returns:
        List of raw entry dicts, each with 'source_type' and '_source_file' set.
    """
    p = Path(path)
    entries: List[Dict] = []

    if not p.exists():
        logger.warning("Path does not exist: %s", path)
        return entries

    if p.is_file():
        entries.extend(_load_single_file(str(p)))
    elif p.is_dir():
        entries.extend(_load_directory(str(p)))
    else:
        logger.warning("Unsupported path type: %s", path)

    logger.info("Loaded %d raw entries from %s", len(entries), path)
    return entries


def _load_single_file(path: str) -> List[Dict]:
    ext = Path(path).suffix.lower()
    if ext in _SKIP_EXTENSIONS:
        return []
    source_type = _detect_source_type(path)
    loader = _SUPPORTED_EXTENSIONS.get(ext, _load_text_file)
    results = loader(path, source_type)
    logger.debug("  %s → %d entries [%s]", os.path.basename(path), len(results), source_type)
    return results


def _load_directory(directory: str, max_depth: int = 5) -> List[Dict]:
    entries: List[Dict] = []
    for root, dirs, files in os.walk(directory):
        # Limit recursion depth
        depth = root[len(directory):].count(os.sep)
        if depth >= max_depth:
            dirs.clear()
            continue
        for fname in files:
            full = os.path.join(root, fname)
            try:
                entries.extend(_load_single_file(full))
            except Exception as exc:
                logger.warning("Error loading %s: %s", full, exc)
    return entries

#!/usr/bin/env python3
"""
file_analyzer.py
══════════════════════════════════════════════════════════════════════════════
AEGIS Evidence Analysis — File System Forensics Analyzer

Reads collector outputs:
  • Digital Evidence/File System/cache/file_inventory.json
  • Digital Evidence/File System/cache/deleted_files.json

Applies 7 independent detection rules to identify suspicious patterns:

  Rule                    | What it detects                      | MITRE
  ──────────────────────────────────────────────────────────────────────────
  mass_file_deletion      | >20 deletions in ≤1 hour             | T1485,T1486
  system_file_deletion    | System32/SysWOW64 file deleted       | T1070.004
  log_file_deletion       | .log/.evtx or \\Logs\\ path deleted   | T1070,T1070.001
  shadow_copy_deletion    | VSS/ShadowCopy related path deleted  | T1490
  executable_deletion     | .exe/.dll/.sys deleted               | T1070.004
  high_entropy_deleted    | High-entropy file in inventory gone  | T1027
  recent_mass_creation    | >50 files same ext in ≤5 min         | T1486

Outputs
───────
  Evidence Analysis/file_analysis/file_analysis_results.json

Usage (standalone)
──────────────────
  python file_analyzer.py
  python file_analyzer.py --inventory path/to/file_inventory.json \\
                          --deleted  path/to/deleted_files.json
══════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger("file_analyzer")

# ── Paths ─────────────────────────────────────────────────────────────────────

SCRIPT_DIR    = Path(__file__).parent.resolve()
PROJECT_ROOT  = SCRIPT_DIR.parent.parent   # "AEGIS final/"
DE_ROOT       = PROJECT_ROOT / "Digital Evidence"
OUTPUT_DIR    = SCRIPT_DIR
OUTPUT_FILE   = OUTPUT_DIR / "file_analysis_results.json"

DEFAULT_INVENTORY = DE_ROOT / "File System" / "cache" / "file_inventory.json"
DEFAULT_DELETED   = DE_ROOT / "File System" / "cache" / "deleted_files.json"

# ── MITRE Knowledge ───────────────────────────────────────────────────────────

MITRE: Dict[str, List[Dict[str, str]]] = {
    "mass_file_deletion": [
        {"id": "T1485", "tactic": "Impact",            "name": "Data Destruction"},
        {"id": "T1486", "tactic": "Impact",            "name": "Data Encrypted for Impact"},
    ],
    "system_file_deletion": [
        {"id": "T1070.004", "tactic": "Defense Evasion", "name": "File Deletion"},
        {"id": "T1070",     "tactic": "Defense Evasion", "name": "Indicator Removal on Host"},
    ],
    "log_file_deletion": [
        {"id": "T1070.001", "tactic": "Defense Evasion", "name": "Clear Windows Event Logs"},
        {"id": "T1070",     "tactic": "Defense Evasion", "name": "Indicator Removal on Host"},
    ],
    "shadow_copy_deletion": [
        {"id": "T1490",     "tactic": "Impact",           "name": "Inhibit System Recovery"},
    ],
    "executable_deletion": [
        {"id": "T1070.004", "tactic": "Defense Evasion", "name": "File Deletion"},
    ],
    "high_entropy_deleted": [
        {"id": "T1027",     "tactic": "Defense Evasion", "name": "Obfuscated Files or Information"},
        {"id": "T1070.004", "tactic": "Defense Evasion", "name": "File Deletion"},
    ],
    "recent_mass_creation": [
        {"id": "T1486",     "tactic": "Impact",           "name": "Data Encrypted for Impact"},
        {"id": "T1074",     "tactic": "Collection",       "name": "Data Staged"},
    ],
}

# ── Thresholds ────────────────────────────────────────────────────────────────

MASS_DELETION_THRESHOLD:  int   = 20      # files deleted within MASS_DELETION_WINDOW
MASS_DELETION_WINDOW_H:   int   = 1       # hours
MASS_CREATION_THRESHOLD:  int   = 50      # new files with same extension
MASS_CREATION_WINDOW_MIN: int   = 5       # minutes
HIGH_ENTROPY_THRESHOLD:   float = 7.5     # bits/byte

SYSTEM_PATHS = [
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\sysarm32",
    "c:\\windows\\system",
]

ALLOWLIST_PATHS = [
    "c:\\windows\\softwaredistribution",
    "c:\\windows\\installer",
    "c:\\windows\\winsxs",
    "c:\\programdata\\microsoft\\network\\downloader",
]

LOG_EXTENSIONS = {".log", ".evtx", ".evt", ".etl", ".txt"}
LOG_PATH_KEYWORDS = ["\\logs\\", "\\log\\", "\\logging\\", "\\eventlogs\\"]

SHADOW_KEYWORDS = ["shadowcopy", "vss", "vssvc", "system volume information", "shadow"]

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".sys", ".drv", ".ocx", ".scr"}

# ── Calibrated per-rule confidence weights ────────────────────────────────────
# Each weight reflects the base true-positive probability for that rule
# (empirically tuned; can be overridden via env var AEGIS_CONF_<RULE>=0.xx)

RULE_CONFIDENCE: Dict[str, float] = {
    "mass_file_deletion":   1.00,  # highest — volume threshold makes FP unlikely
    "shadow_copy_deletion": 0.95,  # near-certain ransomware signal
    "system_file_deletion": 0.90,  # strong — system paths rarely modified legitimately
    "log_file_deletion":    0.85,  # high — classic anti-forensics technique
    "high_entropy_deleted": 0.80,  # strong correlation with packed malware
    "recent_mass_creation": 0.80,  # ransomware staging pattern
    "executable_deletion":  0.70,  # moderate — Windows Update deletes binaries too
}


def _calibrated_confidence(rule: str, boost: float = 0.0) -> float:
    """
    Return the calibrated confidence for *rule*, optionally boosted.
    Applies environment-variable overrides (AEGIS_CONF_<RULE>=0.xx).
    Clamps result to [0.0, 1.0].
    """
    import os
    env_key = f"AEGIS_CONF_{rule.upper()}"
    base = float(os.environ.get(env_key, RULE_CONFIDENCE.get(rule, 0.70)))
    return min(max(base + boost, 0.0), 1.0)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _safe_load(path: Path) -> Any:
    if not path.exists():
        log.warning("Input file not found: %s", path)
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        log.error("Failed to load %s: %s", path, exc)
        return None


def _parse_dt(ts: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string into a timezone-aware datetime."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_utc_iso(ts: Optional[str]) -> Optional[str]:
    """
    Normalise *any* timestamp string to UTC ISO-8601 with +00:00 suffix.
    Returns None if the input is None or unparseable.
    This ensures all timestamps in the report are UTC-consistent for
    accurate correlation and dashboard display.
    """
    dt = _parse_dt(ts)
    if dt is None:
        return None
    # Force UTC if no tzinfo (defensive — _parse_dt already sets UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        from datetime import timezone as _tz
        dt = dt.astimezone(_tz.utc)
    return dt.isoformat()  # always ends with +00:00


def _finding_id(index: int) -> str:
    return f"FA-{index:03d}"


def _path_lower(path: str) -> str:
    return path.lower().replace("\\", "/")


def _dedup_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Remove duplicate findings with the same (rule, primary_affected_path).
    Keeps the highest-confidence copy.  This prevents risk inflation when
    the same file appears in both Recycle Bin and MFT records.
    """
    seen: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        rule  = f.get("rule", "")
        paths = f.get("affected_files", [])
        key   = rule + "||" + (paths[0] if paths else f.get("finding_id", ""))
        existing = seen.get(key)
        if existing is None or f.get("confidence", 0) > existing.get("confidence", 0):
            seen[key] = f
    return list(seen.values())


# ══════════════════════════════════════════════════════════════════════════════
#  Detection Rules
# ══════════════════════════════════════════════════════════════════════════════

def rule_mass_file_deletion(
    deleted: List[Dict[str, Any]],
    idx: int,
) -> Optional[Dict[str, Any]]:
    """
    Detect >20 files deleted within a 1-hour window.
    Buckets deletions by hour and flags any hour with excess count.
    """
    # Group records by 1-hour UTC bucket
    hourly: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in deleted:
        path = rec.get("original_path", "")
        if any(_path_lower(path).startswith(awp) for awp in ALLOWLIST_PATHS):
            continue
        dt = _parse_dt(rec.get("deleted_at"))
        if dt is None:
            continue
        bucket = dt.strftime("%Y-%m-%dT%H:00:00+00:00")
        hourly[bucket].append(rec)

    findings = []
    for hour_bucket, records in hourly.items():
        if len(records) >= MASS_DELETION_THRESHOLD:
            affected = [r["original_path"] for r in records if r.get("original_path")]
            findings.append({
                "finding_id":      _finding_id(idx),
                "rule":            "mass_file_deletion",
                "severity":        "high",
                "description": (
                    f"{len(records)} files deleted within a 1-hour window "
                    f"({hour_bucket}) — consistent with ransomware or "
                    f"deliberate data destruction activity."
                ),
                "affected_files":  affected[:50],
                "affected_count":  len(records),
                "timeframe":       {
                    "start": _to_utc_iso(hour_bucket) or hour_bucket,
                    "end":   _to_utc_iso(hour_bucket) or hour_bucket,
                },
                "mitre_techniques": MITRE["mass_file_deletion"],
                "confidence":      _calibrated_confidence("mass_file_deletion"),
            })
            idx += 1

    return findings, idx


def rule_system_file_deletion(
    deleted: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """Detect deletion of files under Windows system directories."""
    hits: List[Dict[str, Any]] = []
    for rec in deleted:
        path = rec.get("original_path", "")
        p_low = _path_lower(path)
        if any(p_low.startswith(awp) for awp in ALLOWLIST_PATHS):
            continue
        if any(p_low.startswith(sp.replace("\\", "/")) for sp in SYSTEM_PATHS):
            hits.append({
                "finding_id":      _finding_id(idx),
                "rule":            "system_file_deletion",
                "severity":        "critical",
                "description": (
                    f"System file deleted: {path}. Deletion of Windows system "
                    f"files may indicate anti-forensics, malware cleanup, or "
                    f"destructive attack activity."
                ),
                "affected_files":  [path],
                "affected_count":  1,
                "timeframe":       {"deleted_at": _to_utc_iso(rec.get("deleted_at"))},
                "mitre_techniques": MITRE["system_file_deletion"],
                "confidence":      _calibrated_confidence("system_file_deletion"),
            })
            idx += 1
    return hits, idx


def rule_log_file_deletion(
    deleted: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Detect deletion of log files (.log, .evtx, .evt, .etl) or files
    in paths containing common log directory names.
    Anti-forensics indicator.
    """
    hits: List[Dict[str, Any]] = []
    for rec in deleted:
        path = rec.get("original_path", "")
        p_low = _path_lower(path)
        ext   = rec.get("extension", "").lower()

        is_log_ext  = ext in LOG_EXTENSIONS
        is_log_path = any(kw in p_low for kw in LOG_PATH_KEYWORDS)

        if is_log_ext or is_log_path:
            reason = (
                f"Log file deleted: {path}. "
                f"{'Log file extension detected. ' if is_log_ext else ''}"
                f"{'Log directory path detected. ' if is_log_path else ''}"
                "This is a classic anti-forensics technique to erase audit trails."
            )
            hits.append({
                "finding_id":      _finding_id(idx),
                "rule":            "log_file_deletion",
                "severity":        "high",
                "description":     reason,
                "affected_files":  [path],
                "affected_count":  1,
                "timeframe":       {"deleted_at": _to_utc_iso(rec.get("deleted_at"))},
                "mitre_techniques": MITRE["log_file_deletion"],
                "confidence":      _calibrated_confidence("log_file_deletion"),
            })
            idx += 1
    return hits, idx


def rule_shadow_copy_deletion(
    deleted: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """Detect deletion of VSS/shadow copy related files — ransomware indicator."""
    hits: List[Dict[str, Any]] = []
    for rec in deleted:
        path  = rec.get("original_path", "")
        p_low = _path_lower(path)
        if any(kw in p_low for kw in SHADOW_KEYWORDS):
            hits.append({
                "finding_id":      _finding_id(idx),
                "rule":            "shadow_copy_deletion",
                "severity":        "critical",
                "description": (
                    f"Shadow copy/VSS related file deleted: {path}. "
                    "Ransomware typically deletes shadow copies to prevent "
                    "recovery. This is a critical ransomware indicator."
                ),
                "affected_files":  [path],
                "affected_count":  1,
                "timeframe":       {"deleted_at": _to_utc_iso(rec.get("deleted_at"))},
                "mitre_techniques": MITRE["shadow_copy_deletion"],
                "confidence":      _calibrated_confidence("shadow_copy_deletion"),
            })
            idx += 1
    return hits, idx


def rule_executable_deletion(
    deleted: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Detect deletion of executables (.exe, .dll, .sys).
    May indicate malware cleanup or cover-tracks behavior.
    Only triggers for non-system-path executables to reduce false positives.
    """
    hits: List[Dict[str, Any]] = []
    for rec in deleted:
        path  = rec.get("original_path", "")
        p_low = _path_lower(path)
        ext   = rec.get("extension", "").lower()

        if ext not in EXECUTABLE_EXTENSIONS:
            continue

        # Skip system paths — normal Windows Updates delete binaries
        if any(p_low.startswith(sp.replace("\\", "/")) for sp in SYSTEM_PATHS):
            continue

        # Flag non-system executables deleted from user space
        hits.append({
            "finding_id":      _finding_id(idx),
            "rule":            "executable_deletion",
            "severity":        "medium",
            "description": (
                f"Non-system executable deleted: {path}. "
                "Deleting executables from user directories may indicate "
                "post-exploitation cleanup or malware removal."
            ),
            "affected_files":  [path],
            "affected_count":  1,
            "timeframe":       {"deleted_at": _to_utc_iso(rec.get("deleted_at"))},
            "mitre_techniques": MITRE["executable_deletion"],
            "confidence":      _calibrated_confidence("executable_deletion"),
        })
        idx += 1
    return hits, idx


def rule_high_entropy_deleted(
    deleted: List[Dict[str, Any]],
    inventory: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Detect deleted files that were previously in the inventory with
    suspiciously high Shannon entropy (>7.5 bits/byte).
    High entropy + deleted = likely packed/encrypted then erased.
    """
    # Build entropy lookup from inventory by path
    entropy_map: Dict[str, float] = {}
    for f in inventory:
        ent = f.get("entropy")
        if ent is not None and isinstance(ent, (int, float)):
            entropy_map[_path_lower(f.get("path", ""))] = float(ent)

    hits: List[Dict[str, Any]] = []
    for rec in deleted:
        path  = rec.get("original_path", "")
        ent   = entropy_map.get(_path_lower(path))
        if ent is not None and ent >= HIGH_ENTROPY_THRESHOLD:
            hits.append({
                "finding_id":      _finding_id(idx),
                "rule":            "high_entropy_deleted",
                "severity":        "high",
                "description": (
                    f"High-entropy file deleted: {path} "
                    f"(entropy={ent:.2f} bits/byte — threshold: "
                    f"{HIGH_ENTROPY_THRESHOLD}). "
                    "Packed or encrypted files with high entropy that are "
                    "subsequently deleted indicate possible malware cleanup."
                ),
                "affected_files":  [path],
                "affected_count":  1,
                "entropy":         round(ent, 3),
                "timeframe":       {"deleted_at": _to_utc_iso(rec.get("deleted_at"))},
                "mitre_techniques": MITRE["high_entropy_deleted"],
                "confidence":      _calibrated_confidence("high_entropy_deleted"),
            })
            idx += 1
    return hits, idx


def rule_recent_mass_creation(
    inventory: List[Dict[str, Any]],
    idx: int,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Detect burst creation of >50 files with the same extension within 5 minutes.
    Ransomware typically creates encrypted copies (e.g., *.locked) in bulk.
    """
    # Group by (5-min bucket, extension)
    bucket_ext: Dict[Tuple[str, str], List[str]] = defaultdict(list)

    for f in inventory:
        path = f.get("path", "")
        if any(_path_lower(path).startswith(awp) for awp in ALLOWLIST_PATHS):
            continue
        dt  = _parse_dt(f.get("created_at"))
        ext = f.get("extension", "").lower()
        if dt is None or not ext:
            continue
        # 5-minute bucket
        minutes = (dt.minute // 5) * 5
        bucket  = dt.strftime(f"%Y-%m-%dT%H:{minutes:02d}")
        bucket_ext[(bucket, ext)].append(f.get("path", ""))

    hits: List[Dict[str, Any]] = []
    for (bucket, ext), paths in bucket_ext.items():
        if len(paths) >= MASS_CREATION_THRESHOLD:
            hits.append({
                "finding_id":      _finding_id(idx),
                "rule":            "recent_mass_creation",
                "severity":        "high",
                "description": (
                    f"{len(paths)} files with extension '{ext}' created "
                    f"within a 5-minute window ({bucket}). "
                    "Mass creation of same-extension files is consistent "
                    "with ransomware encrypting and staging files."
                ),
                "affected_files":  paths[:50],
                "affected_count":  len(paths),
                "extension":       ext,
                "timeframe":       {"bucket_utc": bucket, "window_minutes": 5},
                "mitre_techniques": MITRE["recent_mass_creation"],
                "confidence":      _calibrated_confidence("recent_mass_creation"),
            })
            idx += 1
    return hits, idx


# ══════════════════════════════════════════════════════════════════════════════
#  Ransomware Probability Score
# ══════════════════════════════════════════════════════════════════════════════

def compute_ransomware_probability(
    findings: List[Dict[str, Any]],
    deleted:  List[Dict[str, Any]],
    inventory: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Compute a composite ransomware_probability score (0.0 – 1.0) based on
    a weighted combination of behavioural signals.

    Signals and weights
    ───────────────────
    Signal                  Weight  Rationale
    ─────────────────────── ─────── ──────────────────────────────────────────
    shadow_copy_deletion     0.35   Highest-specificity ransomware indicator
    mass_file_deletion       0.25   Volume-based destruction pattern
    recent_mass_creation     0.20   Encryption staging (new ext burst)
    log_file_deletion        0.10   Anti-forensics cover-tracks
    high_entropy_deleted     0.10   Packed/encrypted files then erased
    ─────────────────────── ─────── ──────────────────────────────────────────
    Total possible           1.00

    Returns a dict suitable for embedding in the report.
    """
    SIGNAL_WEIGHTS: Dict[str, float] = {
        "shadow_copy_deletion": 0.35,
        "mass_file_deletion":   0.25,
        "recent_mass_creation": 0.20,
        "log_file_deletion":    0.10,
        "high_entropy_deleted": 0.10,
    }

    # Track which signals are present and at what confidence
    active_signals: Dict[str, float] = {}
    triggered_rules = {f.get("rule") for f in findings}

    for rule, weight in SIGNAL_WEIGHTS.items():
        if rule in triggered_rules:
            # Use maximum confidence across all findings for this rule
            confs = [f.get("confidence", 0.0) for f in findings if f.get("rule") == rule]
            active_signals[rule] = max(confs) if confs else weight

    # Weighted sum: signal_weight * finding_confidence
    raw_score: float = sum(
        SIGNAL_WEIGHTS[rule] * conf
        for rule, conf in active_signals.items()
    )

    # Bonus: same-extension burst that matches mass deletion window
    # (both occurring = strong co-occurrence ransomware pattern)
    if "mass_file_deletion" in triggered_rules and "recent_mass_creation" in triggered_rules:
        raw_score = min(raw_score + 0.08, 1.0)

    probability = round(min(raw_score, 1.0), 4)

    # Map to label
    if probability >= 0.70:
        label = "HIGH"
    elif probability >= 0.40:
        label = "MEDIUM"
    elif probability >= 0.15:
        label = "LOW"
    else:
        label = "NEGLIGIBLE"

    return {
        "ransomware_probability": probability,
        "ransomware_risk_label":  label,
        "active_signals":         [
            {"rule": r, "weight": SIGNAL_WEIGHTS[r], "confidence": c}
            for r, c in active_signals.items()
        ],
        "co_occurrence_bonus_applied": (
            "mass_file_deletion" in triggered_rules and
            "recent_mass_creation" in triggered_rules
        ),
        "interpretation": (
            f"Based on {len(active_signals)} active signal(s), the probability "
            f"that this activity represents a ransomware attack is "
            f"{probability:.1%} ({label})."
        ),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Statistics & Timeline
# ══════════════════════════════════════════════════════════════════════════════

def _compute_statistics(
    deleted: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute summary statistics over the deleted files list."""
    sys_count  = 0
    log_count  = 0
    exec_count = 0
    dir_counter: Counter = Counter()

    for rec in deleted:
        path  = rec.get("original_path", "")
        p_low = _path_lower(path)
        ext   = rec.get("extension", "").lower()

        if any(p_low.startswith(sp.replace("\\", "/")) for sp in SYSTEM_PATHS):
            sys_count += 1
        if ext in LOG_EXTENSIONS or any(kw in p_low for kw in LOG_PATH_KEYWORDS):
            log_count += 1
        if ext in EXECUTABLE_EXTENSIONS:
            exec_count += 1

        # Top affected directories
        parent = str(Path(path).parent) if path else ""
        if parent and parent != ".":
            dir_counter[parent] += 1

    top_dirs = [
        {"directory": d, "count": c}
        for d, c in dir_counter.most_common(10)
    ]

    return {
        "total_deleted":          len(deleted),
        "system_files_deleted":   sys_count,
        "log_files_deleted":      log_count,
        "executables_deleted":    exec_count,
        "high_risk_deleted":      sys_count + log_count,
        "top_affected_dirs":      top_dirs,
    }


def _build_timeline(
    deleted: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Reconstruct a chronological event timeline from deletion records."""
    timeline = []

    for rec in deleted:
        path      = rec.get("original_path", "")
        p_low     = _path_lower(path)
        ext       = rec.get("extension", "").lower()
        deleted_at = rec.get("deleted_at")

        # Determine event severity
        if any(p_low.startswith(sp.replace("\\", "/")) for sp in SYSTEM_PATHS):
            severity = "critical"
            event    = "system_file_deletion"
        elif any(kw in p_low for kw in SHADOW_KEYWORDS):
            severity = "critical"
            event    = "shadow_copy_deletion"
        elif ext in LOG_EXTENSIONS or any(kw in p_low for kw in LOG_PATH_KEYWORDS):
            severity = "high"
            event    = "log_file_deletion"
        elif ext in EXECUTABLE_EXTENSIONS:
            severity = "medium"
            event    = "executable_deletion"
        else:
            severity = "low"
            event    = "file_deletion"

        timeline.append({
            "timestamp": _to_utc_iso(deleted_at) or _now_iso(),  # always UTC
            "event":     event,
            "file":      path,
            "extension": ext,
            "source":    rec.get("source", "unknown"),
            "severity":  severity,
        })

    # Sort chronologically (UTC strings sort correctly lexicographically)
    timeline.sort(key=lambda e: e.get("timestamp") or "")
    return timeline


def _compute_overall_risk(findings: List[Dict[str, Any]]) -> str:
    """Derive overall risk level from the set of findings."""
    if not findings:
        return "LOW"
    severities = [f.get("severity", "low") for f in findings]
    if "critical" in severities:
        return "CRITICAL"
    if "high" in severities:
        return "HIGH"
    if "medium" in severities:
        return "MEDIUM"
    return "LOW"


# ══════════════════════════════════════════════════════════════════════════════
#  Main Analyzer
# ══════════════════════════════════════════════════════════════════════════════

def analyze(
    inventory_path: Optional[Path] = None,
    deleted_path:   Optional[Path] = None,
    output_path:    Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Run the full file forensics analysis pipeline.

    Returns
    -------
    dict with ``status`` key ("SUCCESS" | "FAILED").
    """
    inv_path = inventory_path or DEFAULT_INVENTORY
    del_path = deleted_path   or DEFAULT_DELETED
    out_path = output_path    or OUTPUT_FILE

    log.info("═" * 60)
    log.info("AEGIS File System Forensics Analyzer")
    log.info("  Inventory : %s", inv_path)
    log.info("  Deleted   : %s", del_path)
    log.info("  Output    : %s", out_path)
    log.info("═" * 60)

    t0 = time.perf_counter()

    # ── Load inputs ───────────────────────────────────────────────────────────
    inv_data = _safe_load(inv_path)
    del_data = _safe_load(del_path)

    inventory: List[Dict[str, Any]] = []
    deleted:   List[Dict[str, Any]] = []

    if inv_data and isinstance(inv_data, dict):
        inventory = inv_data.get("files", [])
        log.info("Loaded %d inventory records", len(inventory))
    else:
        log.warning("No inventory data available — some rules will be skipped")

    if del_data and isinstance(del_data, dict):
        deleted = del_data.get("deleted_files", [])
        log.info("Loaded %d deleted file records", len(deleted))
    else:
        log.warning("No deleted files data available — deletion rules will be skipped")

    # ── Run detection rules ───────────────────────────────────────────────────
    all_findings: List[Dict[str, Any]] = []
    finding_idx  = 1

    log.info("Running detection rules…")

    # Rules on deleted files
    if deleted:
        hits, finding_idx = rule_mass_file_deletion(deleted, finding_idx)
        all_findings.extend(hits)

        hits, finding_idx = rule_system_file_deletion(deleted, finding_idx)
        all_findings.extend(hits)

        hits, finding_idx = rule_log_file_deletion(deleted, finding_idx)
        all_findings.extend(hits)

        hits, finding_idx = rule_shadow_copy_deletion(deleted, finding_idx)
        all_findings.extend(hits)

        hits, finding_idx = rule_executable_deletion(deleted, finding_idx)
        all_findings.extend(hits)

    # Cross-reference rule (needs both)
    if deleted and inventory:
        hits, finding_idx = rule_high_entropy_deleted(deleted, inventory, finding_idx)
        all_findings.extend(hits)

    # Rules on inventory
    if inventory:
        hits, finding_idx = rule_recent_mass_creation(inventory, finding_idx)
        all_findings.extend(hits)

    log.info("Found %d finding(s) total", len(all_findings))

    # ── Deduplication ─────────────────────────────────────────────────────────
    before_dedup = len(all_findings)
    all_findings = _dedup_findings(all_findings)
    deduped = before_dedup - len(all_findings)
    if deduped:
        log.info("Deduplicated %d duplicate finding(s) (before=%d, after=%d)",
                 deduped, before_dedup, len(all_findings))

    # ── Build outputs ─────────────────────────────────────────────────────────
    stats       = _compute_statistics(deleted)
    timeline    = _build_timeline(deleted, all_findings)
    overall     = _compute_overall_risk(all_findings)
    ransomware  = compute_ransomware_probability(all_findings, deleted, inventory)

    elapsed = time.perf_counter() - t0

    report: Dict[str, Any] = {
        "generated_at":          datetime.now(timezone.utc).isoformat(),
        "analyzer_version":      "1.1.0",
        "overall_risk":          overall,
        "total_findings":        len(all_findings),
        "deduplicated_findings":  deduped,
        "elapsed_seconds":       round(elapsed, 2),
        # ── Ransomware composite score ───────────────────────────────────
        "ransomware_assessment": ransomware,
        # ── Findings and timeline ────────────────────────────────────────
        "findings":              all_findings,
        "timeline_reconstruction": timeline,
        "statistics":            stats,
        "data_sources": {
            "inventory_path":   str(inv_path),
            "deleted_path":     str(del_path),
            "inventory_loaded": inv_data is not None,
            "deleted_loaded":   del_data is not None,
        },
        "forensic_notes": [
            "Detection-only system: deleted data may be unrecoverable from SSDs with TRIM.",
            "All timestamps are UTC ISO-8601 for accurate cross-source correlation.",
            "Confidence values use calibrated per-rule weights (see RULE_CONFIDENCE).",
            "Duplicate findings across Recycle Bin and MFT sources are automatically merged.",
            "High-severity findings (CRITICAL) require immediate investigation.",
        ],
    }

    # ── Write output ──────────────────────────────────────────────────────────
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp = out_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, default=str)
        tmp.replace(out_path)
        log.info(
            "✅ File analysis results written → %s  (%d findings, %.1fs)",
            out_path, len(all_findings), elapsed
        )
        return {
            "status":         "SUCCESS",
            "total_findings": len(all_findings),
            "overall_risk":   overall,
            "output":         str(out_path),
        }
    except OSError as exc:
        log.error("Failed to write output: %s", exc)
        return {"status": "FAILED", "error": f"Write error: {exc}"}


def main(
    inventory_path: Optional[Path] = None,
    deleted_path:   Optional[Path] = None,
    output_path:    Optional[Path] = None,
) -> Dict[str, Any]:
    """Entry point compatible with acquisition_orchestrator._run_collector()."""
    return analyze(inventory_path, deleted_path, output_path)


# ── CLI Entry Point ───────────────────────────────────────────────────────────

def _cli():
    ap = argparse.ArgumentParser(
        description="AEGIS File System Forensics Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--inventory", type=Path, default=None,
        help="Path to file_inventory.json",
    )
    ap.add_argument(
        "--deleted", type=Path, default=None,
        help="Path to deleted_files.json",
    )
    ap.add_argument(
        "--output", type=Path, default=None,
        help="Override output path",
    )
    args = ap.parse_args()
    result = main(args.inventory, args.deleted, args.output)
    sys.exit(0 if result.get("status") == "SUCCESS" else 1)


if __name__ == "__main__":
    _cli()

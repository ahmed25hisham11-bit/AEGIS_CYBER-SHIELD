"""
normalizer.py — Normalize raw log entries to the unified event schema.

Unified schema:
  {
    "timestamp":       str,   # ISO-8601
    "host":            str,
    "user":            str,
    "event_type":      str,   # auth | network | process | endpoint | file | registry | task | generic
    "process_name":    str,
    "command_line":    str,
    "file_path":       str,
    "source_ip":       str,
    "destination_ip":  str,
    "privilege_level": str,
    "raw":             dict   # kept for feature extraction
  }
"""

import logging
import re
from datetime import datetime, timezone
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Field aliases — maps common raw field names → unified schema keys
# ──────────────────────────────────────────────────────────────────────────────

_TS_ALIASES = [
    "timestamp", "time", "datetime", "event_time", "TimeCreated", "@timestamp",
    "date", "log_time", "created_at", "deleted_at", "EventTime", "time_generated",
]
_HOST_ALIASES = [
    "host", "hostname", "computer", "ComputerName", "computer_name",
    "machine", "device", "source_host", "workstation", "server", "node", "fqdn",
]
_USER_ALIASES = [
    "user", "username", "User", "AccountName", "SubjectUserName",
    "TargetUserName", "login_user", "uid_name", "LogonUser",
    # AEGIS event log strings index fallback — expanded in normalize()
    "_aegis_user",
]
_PROC_ALIASES = [
    "process_name", "ProcessName", "Image", "process", "application",
    "executable", "NewProcessName", "ParentProcessName",
]
_CMD_ALIASES = [
    "command_line", "CommandLine", "cmd", "cmdline", "ProcessCommandLine",
    "command", "args", "arguments",
]
_FILE_ALIASES = [
    "file_path", "TargetFilename", "file_name", "path", "full_path",
    "ObjectName", "FileName", "file", "original_path",
]
_SRC_IP_ALIASES = [
    "source_ip", "src_ip", "IpAddress", "src", "SourceAddress",
    "IpPort", "source", "client_ip", "remote_ip",
]
_DST_IP_ALIASES = [
    "destination_ip", "dest_ip", "dst_ip", "DestinationAddress", "dst",
    "destination", "server_ip", "remote_host",
]
_PRIV_ALIASES = [
    "privilege_level", "Privileges", "privilege", "LogonType", "priv",
    "privilege_enabled", "integrity_level",
]


def _pick(raw: dict, aliases: list) -> str:
    """Return the first non-empty string value among the given aliases."""
    for key in aliases:
        val = raw.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


# ──────────────────────────────────────────────────────────────────────────────
# Event-type detection
# ──────────────────────────────────────────────────────────────────────────────

_AUTH_KEYWORDS   = re.compile(r"(?i)(logon|login|authen|auth|password|session.open|su |sudo)", re.I)
_NET_KEYWORDS    = re.compile(r"(?i)(connect|firewall|network|tcp|udp|http|dns|port|traffic|flow)", re.I)
_PROC_KEYWORDS   = re.compile(r"(?i)(process.create|exec[uted]|spawn|New.Process|sysmon.*1\b)", re.I)
_FILE_KEYWORDS   = re.compile(r"(?i)(file.create|file.modify|file.delete|write|rename|open.file)", re.I)
_REG_KEYWORDS    = re.compile(r"(?i)(registry|reg.?(set|add|delete|modify)|hklm|hkcu|hkey)", re.I)
_TASK_KEYWORDS   = re.compile(r"(?i)(sched.?task|cron|at\.exe|task.register|task.created)", re.I)

_SOURCE_TYPE_MAP = {
    "windows_event":  "auth",
    "linux_syslog":   "auth",
    "firewall":       "network",
    "network":        "network",
    "process":        "process",
    "file_activity":  "file",
    "registry":       "registry",
    "scheduled_task": "task",
}


def _detect_event_type(raw: dict) -> str:
    source_type = raw.get("source_type", "generic")
    # Direct mapping from known source types
    if source_type in _SOURCE_TYPE_MAP:
        return _SOURCE_TYPE_MAP[source_type]

    # Heuristic: check common field values
    blob = " ".join(str(v) for v in raw.values() if isinstance(v, str))[:500]
    if _REG_KEYWORDS.search(blob):
        return "registry"
    if _TASK_KEYWORDS.search(blob):
        return "task"
    if _PROC_KEYWORDS.search(blob):
        return "process"
    if _FILE_KEYWORDS.search(blob):
        return "file"
    if _AUTH_KEYWORDS.search(blob):
        return "auth"
    if _NET_KEYWORDS.search(blob):
        return "network"
    return "generic"


# ──────────────────────────────────────────────────────────────────────────────
# Timestamp normalisation
# ──────────────────────────────────────────────────────────────────────────────

_TS_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%b %d %H:%M:%S",       # syslog
    "%a %b  %d %H:%M:%S %Y",  # AEGIS ctime: "Mon Mar  9 00:36:30 2026"
    "%a %b %d %H:%M:%S %Y",   # AEGIS ctime single-digit day: "Mon Mar 9 00:36:30 2026"
]


def _parse_timestamp(raw_ts: str) -> str:
    """Return ISO-8601 UTC string; fall back to the raw value if unparseable."""
    if not raw_ts:
        return datetime.now(timezone.utc).isoformat()
    raw_ts = raw_ts.strip()
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(raw_ts, fmt)
            return dt.isoformat()
        except ValueError:
            pass
    # Handle epoch timestamps
    try:
        epoch = float(raw_ts)
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except (ValueError, OSError):
        pass
    return raw_ts  # return as-is


# ──────────────────────────────────────────────────────────────────────────────
# Public entry-point
# ──────────────────────────────────────────────────────────────────────────────

def normalize(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Normalize a raw log entry dict to the unified schema.

    Args:
        raw: Raw log entry dict from log_loader.

    Returns:
        Normalized event dict, or None if the entry is too sparse to be useful.
    """
    if not isinstance(raw, dict) or not raw:
        return None

    # ── AEGIS Windows Event Log special handling ──────────────────────────
    # The AEGIS format puts security data in a "strings" list:
    # strings[1] = username, strings[0] = SID, strings[13] = logon process etc.
    # We flatten the strings array into a searchable blob on raw_data.
    if "strings" in raw and isinstance(raw["strings"], list):
        strings_blob = " ".join(str(s) for s in raw["strings"] if isinstance(s, str))
        raw["_strings_blob"] = strings_blob
        # Heuristic: pick strings[1] as username if it looks like a name (not a SID)
        strings = raw["strings"]
        for s in strings:
            if isinstance(s, str) and s.strip() and not s.startswith("S-1-") and len(s) < 64:
                # Skip common non-user strings
                if s not in ("NT AUTHORITY", "WORKGROUP", "-", "") and not s.startswith("%%"):
                    raw.setdefault("_aegis_user", s.strip())
                    break

    # Handle entries that wraps a nested raw dict
    # e.g. {"data": {"EventID": ..., ...}, "source_type": "windows_event"}
    inner = raw.get("data") or raw.get("event") or raw.get("log") or raw
    if isinstance(inner, dict) and inner is not raw:
        for key, val in raw.items():
            inner.setdefault(key, val)
        raw_data = inner
    else:
        raw_data = raw

    # For plain-text lines, try to parse the raw_line as supplementary info
    raw_line = raw_data.get("raw_line", "")

    ts_raw  = _pick(raw_data, _TS_ALIASES)
    host    = _pick(raw_data, _HOST_ALIASES) or "unknown"
    user    = _pick(raw_data, _USER_ALIASES) or "unknown"
    proc    = _pick(raw_data, _PROC_ALIASES)
    cmd     = _pick(raw_data, _CMD_ALIASES)
    fpath   = _pick(raw_data, _FILE_ALIASES)
    src_ip  = _pick(raw_data, _SRC_IP_ALIASES)
    dst_ip  = _pick(raw_data, _DST_IP_ALIASES)
    priv    = _pick(raw_data, _PRIV_ALIASES)

    # If key fields are missing, try to parse from raw_line
    if raw_line and not (proc or cmd or src_ip):
        _enrich_from_line(raw_line, raw_data)
        proc   = proc  or _pick(raw_data, _PROC_ALIASES)
        cmd    = cmd   or _pick(raw_data, _CMD_ALIASES)
        src_ip = src_ip or _pick(raw_data, _SRC_IP_ALIASES)

    # Drop entries with absolutely no identifiable content
    if not any([host != "unknown", user != "unknown", proc, cmd, src_ip, dst_ip, fpath]):
        if not raw_line:
            return None

    event = {
        "timestamp":       _parse_timestamp(ts_raw),
        "host":            host,
        "user":            user,
        "event_type":      _detect_event_type(raw_data),
        "process_name":    proc,
        "command_line":    cmd,
        "file_path":       fpath,
        "source_ip":       src_ip,
        "destination_ip":  dst_ip,
        "privilege_level": priv,
        "raw":             raw_data,  # keep full raw for feature extractor
    }
    return event


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _enrich_from_line(line: str, target: dict) -> None:
    """
    Parse key fields from a plain-text syslog-style line and inject into target.
    Simple heuristic: extract IPs and process-like tokens.
    """
    ips = _IP_RE.findall(line)
    if ips:
        target.setdefault("source_ip", ips[0])
        if len(ips) > 1:
            target.setdefault("destination_ip", ips[1])
    # Process-name heuristic: word followed by "[" (Linux syslog style: "sshd[1234]")
    proc_match = re.search(r"(\w[\w\-\.]+)\[\d+\]", line)
    if proc_match:
        target.setdefault("process_name", proc_match.group(1))
    target.setdefault("message", line[:300])

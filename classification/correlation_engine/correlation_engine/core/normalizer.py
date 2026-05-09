"""
normalizer.py — Auto-detect log type and normalize to unified schema.

Unified schema fields:
    timestamp       str   ISO-8601
    host            str   source hostname/IP
    user            str   acting account (or "unknown")
    event_type      str   coarse category (auth, network, process, endpoint, generic)
    action          str   specific action verb
    source_ip       str
    dest_ip         str
    source_port     int
    dest_port       int
    protocol        str
    process_name    str
    bytes_sent      int
    message         str   original free-text summary
    raw             dict  original record
"""

import logging
import re
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Log-type detection heuristics (evaluated in order → first match wins)
# ──────────────────────────────────────────────────────────────────────────────

_TYPE_PATTERNS = [
    # (log_type, set of keys that MUST be present for structured logs)
    ("auth",     {"event_type", "user", "status"}),
    ("auth",     {"EventID", "EventType"}),          # Windows event log style
    ("network",  {"src_ip", "dst_ip"}),
    ("network",  {"source_ip", "dest_ip"}),
    ("network",  {"src", "dst", "proto"}),
    ("process",  {"process_name", "pid"}),
    ("process",  {"process", "command_line"}),
    ("endpoint", {"file_path", "hash"}),
    ("endpoint", {"registry_key",}),
    # Registry analysis pattern
    ("endpoint", {"full_path", "description", "last_modified"}),
    ("browser",  {"url", "title", "browser"}),
    ("browser",  {"urltitle", "url"}),
    ("browser",  {"downloadurl", "targetpath"}),
    ("browser",  {"host_key", "name", "value"}),
    ("browser",  {"hostkey", "name", "value"}),
    # Running processes pattern
    ("process",  {"executable_path", "cpu_percent"}),
]

# Syslog timestamp patterns
_SYSLOG_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>\S+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)"
)

_ISO_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)


# ──────────────────────────────────────────────────────────────────────────────
# Public entry-point
# ──────────────────────────────────────────────────────────────────────────────

def normalize(raw: dict) -> Optional[dict]:
    """
    Detect log type and return a unified normalised event dict.

    Args:
        raw: A single raw log entry from log_loader.

    Returns:
        Normalised event dict, or None if the entry cannot be parsed.
    """
    fmt = raw.get("_format", "json")

    if fmt == "text":
        return _normalize_text(raw)

    log_type = _detect_type(raw)
    return _normalize_structured(raw, log_type)


# ──────────────────────────────────────────────────────────────────────────────
# Type detection
# ──────────────────────────────────────────────────────────────────────────────

def _detect_type(raw: dict) -> str:
    """Return coarse log type from known field signatures."""
    raw_lower_keys = {k.lower() for k in raw}

    for log_type, required_keys in _TYPE_PATTERNS:
        required_lower = {k.lower() for k in required_keys}
        if required_lower.issubset(raw_lower_keys):
            return log_type

    # Fallback: check common field names
    msg = str(raw.get("message", "") or raw.get("msg", "")).lower()
    if any(w in msg for w in ("login", "logon", "authentication", "password", "ssh", "sudo")):
        return "auth"
    if any(w in msg for w in ("connect", "tcp", "udp", "http", "dns", "port")):
        return "network"
    if any(w in msg for w in ("process", "exec", "spawn", "cmd", "powershell")):
        return "process"

    return "generic"


# ──────────────────────────────────────────────────────────────────────────────
# Structured log normalization
# ──────────────────────────────────────────────────────────────────────────────

def _normalize_structured(raw: dict, log_type: str) -> dict:
    """Build unified event from a structured (JSON) log entry."""
    # Case-insensitive key access helper
    ci = {k.lower(): v for k, v in raw.items()}

    return {
        "timestamp":     _extract_timestamp(ci),
        "host":          _first(ci, ["host", "hostname", "computer", "device", "source_host"], "unknown"),
        "user":          _first(ci, ["user", "username", "account", "userid", "subject_user", "owner"], "unknown"),
        "event_type":    log_type,
        "action":        _first(ci, ["action", "event_type", "eventtype", "eventid", "status", "message"], "unknown"),
        "source_ip":     _first(ci, ["src_ip", "source_ip", "src", "client_ip", "remote_ip"], ""),
        "dest_ip":       _first(ci, ["dst_ip", "dest_ip", "dst", "server_ip", "destination_ip"], ""),
        "source_port":   _int_or(ci.get("src_port") or ci.get("source_port"), 0),
        "dest_port":     _int_or(ci.get("dst_port") or ci.get("dest_port") or ci.get("port"), 0),
        "protocol":      str(_first(ci, ["proto", "protocol"], "")).upper(),
        "process_name":  _first(ci, ["process_name", "process", "program", "proc_name"], ""),
        "executable_path": _first(ci, ["executable_path", "file_path", "imagepath", "original_path", "path"], ""),
        "command_line":  _first(ci, ["command_line", "cmdline"], ""),
        "registry_key":  _first(ci, ["full_path", "registry_key", "key"], ""),
        "bytes_sent":    _int_or(ci.get("bytes_sent") or ci.get("bytes") or ci.get("size"), 0),
        "message":       str(_first(ci, ["message", "msg", "description", "details"], "")),
        "url":           _first(ci, ["url", "downloadurl", "host_key", "hostkey", "hostname"], ""),
        "title":         _first(ci, ["title", "urltitle", "targetpath", "name"], ""),
        "browser":       _first(ci, ["browser", "sourcefile"], ""),
        "raw":           raw,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Plain-text / syslog normalization
# ──────────────────────────────────────────────────────────────────────────────

def _normalize_text(raw: dict) -> dict:
    """Best-effort normalization of a free-text log line."""
    line = raw.get("message", raw.get("_raw_line", ""))

    # Try syslog format first
    m = _SYSLOG_RE.match(line)
    if m:
        host = m.group("host")
        proc = m.group("proc")
        msg  = m.group("msg")
        ts   = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"))
    else:
        host = "unknown"
        proc = ""
        msg  = line
        ts   = _extract_iso_from_line(line)

    log_type = _detect_type({"message": msg})

    return {
        "timestamp":    ts,
        "host":         host,
        "user":         _extract_user_from_text(msg),
        "event_type":   log_type,
        "action":       proc or "syslog",
        "source_ip":    _extract_ip_from_text(msg, position="first"),
        "dest_ip":      _extract_ip_from_text(msg, position="second"),
        "source_port":  0,
        "dest_port":    _extract_port_from_text(msg),
        "protocol":     "",
        "process_name": proc,
        "bytes_sent":   _extract_bytes_from_text(msg),
        "message":      msg,
        "raw":          raw,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _first(ci: dict, keys: list, default=""):
    """Return the first non-empty value found among lowercased keys."""
    for k in keys:
        v = ci.get(k.lower())
        if v is not None and str(v).strip():
            return str(v).strip()
    return default


def _int_or(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _extract_timestamp(ci: dict) -> str:
    """Try various timestamp field names, normalise to ISO-8601."""
    for k in ["timestamp", "time", "@timestamp", "datetime", "date", "event_time", "created", "created_at", "deleted_at", "last_visit", "visittime", "lastvisitedtime", "starttime", "creation_utc", "last_access_utc", "start_time", "last_modified"]:
        v = ci.get(k)
        if v:
            return _normalise_ts(str(v))
    return datetime.now(timezone.utc).isoformat()


def _normalise_ts(raw_ts: str) -> str:
    """Attempt to parse and re-format a timestamp string."""
    fmts = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%b/%Y:%H:%M:%S %z",           # Apache CLF
    ]
    # Already valid ISO — return as-is
    if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", raw_ts):
        return raw_ts
    for fmt in fmts:
        try:
            dt = datetime.strptime(raw_ts, fmt)
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return raw_ts                          # return as-is if parsing fails


def _parse_syslog_ts(month: str, day: str, time_str: str) -> str:
    """Convert syslog date components to ISO-8601 using current year."""
    year = datetime.now().year
    try:
        dt = datetime.strptime(f"{year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def _extract_iso_from_line(line: str) -> str:
    m = _ISO_RE.search(line)
    if m:
        return _normalise_ts(m.group("ts"))
    return datetime.now(timezone.utc).isoformat()


_IP_RE   = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_PORT_RE = re.compile(r"\bport[: ]+(\d+)\b", re.I)
_BYTES_RE = re.compile(r"\b(\d+)\s*bytes?\b", re.I)
_USER_RE  = re.compile(r"\b(?:user|username|account)[= ]+(\S+)", re.I)


def _extract_ip_from_text(msg: str, position: str = "first") -> str:
    ips = _IP_RE.findall(msg)
    if position == "first":
        return ips[0] if ips else ""
    return ips[1] if len(ips) > 1 else ""


def _extract_port_from_text(msg: str) -> int:
    m = _PORT_RE.search(msg)
    return int(m.group(1)) if m else 0


def _extract_bytes_from_text(msg: str) -> int:
    m = _BYTES_RE.search(msg)
    return int(m.group(1)) if m else 0


def _extract_user_from_text(msg: str) -> str:
    m = _USER_RE.search(msg)
    if m:
        return m.group(1).strip("'\"")
    # Try "for <user>" pattern common in syslog auth messages
    m2 = re.search(r"\bfor\s+(\S+)", msg, re.I)
    if m2 and not m2.group(1).lower().startswith("invalid"):
        return m2.group(1)
    return "unknown"

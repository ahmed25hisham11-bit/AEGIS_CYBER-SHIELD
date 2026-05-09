"""
feature_extractor.py — Extract behavioral features from normalized events.

Each feature is a dict:
    {
        "indicator_type": str,   # maps to a weight key in scoring.json
        "host":           str,
        "user":           str,
        "source_ip":      str,
        "dest_ip":        str,
        "timestamp":      str,
        "metadata":       dict   # extra context for the threat report
    }
"""

import logging
import re
import sys
from pathlib import Path
from typing import List, Optional

_ENGINE_CORE_DIR = Path(__file__).resolve().parent
_CLASSIFICATION_DIR = _ENGINE_CORE_DIR.parents[2]
if str(_CLASSIFICATION_DIR) not in sys.path:
    sys.path.insert(0, str(_CLASSIFICATION_DIR))

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Thresholds / constants kept here as defaults; these are only used as
# fallbacks.  Future versions can load these from config if desired.
# ──────────────────────────────────────────────────────────────────────────────

_LARGE_TRANSFER_BYTES   = 10_000_000    # 10 MB
_PERIODIC_CONN_INTERVAL = 600           # seconds — used by indicator_engine

_SUSPICIOUS_PROCESSES = {
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "msiexec.exe", "bash", "sh", "python", "python3",
    "perl", "ruby", "nc", "ncat", "netcat",
}

_SUSPICIOUS_PARENT_CHILD = {
    # parent → suspicious children
    "winword.exe":    {"cmd.exe", "powershell.exe", "wscript.exe"},
    "excel.exe":      {"cmd.exe", "powershell.exe", "wscript.exe"},
    "outlook.exe":    {"cmd.exe", "powershell.exe", "wscript.exe"},
    "iexplore.exe":   {"cmd.exe", "powershell.exe"},
    "chrome.exe":     {"cmd.exe", "powershell.exe"},
}

_SMB_PORTS      = {445, 139}
_RDP_PORT       = 3389
_ADMIN_ACCOUNTS = {"root", "administrator", "admin", "SYSTEM", "NT AUTHORITY\\SYSTEM"}

_ENCODING_PATTERNS = re.compile(
    r"(?i)(?:-enc(?:odedcommand)?|-e\b|base64|FromBase64String|fromcharcode)", re.I
)
_LOG_CLEARING_ACTIONS = {
    "clear-eventlog", "wevtutil", "clearlog", "auditd", "logrotate --force",
    "rm -rf /var/log", "del /f"
}

_PRIV_ESC_KEYWORDS = re.compile(
    r"(?i)(sudo|su -|runas|seimpersonateprivilege|token impersonat|uac bypass|"
    r"bypassuac|privilege escalat|setuid|chmod u\+s)",
    re.I,
)

_SCHED_TASK_KEYWORDS = re.compile(
    r"(?i)(schtasks|at\.exe|crontab|systemctl enable|launchd|rc\.local|"
    r"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)",
    re.I,
)

_ACCOUNT_ENUM_KEYWORDS = re.compile(
    r"(?i)(net user|net group|getent passwd|id -a|whoami /all|"
    r"Get-LocalUser|Get-ADUser|ldapsearch|enum4linux|userlist)",
    re.I,
)

_LOG_CLEAR_KEYWORDS = re.compile(
    r"(?i)(clear-eventlog|wevtutil cl|wevtutil.exe cl|"
    r"rm -rf /var/log|del.*\.log|truncate.*log)",
    re.I,
)


# ──────────────────────────────────────────────────────────────────────────────
# Public entry-point
# ──────────────────────────────────────────────────────────────────────────────

def extract_features(event: dict) -> List[dict]:
    """
    Analyse a single normalised event and return zero or more feature dicts.

    Args:
        event: Normalised event dict from normalizer.py.

    Returns:
        List of feature dicts (may be empty).
    """
    features: List[dict] = []

    etype = event.get("event_type", "generic")

    if etype == "auth":
        features.extend(_auth_features(event))
    elif etype == "network":
        features.extend(_network_features(event))
    elif etype == "process":
        features.extend(_process_features(event))
    elif etype == "endpoint":
        features.extend(_endpoint_features(event))
    elif etype == "browser":
        features.extend(_browser_features(event))

    # Cross-cutting checks valid for any event type
    features.extend(_universal_features(event))

    # AI classification check
    features.extend(_ai_features(event))

    return features


# ──────────────────────────────────────────────────────────────────────────────
# Per-type feature extractors
# ──────────────────────────────────────────────────────────────────────────────

def _auth_features(event: dict) -> List[dict]:
    features = []
    action  = str(event.get("action", "")).lower()
    message = str(event.get("message", "")).lower()
    user    = event.get("user", "unknown")
    host    = event.get("host", "unknown")

    combined = action + " " + message

    if any(w in combined for w in ("fail", "invalid", "denied", "bad password", "error 4625")):
        features.append(_make(event, "failed_login", {"reason": "Authentication failure detected"}))

    if any(w in combined for w in ("success", "accepted", "logon type 2", "logon type 10")):
        features.append(_make(event, "successful_login", {"method": action}))

    if user.lower() in {a.lower() for a in _ADMIN_ACCOUNTS}:
        features.append(_make(event, "admin_account_activity", {"account": user}))

    if _PRIV_ESC_KEYWORDS.search(combined):
        features.append(_make(event, "privilege_escalation_attempt", {"keyword_matched": combined[:120]}))

    return features


def _network_features(event: dict) -> List[dict]:
    features = []
    dest_port = event.get("dest_port", 0)
    src_ip    = event.get("source_ip", "")
    dst_ip    = event.get("dest_ip", "")
    bytes_s   = event.get("bytes_sent", 0)
    message   = str(event.get("message", "")).lower()

    # SMB lateral movement
    if dest_port in _SMB_PORTS:
        features.append(_make(event, "smb_connection", {"port": dest_port}))
        features.append(_make(event, "new_host_access", {"dest_host": dst_ip}))

    # RDP
    if dest_port == _RDP_PORT:
        features.append(_make(event, "rdp_connection", {"dest_ip": dst_ip}))

    # External connection (non-RFC-1918)
    if dst_ip and not _is_private_ip(dst_ip):
        features.append(_make(event, "external_connection", {"external_ip": dst_ip}))
        # Heuristic for "new" or "rare" external IP detection
        features.append(_make(event, "new_external_ip", {"external_ip": dst_ip}))

    # Rare domain heuristic
    domain = str(event.get("domain", "")).lower()
    if domain:
        suspicious_tlds = {".xyz", ".top", ".pw", ".bid", ".zip", ".review"}
        if any(domain.endswith(tld) for tld in suspicious_tlds) or len(domain) > 50:
            features.append(_make(event, "rare_domain", {"domain": domain}))

    # Large transfer
    if bytes_s >= _LARGE_TRANSFER_BYTES:
        features.append(_make(event, "large_outbound_transfer",
                              {"bytes": bytes_s, "dest_ip": dst_ip}))

    # Port scan heuristics
    if any(w in message for w in ("scan", "nmap", "masscan", "portscan")):
        features.append(_make(event, "port_scan", {"evidence": message[:80]}))

    # DNS external
    if any(w in message for w in ("dns query", "nslookup", "resolve")) and \
            dst_ip and not _is_private_ip(dst_ip):
        features.append(_make(event, "dns_lookup_external", {"target": dst_ip}))

    return features


def _process_features(event: dict) -> List[dict]:
    features = []
    # Check both normalizer extracted process_name and raw process_name for compatibility
    proc    = str(event.get("process_name", event.get("raw", {}).get("process_name", ""))).lower()
    executable = str(event.get("executable_path", event.get("raw", {}).get("executable_path", ""))).lower()
    message = str(event.get("message", "")).lower()
    raw     = event.get("raw", {})
    cmdline = str(event.get("command_line", raw.get("command_line", ""))).lower()

    if not proc and executable:
        # Fallback to extracting name from the executable path
        proc = executable.split("\\")[-1]

    combined = proc + " " + message + " " + cmdline

    if proc in _SUSPICIOUS_PROCESSES or any(proc.endswith(suspicious_proc) for suspicious_proc in _SUSPICIOUS_PROCESSES):
        features.append(_make(event, "suspicious_process_execution", {"process": proc}))

    # Check for suspicious parent-child relationships
    parent = str(raw.get("parent_process", "") or raw.get("parent_image", "")).lower()
    if parent in _SUSPICIOUS_PARENT_CHILD:
        if proc in _SUSPICIOUS_PARENT_CHILD[parent]:
            features.append(_make(event, "unusual_parent_process",
                                  {"parent": parent, "child": proc}))

    # Encoded command
    if _ENCODING_PATTERNS.search(combined):
        features.append(_make(event, "encoded_command", {"evidence": combined[:120]}))

    # PowerShell
    if "powershell" in proc or "powershell" in combined:
        features.append(_make(event, "powershell_execution", {"evidence": combined[:80]}))

    # Scheduled task creation
    if _SCHED_TASK_KEYWORDS.search(combined):
        features.append(_make(event, "scheduled_task_creation", {"evidence": combined[:80]}))

    # Log clearing
    if _LOG_CLEAR_KEYWORDS.search(combined):
        features.append(_make(event, "log_clearing", {"evidence": combined[:80]}))

    return features


def _endpoint_features(event: dict) -> List[dict]:
    features = []
    message  = str(event.get("message", "")).lower()
    raw      = event.get("raw", {})

    reg_key = str(event.get("registry_key", raw.get("registry_key", ""))).lower()
    
    # Try the new registry structure if standard keys miss
    if not reg_key:
        reg_key = str(raw.get("full_path", "")).lower()
        
    if reg_key:
        features.append(_make(event, "registry_modification", {"key": reg_key}))
        
        # Check if the registry key matches startup/run keys
        if any(startup_key in reg_key for startup_key in ["\\run", "\\runonce", "start menu\\programs\\startup"]):
            features.append(_make(event, "startup_registry_modification", {"key": reg_key}))

    file_path = str(raw.get("file_path", "")).lower()
    action    = str(event.get("action", "")).lower()
    if file_path and any(w in action for w in ("delet", "remov", "wipe")):
        features.append(_make(event, "file_deletion", {"path": file_path}))

    share = str(raw.get("share_path", "") or raw.get("share_name", "")).lower()
    if share or "\\\\pipe\\" in message:
        features.append(_make(event, "network_share_access", {"share": share}))

    return features


_SUSPICIOUS_SEARCH_TERMS = {
    "exploit", "payload", "bypassing", "privilege escalation", "metasploit",
    "cobalt strike", "mimikatz", "bloodhound", "empire", "CVE-", "sqlmap",
    "hack", "phishing", "dark web", "nmap", "how to hide", "clear event logs",
    "disable windows defender", "process injection", "reverse shell"
}

_SUSPICIOUS_DOWNLOAD_EXT = (
    ".exe", ".msi", ".bat", ".cmd", ".vbs", ".ps1", ".js", ".jse", ".wsf",
    ".scr", ".pif", ".jar", ".sys", ".dll", ".hta"
)


def _browser_features(event: dict) -> List[dict]:
    features = []
    url = str(event.get("url", "")).lower()
    title = str(event.get("title", "")).lower()
    combined = url + " " + title

    # Suspicious Search Query
    if any(term in combined for term in _SUSPICIOUS_SEARCH_TERMS):
        features.append(_make(event, "suspicious_browser_search", {"evidence": combined[:120]}))

    # Suspicious File Download URL
    if url.split("?")[0].endswith(_SUSPICIOUS_DOWNLOAD_EXT):
        features.append(_make(event, "suspicious_file_download_url", {"url": url[:120]}))

    return features


def _universal_features(event: dict) -> List[dict]:
    """Checks applied regardless of event_type."""
    features = []
    message  = str(event.get("message", "")).lower()
    raw      = event.get("raw", {})
    combined = message + " " + str(raw.get("command_line", "")).lower()

    # Account enumeration
    if _ACCOUNT_ENUM_KEYWORDS.search(combined):
        features.append(_make(event, "account_enumeration", {"evidence": combined[:80]}))

    # Log clearing (via message, not just process)
    if _LOG_CLEAR_KEYWORDS.search(combined) and event.get("event_type") != "process":
        features.append(_make(event, "log_clearing", {"evidence": combined[:80]}))

    # SQL injection
    if any(p in message for p in ("' or '", "union select", "1=1", "drop table", "'; --")):
        features.append(_make(event, "sql_injection_attempt", {"evidence": message[:80]}))

    # Command injection
    if any(p in message for p in ("; ls", "; cat", "| id", "$(", "`id`", "&& whoami")):
        features.append(_make(event, "command_injection", {"evidence": message[:80]}))

    return features


def _ai_features(event: dict) -> List[dict]:
    """Passes file paths and hashes to the AEGIS AI classifier."""
    features = []
    raw = event.get("raw", {})
    
    file_path = str(raw.get("file_path", "")).strip()
    file_hash = str(raw.get("hash", event.get("hash", ""))).strip()
    
    if not file_path and not file_hash:
        return features
        
    try:
        from shared.ai.ai_classifier import evaluate_artifact
        
        # Determine inputs
        p = file_path if file_path else None
        h = file_hash if file_hash else None
        
        res = evaluate_artifact(file_path=p, file_hash=h)
        if res.get("is_malware"):
            features.append(_make(event, "ai_malware_detected", {
                "malware_type": res.get("malware_type", "unknown"),
                "confidence": res.get("confidence", 0.0),
                "source": "AEGIS_AI",
                "hash": h,
                "file_path": p
            }))
    except Exception as e:
        logger.error("Failed to execute AI inference within feature extractor: %s", e)
        
    return features


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _make(event: dict, indicator_type: str, metadata: Optional[dict] = None) -> dict:
    """Build a feature dict from an event."""
    return {
        "indicator_type": indicator_type,
        "host":           event.get("host", "unknown"),
        "user":           event.get("user", "unknown"),
        "source_ip":      event.get("source_ip", ""),
        "dest_ip":        event.get("dest_ip", ""),
        "timestamp":      event.get("timestamp", ""),
        "metadata":       metadata or {},
    }


def _is_private_ip(ip: str) -> bool:
    """Return True if ip is RFC-1918 / loopback / link-local."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return (
        a == 10 or
        a == 127 or
        (a == 172 and 16 <= b <= 31) or
        (a == 192 and b == 168) or
        (a == 169 and b == 254)
    )

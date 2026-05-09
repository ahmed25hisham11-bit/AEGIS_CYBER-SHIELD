"""
feature_extractor.py — Extract behavioral indicators from normalized events.

Detects all required behavioral indicators:
  powershell_encoded, payload_download, persistence_added, registry_autorun,
  scheduled_task, cron_job, service_created, lsass_access, mimikatz_execution,
  credential_dumping_tool, large_outbound_traffic, dns_tunneling, reverse_shell,
  archive_created, shadow_copy_deleted, mass_file_rename, high_entropy_file,
  admin_privilege_granted, + all previously supported indicators.

Returns a list of feature dicts per event.
"""

import json
import logging
import math
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set

_ENGINE_CORE_DIR = Path(__file__).resolve().parent
_CLASSIFICATION_DIR = _ENGINE_CORE_DIR.parents[1]
if str(_CLASSIFICATION_DIR) not in sys.path:
    sys.path.insert(0, str(_CLASSIFICATION_DIR))

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Thresholds
# ──────────────────────────────────────────────────────────────────────────────

_LARGE_TRANSFER_BYTES    = 10_000_000   # 10 MB
_DNS_TUNNELING_LEN       = 60           # suspicious query label length
_DNS_TUNNELING_FREQ      = 20           # excessive DNS queries per minute
_HIGH_ENTROPY_THRESHOLD  = 7.0          # Shannon entropy threshold
_MASS_RENAME_MIN         = 5            # simultaneous rename count

# Suspicious ports (C2 / RAT / proxy / Tor) — mirrors hash_analyzer constants
_SUSPICIOUS_PORTS: Set[int] = {
    23, 1080, 1337, 2323, 3128, 4444, 4899, 5555, 5800, 5900,
    6666, 6667, 7777, 8888, 9001, 9050, 9051, 12345, 27374, 31337,
}

# ──────────────────────────────────────────────────────────────────────────────
# Network context (loaded once per pipeline run via load_network_context())
# ──────────────────────────────────────────────────────────────────────────────

# Per-process network summary cached here so individual extract_features() calls
# can look up without re-reading the JSON.
# Shape: {process_name_lower: {"external_ip_count": int, "suspicious_port_count": int}}
_network_context: Dict[str, Dict[str, int]] = {}


def load_network_context(net_json_path: Optional[str] = None) -> None:
    """
    Pre-load external_connection.json and build per-process network feature cache.

    Call this once at pipeline startup (e.g. from main.py) before running
    extract_features().  Safe to call multiple times — the cache is refreshed.

    Args:
        net_json_path: Path to external_connection.json produced by
                       network_connection.py.  If None, the function tries the
                       default location relative to the repo root.
    """
    global _network_context
    _network_context = {}

    # Resolve default path relative to this file's repo root
    if net_json_path is None:
        repo_root = Path(__file__).resolve().parents[4]
        net_json_path = str(
            repo_root / "Digital Evidence" / "Network Connections" / "external_connection.json"
        )

    path = Path(net_json_path)
    if not path.exists():
        logger.debug("[NET-CTX] Network JSON not found at %s — skipping", path)
        return

    try:
        with path.open("r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception as exc:
        logger.warning("[NET-CTX] Failed to load network JSON: %s", exc)
        return

    # Support both list and {"all_connections": [...]} formats
    if isinstance(raw, list):
        connections = raw
    elif isinstance(raw, dict):
        for key in ("all_connections", "connections", "external"):
            if isinstance(raw.get(key), list):
                connections = raw[key]
                break
        else:
            connections = []
    else:
        connections = []

    # Aggregate per-process stats
    proc_stats: Dict[str, Dict[str, any]] = {}
    for conn in connections:
        proc  = (conn.get("process_name") or "unknown").lower()
        rip   = conn.get("remote_ip", "")
        rport = int(conn.get("remote_port") or 0)
        cats  = conn.get("categories", {})
        is_ext = bool(cats.get("ip_external", False)) or conn.get("remote_ip_type") == "public"

        if not is_ext or not rip:
            continue

        if proc not in proc_stats:
            proc_stats[proc] = {"external_ips": set(), "suspicious_ports": 0}

        proc_stats[proc]["external_ips"].add(rip)
        if rport in _SUSPICIOUS_PORTS:
            proc_stats[proc]["suspicious_ports"] += 1

    # Collapse to counts
    for proc, stats in proc_stats.items():
        _network_context[proc] = {
            "external_ip_count":    len(stats["external_ips"]),
            "suspicious_port_count": stats["suspicious_ports"],
        }

    logger.info(
        "[NET-CTX] Loaded network context: %d processes, path=%s",
        len(_network_context), path,
    )

# ──────────────────────────────────────────────────────────────────────────────
# Compiled patterns
# ──────────────────────────────────────────────────────────────────────────────

# PowerShell encoded command
_PS_ENCODED = re.compile(
    r"(?i)(-en[codedmand]{0,10}|-e\s+[A-Za-z0-9+/]{20,}|"
    r"FromBase64String|[Cc]onvert::[Ff]rom[Bb]ase64|"
    r"powershell.*-e[nc])",
    re.I,
)

# Payload download via LOLBin
_PAYLOAD_DOWNLOAD = re.compile(
    r"(?i)(certutil\s.*-url(cache|fetch)|bitsadmin\s.*/transfer|"
    r"Invoke-WebRequest|Invoke-Expression|IEX\s*\(|wget\s+http|"
    r"curl\s+http|Start-BitsTransfer|urlmon|msiexec.*/i\s+http|"
    r"regsvr32.*http|wscript.*http|cmstp.*http)",
    re.I,
)

# Registry autorun persistence
_REGISTRY_AUTORUN = re.compile(
    r"(?i)(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\.*"
    r"(Run|RunOnce|RunServices|RunServicesOnce|Userinit|Shell|Load|Explorer\\Run)",
    re.I,
)

# Scheduled task creation
_SCHED_TASK = re.compile(
    r"(?i)(schtasks\s.*/create|at\.exe\s|Register-ScheduledTask|"
    r"New-ScheduledJob|Task\s*Scheduler.*new|taskschd)",
    re.I,
)

# Cron job creation
_CRON_JOB = re.compile(
    r"(?i)(crontab\s+-[el]|/etc/cron\.(d|daily|hourly|weekly|monthly)/|"
    r"cron\.allow|cron\.deny|echo.*crontab|cron job added)",
    re.I,
)

# Service creation
_SERVICE_CREATED = re.compile(
    r"(?i)(sc\s+(create|config|start)|New-Service|"
    r"systemctl\s+(enable|start)|service.*install|"
    r"InstallUtil|instsrv|nssm\s+install|CreateService)",
    re.I,
)

# LSASS memory access
_LSASS_ACCESS = re.compile(
    r"(?i)(lsass\.exe|lsass\s+memory|"
    r"OpenProcess.*lsass|GrantedAccess.*lsass|"
    r"Dump.*lsass|lsass.*dump|sekurlsa)",
    re.I,
)

# Mimikatz / credential tools
_MIMIKATZ = re.compile(
    r"(?i)(mimikatz|sekurlsa|kerberos::list|kerberos::purge|"
    r"lsadump|dpapi|wce\.exe|gsecdump|fgdump|"
    r"procdump.*lsass|ntdsutil|vssown|Invoke-Mimikatz)",
    re.I,
)

# Shadow copy deletion (ransomware pre-step)
_SHADOW_COPY_DELETE = re.compile(
    r"(?i)(vssadmin\s+delete\s+shadows|"
    r"wmic\s+shadowcopy\s+delete|"
    r"wmic\s+.*delete.*shadow|"
    r"Get-WmiObject\s+.*win32_shadowcopy.*Delete|"
    r"bcdedit\s+.*/set.*recoveryenabled\s+no|"
    r"wbadmin\s+delete\s+catalog)",
    re.I,
)

# Mass file rename / ransomware extension change
_MASS_RENAME = re.compile(
    r"(?i)(rename.*\.(locked|enc|crypt|encrypted|ransomed|zepto|cerber|"
    r"locky|wncry|wnry|ecc|cry|R5A|crypted|fucked|pays|lol!))",
    re.I,
)

# Reverse shell patterns
_REVERSE_SHELL = re.compile(
    r"(?i)(nc\s+-[elv]+\s*-[elv]+|ncat\s+-[elv]+|"
    r"bash\s+-i\s*>&|/dev/tcp/|python.*socket|"
    r"perl.*socket.*STDOUT|ruby.*TCPSocket|"
    r"php.*fsockopen|socat.*exec|mknod.*bash|"
    r"pty\.spawn|0>&1\s*2>&1)",
    re.I,
)

# Archive creation for staging
_ARCHIVE_CREATED = re.compile(
    r"(?i)(7z\s+a\s|zip\s+-[rj]|rar\s+a\s|"
    r"tar\s+-c[zj]?f|compress-archive|"
    r"System\.IO\.Compression|Compress-Archive|"
    r"WinRAR.*-a|pkzip|tar .*--create)",
    re.I,
)

# DNS tunneling (long labels or high-frequency)
_DNS_TUNNELING = re.compile(
    r"(?i)(iodine|dnscat|dns2tcp|dns.*tunnel|"
    r"[A-Za-z0-9+/]{50,}\.[a-z]{2,6}|"  # Very long subdomain (encoded)
    r"TXT\s+record.*[A-Za-z0-9+/=]{60,})",
    re.I,
)

# Admin privilege granted / privilege escalation
# NOTE: bare SeDebugPrivilege / SeImpersonatePrivilege are intentionally
# excluded — Windows assigns these tokens to every SYSTEM service at boot,
# causing massive false positives on personal machines.
_ADMIN_PRIV = re.compile(
    r"(?i)(runas\s+/user:.*administrator|sudo\s+-s|su\s+-\s|"
    r"UAC\s+bypass|bypassuac|TokenElevation|"
    r"privilege.*escalat|admin.*granted|"
    r"Add-LocalGroupMember.*Administrators|"
    r"net\s+localgroup\s+administrators.*\/add)",
    re.I,
)

# Benign Windows SYSTEM processes — their privilege tokens are routine
_BENIGN_SYSTEM_PROCS = {
    "services.exe", "lsass.exe", "svchost.exe", "wininit.exe",
    "winlogon.exe", "csrss.exe", "smss.exe", "spoolsv.exe",
    "taskhost.exe", "taskhostw.exe", "dllhost.exe", "explorer.exe",
    "sihost.exe", "fontdrvhost.exe", "dwm.exe",
}

# Suspicious processes
_SUSPICIOUS_PROCESSES = {
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "msiexec.exe", "bash", "sh", "python", "python3",
    "perl", "ruby", "nc", "ncat", "netcat", "wmic.exe",
}

# Private IP ranges
_PRIVATE_IP = re.compile(
    r"^(10\.|127\.|192\.168\.|169\.254\.|"
    r"172\.(1[6-9]|2[0-9]|3[01])\.|::1$)"
)

# Log clearing
_LOG_CLEARING = re.compile(
    r"(?i)(clear-eventlog|wevtutil\s+(cl|clear)|"
    r"rm\s+-rf\s+/var/log|del\s+.*\.log|"
    r"truncate.*log|auditd\s+--flush)",
    re.I,
)

# SMB / RDP
_SMB_PORTS = {445, 139}
_RDP_PORT  = 3389


# ──────────────────────────────────────────────────────────────────────────────
# Public entry-point
# ──────────────────────────────────────────────────────────────────────────────

def extract_features(event: dict) -> List[dict]:
    """
    Analyse a single normalised event and return zero or more feature dicts.

    Args:
        event: Normalised event dict from normalizer.py.

    Returns:
        List of feature dicts, each with 'indicator_type', 'host', 'user', etc.
    """
    features: List[dict] = []
    etype = event.get("event_type", "generic")

    # Build searchable text blobs
    raw_blob   = ""
    raw_data   = event.get("raw", {})
    if isinstance(raw_data, dict):
        raw_blob = " ".join(str(v) for v in raw_data.values() if isinstance(v, str))[:2000]

    cmd       = str(event.get("command_line", ""))
    proc_name = str(event.get("process_name", ""))
    file_path = str(event.get("file_path", ""))
    src_ip    = str(event.get("source_ip", ""))
    dst_ip    = str(event.get("destination_ip", ""))
    combined  = (cmd + " " + proc_name + " " + file_path + " " + raw_blob).lower()

    # ── PowerShell encoded execution ─────────────────────────────────────────
    if _PS_ENCODED.search(combined):
        features.append(_make(event, "powershell_encoded", {"evidence": combined[:120]}))
        # Also flag as generic PowerShell
        if "powershell" in combined:
            features.append(_make(event, "powershell_execution", {"evidence": combined[:80]}))

    # ── Payload download ─────────────────────────────────────────────────────
    if _PAYLOAD_DOWNLOAD.search(combined):
        features.append(_make(event, "payload_download", {"evidence": combined[:120]}))

    # ── Registry autorun ─────────────────────────────────────────────────────
    if _REGISTRY_AUTORUN.search(combined):
        features.append(_make(event, "registry_autorun", {"key": combined[:150]}))
        features.append(_make(event, "persistence_added", {"mechanism": "registry_autorun"}))

    # ── Scheduled task ───────────────────────────────────────────────────────
    if _SCHED_TASK.search(combined):
        features.append(_make(event, "scheduled_task", {"evidence": combined[:120]}))
        features.append(_make(event, "persistence_added", {"mechanism": "scheduled_task"}))

    # ── Cron job ─────────────────────────────────────────────────────────────
    if _CRON_JOB.search(combined):
        features.append(_make(event, "cron_job", {"evidence": combined[:120]}))
        features.append(_make(event, "persistence_added", {"mechanism": "cron_job"}))

    # ── Service creation ─────────────────────────────────────────────────────
    if _SERVICE_CREATED.search(combined):
        features.append(_make(event, "service_created", {"evidence": combined[:120]}))
        features.append(_make(event, "persistence_added", {"mechanism": "service_created"}))

    # ── LSASS memory access ──────────────────────────────────────────────────
    if _LSASS_ACCESS.search(combined):
        features.append(_make(event, "lsass_access", {"evidence": combined[:120]}))

    # ── Mimikatz / credential dumping tool ───────────────────────────────────
    if _MIMIKATZ.search(combined):
        features.append(_make(event, "mimikatz_execution", {"evidence": combined[:120]}))
        features.append(_make(event, "credential_dumping_tool", {"tool": proc_name or "unknown"}))

    # ── Shadow copy deletion ─────────────────────────────────────────────────
    if _SHADOW_COPY_DELETE.search(combined):
        features.append(_make(event, "shadow_copy_deleted", {"evidence": combined[:120]}))

    # ── Mass file rename / encryption ────────────────────────────────────────
    if _MASS_RENAME.search(combined):
        # Single event representing mass rename (often logged as one event with count)
        rename_count = _extract_count(raw_data, "rename_count", "count", "file_count")
        if rename_count >= _MASS_RENAME_MIN or _MASS_RENAME.search(combined):
            features.append(_make(event, "mass_file_rename",
                                  {"evidence": combined[:120], "count": rename_count}))

    # ── Reverse shell ────────────────────────────────────────────────────────
    if _REVERSE_SHELL.search(combined):
        features.append(_make(event, "reverse_shell", {"evidence": combined[:120]}))

    # ── Archive creation ─────────────────────────────────────────────────────
    if _ARCHIVE_CREATED.search(combined):
        features.append(_make(event, "archive_created", {"evidence": combined[:120]}))

    # ── DNS tunneling ────────────────────────────────────────────────────────
    if _DNS_TUNNELING.search(combined):
        features.append(_make(event, "dns_tunneling", {"evidence": combined[:120]}))

    # ── Admin privilege granted ──────────────────────────────────────────────
    if _ADMIN_PRIV.search(combined):
        # Skip if process is a known-benign Windows SYSTEM service —
        # these generate privilege tokens on every boot (false-positive source)
        _proc_lower = proc_name.lower().split("\\")[-1]
        _user_lower = str(event.get("user", "")).lower()
        _is_system_context = (_user_lower in ("system", "nt authority\\system"))
        _is_benign_proc = (_proc_lower in _BENIGN_SYSTEM_PROCS)
        if not (_is_system_context and _is_benign_proc):
            features.append(_make(event, "admin_privilege_granted", {"evidence": combined[:120]}))

    # ── Log clearing ─────────────────────────────────────────────────────────
    if _LOG_CLEARING.search(combined):
        features.append(_make(event, "log_clearing", {"evidence": combined[:80]}))

    # ── Large outbound traffic ───────────────────────────────────────────────
    bytes_sent = _extract_bytes(raw_data)
    if bytes_sent >= _LARGE_TRANSFER_BYTES:
        features.append(_make(event, "large_outbound_traffic",
                              {"bytes": bytes_sent, "dest_ip": dst_ip}))

    # ── Network-specific features ────────────────────────────────────────────
    if etype == "network":
        features.extend(_network_features(event, raw_data, combined, src_ip, dst_ip))

    # ── Process-specific features ────────────────────────────────────────────
    if etype == "process":
        proc_lower = proc_name.lower()
        if any(proc_lower.endswith(sp) for sp in _SUSPICIOUS_PROCESSES):
            features.append(_make(event, "suspicious_process_execution",
                                  {"process": proc_name}))

    # ── High-entropy file detection ──────────────────────────────────────────
    if file_path:
        entropy = _name_entropy(file_path)
        if entropy >= _HIGH_ENTROPY_THRESHOLD:
            features.append(_make(event, "high_entropy_file",
                                  {"path": file_path, "entropy": round(entropy, 2)}))

    # ── Auth-specific features ───────────────────────────────────────────────
    if etype == "auth":
        features.extend(_auth_features(event, combined))

    # ── AI Classification features ───────────────────────────────────────────
    features.extend(_ai_features(event))

    # ── Network context features (external_ip_count / suspicious_port_count) ─
    features.extend(_network_context_features(event))

    # Deduplicate indicator types per event (keep first occurrence)
    seen = set()
    deduped = []
    for f in features:
        key = f["indicator_type"]
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped


# ──────────────────────────────────────────────────────────────────────────────
# Per-type sub-extractors
# ──────────────────────────────────────────────────────────────────────────────

def _network_features(event, raw_data, combined, src_ip, dst_ip) -> list:
    features = []
    # Destination port
    dest_port = _int_val(raw_data, "dest_port", "DestinationPort", "dst_port", "port")

    if dest_port in _SMB_PORTS:
        features.append(_make(event, "smb_connection", {"port": dest_port}))

    if dest_port == _RDP_PORT:
        features.append(_make(event, "rdp_connection", {"dest_ip": dst_ip}))

    # External connection
    if dst_ip and not _PRIVATE_IP.match(dst_ip):
        features.append(_make(event, "external_connection", {"external_ip": dst_ip}))

    # Port scan
    if any(w in combined for w in ("nmap", "masscan", "portscan", "port scan", "syn scan")):
        features.append(_make(event, "port_scan", {"evidence": combined[:80]}))

    # DNS external lookup
    if "dns" in combined and dst_ip and not _PRIVATE_IP.match(dst_ip):
        features.append(_make(event, "dns_lookup_external", {"target": dst_ip}))

    return features


def _auth_features(event, combined) -> list:
    features = []
    if any(w in combined for w in ("fail", "invalid", "denied", "bad password", "4625")):
        features.append(_make(event, "failed_login", {"reason": "Authentication failure"}))
    if any(w in combined for w in ("success", "accepted", "logon type 2", "logon type 10", "4624")):
        features.append(_make(event, "successful_login", {"method": "interactive"}))
    return features


def _network_context_features(event: dict) -> List[dict]:
    """
    Emits network-context features for the event's process based on the
    pre-loaded _network_context cache (populated by load_network_context()).

    Features emitted:
      - external_connection_count  : process has N active external IP connections
      - suspicious_port_connection : process connected to at least one known-bad port
    """
    features = []
    if not _network_context:
        return features  # cache not loaded — skip silently

    proc_name = str(event.get("process_name", "")).lower().split("\\")[-1]
    if not proc_name:
        return features

    ctx = _network_context.get(proc_name)
    if not ctx:
        return features

    ext_count = ctx.get("external_ip_count", 0)
    susp_count = ctx.get("suspicious_port_count", 0)

    if ext_count > 0:
        features.append(_make(event, "external_connection_count", {
            "process":             proc_name,
            "external_ip_count":   ext_count,
        }))

    if susp_count > 0:
        features.append(_make(event, "suspicious_port_connection", {
            "process":              proc_name,
            "suspicious_port_count": susp_count,
        }))

    return features


def _ai_features(event: dict) -> List[dict]:
    """Passes file paths and hashes to the AEGIS AI classifier."""
    features = []
    raw = event.get("raw", {})
    
    file_path = str(raw.get("file_path", event.get("file_path", ""))).strip()
    file_hash = str(raw.get("hash", event.get("hash", ""))).strip()
    
    if not file_path and not file_hash:
        return features
        
    try:
        from shared.ai.ai_classifier import evaluate_artifact
        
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
        logger.error("Failed to execute AI inference within incident feature extractor: %s", e)
        
    return features


# ──────────────────────────────────────────────────────────────────────────────
# Helper factories
# ──────────────────────────────────────────────────────────────────────────────

def _make(event: dict, indicator_type: str, metadata: Optional[dict] = None) -> dict:
    return {
        "indicator_type": indicator_type,
        "host":           event.get("host", "unknown"),
        "user":           event.get("user", "unknown"),
        "source_ip":      event.get("source_ip", ""),
        "destination_ip": event.get("destination_ip", ""),
        "timestamp":      event.get("timestamp", ""),
        "process_name":   event.get("process_name", ""),
        "command_line":   event.get("command_line", ""),
        "file_path":      event.get("file_path", ""),
        "metadata":       metadata or {},
    }


def _extract_bytes(raw: dict) -> int:
    for key in ("bytes_sent", "bytes_out", "sent_bytes", "outbound_bytes", "BytesSent", "size"):
        val = raw.get(key)
        if val is not None:
            try:
                return int(val)
            except (ValueError, TypeError):
                pass
    return 0


def _extract_count(raw: dict, *keys) -> int:
    for key in keys:
        val = raw.get(key)
        if val is not None:
            try:
                return int(val)
            except (ValueError, TypeError):
                pass
    return 1


def _int_val(raw: dict, *keys) -> int:
    for key in keys:
        val = raw.get(key)
        if val is not None:
            try:
                return int(val)
            except (ValueError, TypeError):
                pass
    return 0


def _name_entropy(name: str) -> float:
    """Compute Shannon entropy of a filename (excluding path)."""
    fname = name.replace("\\", "/").split("/")[-1]
    if not fname:
        return 0.0
    freq: dict = {}
    for ch in fname:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(fname)
    return -sum((c / n) * math.log2(c / n) for c in freq.values() if c > 0)

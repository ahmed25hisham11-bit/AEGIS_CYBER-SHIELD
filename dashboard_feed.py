#!/usr/bin/env python3
"""
AEGIS Dashboard Feed
====================
Transforms AEGIS analysis outputs into the dashboard-compatible JSON format
and writes them to dashboard/data/ so the dashboard UI displays real results.

Usage (standalone):
    python dashboard_feed.py            # transform all available results
    python dashboard_feed.py --launch   # transform + start dashboard server
"""

import json
import os
import sys
import time
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# ─── Paths ────────────────────────────────────────────────────────────────────
ROOT = Path(__file__).parent.resolve()
EA_ROOT = ROOT / "Evidence Analysis"
DE_ROOT = ROOT / "Digital Evidence"
DASH_DATA = ROOT / "dashboard" / "data"

# Classification engine outputs
CORR_ENGINE_OUTPUT = ROOT / "classification" / "correlation_engine" / "correlation_engine" / "output" / "threat_report.json"
IDE_OUTPUT = ROOT / "classification" / "incident_detection_engine" / "output" / "threat_report.json"

# Risk Fusion Engine output — canonical path (must match connector_fusion.py output_dir)
FUSION_REPORT = ROOT / "Decision-engine" / "cache" / "fusion_report.json"

# Analysis outputs (Evidence Analysis)
PROCESS_ANALYSIS     = EA_ROOT / "process analysis" / "analysis_results.json"
NETWORK_ANALYSIS     = EA_ROOT / "network analyzer" / "network_analysis_results.json"
LOG_ANALYSIS         = EA_ROOT / "log Analysis" / "incidents.json"
TIMELINE_ANALYSIS    = EA_ROOT / "timeline analysis" / "advanced_analyzed_timeline.json"
TIMELINE_ANALYSIS_2  = EA_ROOT / "timeline analysis" / "timeline_results.json"
HASH_ANALYSIS        = EA_ROOT / "hash analyzer" / "analysis_results.json"
ENTROPY_ANALYSIS     = EA_ROOT / "hash analyzer" / "entropy_results.json"
MEMORY_ANALYSIS      = EA_ROOT / "memory_analysis" / "mem_report" / "mem_analysis_summary.json"
MEMORY_INDICATORS    = EA_ROOT / "memory_analysis" / "mem_report" / "indicators.json"
PERSISTENCE_ANALYSIS = EA_ROOT / "persistence_analyzer" / "persistence_analysis.json"

# Digital Evidence raw collection outputs
DE_PROCESSES   = DE_ROOT / "Running Processes" / "cache" / "process_running.json"
DE_NETWORKS    = DE_ROOT / "Network Connections" / "external_connections.json"
DE_REGISTRY    = DE_ROOT / "Registry (Windows)" / "cache" / "windows_registry.json"
DE_BROWSER     = DE_ROOT / "Browser History" / "cache" / "browser_history.json"
DE_HASH_SCAN   = DE_ROOT / "File Hashes" / "scan_results.json"

# File System Forensics outputs
FILE_FORENSICS_ANALYSIS  = EA_ROOT / "file_analysis" / "file_analysis_results.json"
FILE_INVENTORY           = DE_ROOT / "File System" / "cache" / "file_inventory.json"
FILE_DELETED             = DE_ROOT / "File System" / "cache" / "deleted_files.json"

# Consolidated report
AEGIS_REPORT     = ROOT / "aegis_report.json"
CRITICAL_THREATS = ROOT / "critical_threats.json"

# ─── Consolidated report cache (loaded once) ───────────────────────────────────
_report_cache: Optional[Dict] = None

def _get_report_section(relative_key: str) -> Any:
    """
    Pull a section from aegis_report.json using its relative path key.
    Keys look like: 'Evidence Analysis\\process analysis\\analysis_results.json'
    """
    global _report_cache
    if _report_cache is None:
        # Guard: skip loading files over 200 MB to prevent OOM on low-RAM forensic systems
        try:
            report_size = AEGIS_REPORT.stat().st_size if AEGIS_REPORT.exists() else 0
        except OSError:
            report_size = 0
        if report_size < 200 * 1024 * 1024:
            _report_cache = _safe_load(AEGIS_REPORT) or {}
        else:
            _report_cache = {}
    ea = _report_cache.get("evidence_and_analysis", {})
    # Try exact match first, then case-insensitive partial match
    if relative_key in ea:
        return ea[relative_key]
    key_lower = relative_key.lower().replace("/", "\\").strip("\\")
    for k, v in ea.items():
        if k.lower().replace("/", "\\").strip("\\") == key_lower:
            return v
    return None


def _safe_load(path: Path) -> Any:
    """Safely load a JSON file, return None on failure."""
    if not path.exists():
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _safe_write(path: Path, data: Any):
    """Atomically write JSON data to a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, default=str)
    tmp.replace(path)


def _now_iso() -> str:
    return datetime.now().isoformat() + "Z"


def _coerce_ts(ts) -> str:
    """
    Normalise any timestamp value to an ISO-8601 string.
    Handles:
      - int / float  : interpreted as Unix epoch seconds
      - str          : returned as-is
      - None / other : falls back to current time
    """
    if isinstance(ts, (int, float)):
        try:
            from datetime import timezone
            return datetime.utcfromtimestamp(ts).strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'
        except Exception:
            return _now_iso()
    if ts and isinstance(ts, str):
        return ts
    return _now_iso()


def _severity_from_score(score: float) -> str:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


# ─── Safe type conversion helpers ─────────────────────────────────────────────

def _safe_int(v: Any, default: int = 0) -> int:
    """Convert value to int safely. If value is a list, return its length."""
    if isinstance(v, list):
        return len(v)
    if isinstance(v, dict):
        return len(v)
    if v is None:
        return default
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _safe_float(v: Any, default: float = 0.0) -> float:
    """Convert value to float safely."""
    if isinstance(v, (list, dict)):
        return default
    if v is None:
        return default
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _safe_str(v: Any, max_len: int = 0) -> str:
    """Convert value to string safely. Lists become comma-joined strings."""
    if isinstance(v, list):
        result = ", ".join(str(x) for x in v)
    elif isinstance(v, dict):
        result = json.dumps(v, default=str)[:200]
    elif v is None:
        result = ""
    else:
        result = str(v)
    return result[:max_len] if max_len else result

def _generate_event_id(timestamp: str, source: str, event_type: str) -> str:
    """Generate deterministic event_id using sha256 based on time, source, and type."""
    raw = f"{timestamp}_{source}_{event_type}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
#  1. Process Analysis → dashboard/data/process.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_processes() -> int:
    """Transform process analysis results to dashboard process format."""
    def _extract(d):
        if isinstance(d, dict):
            return d.get("suspicious_processes") or d.get("results") or d.get("processes") or d.get("analysis") or []
        elif isinstance(d, list):
            return d
        return []

    results = _extract(_safe_load(PROCESS_ANALYSIS))
    if not results:
        results = _extract(_safe_load(DE_PROCESSES))
    if not results:
        results = _extract(_get_report_section(r"Evidence Analysis\process analysis\analysis_results.json"))
    if not results:
        results = _extract(_get_report_section(r"Digital Evidence\Running Processes\cache\process_running.json"))
    if not results:
        return 0

    processes: List[Dict] = []
    proc_id = 1

    for item in results:
        if not isinstance(item, dict):
            continue

        # Extract fields with flexible key names
        name = (item.get("name") or item.get("process_name") or
                item.get("Name") or item.get("ProcessName") or "unknown.exe")
        pid = item.get("pid") or item.get("PID") or item.get("process_id") or 0
        path = (item.get("path") or item.get("exe") or item.get("Path") or
                item.get("ExecutablePath") or item.get("executable_path") or "")
        ppid = item.get("ppid") or item.get("parent_pid") or item.get("ParentPID") or 0
        parent_name = item.get("parent_name") or item.get("ParentName") or ""
        start_time = item.get("start_time") or item.get("creation_time") or ""

        # Threat info
        risk_score = item.get("risk_score") or item.get("score") or item.get("confidence") or 0
        threat_level = item.get("threat_level") or item.get("classification") or "normal"
        threat_name = item.get("threat_name") or item.get("threat") or item.get("detection") or None
        mitre = item.get("mitre_technique") or item.get("mitre") or None
        severity = item.get("severity") or _severity_from_score(risk_score)

        # Normalize threat_level
        if isinstance(threat_level, str):
            tl = threat_level.lower()
            if tl in ("malicious", "malware", "trojan", "ransomware"):
                threat_level = "malicious"
            elif tl in ("suspicious", "anomalous", "potentially_malicious"):
                threat_level = "suspicious"
            else:
                threat_level = "normal"

        cpu = item.get("cpu_usage") or item.get("cpu_percent") or 0
        mem = item.get("memory_usage") or item.get("memory_mb") or item.get("memory_percent") or 0
        net_conn = item.get("network_connections") or item.get("connections") or 0

        processes.append({
            "id": proc_id,
            "pid": _safe_int(pid),
            "name": str(name),
            "path": str(path),
            "parent_pid": _safe_int(ppid),
            "parent_name": str(parent_name),
            "status": item.get("status", "running"),
            "severity": str(severity).lower(),
            "threat_level": threat_level,
            "threat_name": threat_name,
            "confidence": _safe_int(risk_score),
            "mitre_technique": mitre,
            "cpu_usage": round(_safe_float(cpu), 1),
            "memory_usage": round(_safe_float(mem), 1),
            "network_connections": _safe_int(net_conn),
            "created_at": int(time.time()),
        })
        proc_id += 1

    if processes:
        _safe_write(DASH_DATA / "process.json", processes)
    return len(processes)


# ═══════════════════════════════════════════════════════════════════════════════
#  2. Network Analysis → dashboard/data/networks.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_networks() -> int:
    """Transform network analysis results to dashboard networks format."""
    def _extract(d):
        if isinstance(d, dict):
            return d.get("connections") or d.get("results") or d.get("suspicious_ips") or d.get("network_connections") or []
        elif isinstance(d, list):
            return d
        return []

    connections = _extract(_safe_load(NETWORK_ANALYSIS))
    if not connections:
        connections = _extract(_safe_load(DE_NETWORKS))
    if not connections:
        connections = _extract(_get_report_section(r"Digital Evidence\Network Connections\external_connections.json"))
    if not connections:
        return 0

    networks: List[Dict] = []
    net_id = 1

    for item in connections:
        if not isinstance(item, dict):
            continue

        local_ip = item.get("local_ip") or item.get("local_address") or item.get("src_ip") or "0.0.0.0"
        local_port = item.get("local_port") or item.get("src_port") or 0
        remote_ip = item.get("remote_ip") or item.get("remote_address") or item.get("dst_ip") or item.get("ip") or "0.0.0.0"
        remote_port = item.get("remote_port") or item.get("dst_port") or 0
        protocol = item.get("protocol") or item.get("proto") or "TCP"
        status = item.get("status") or item.get("state") or "ESTABLISHED"
        proc_name = item.get("process_name") or item.get("process") or item.get("program") or ""
        pid = item.get("pid") or item.get("PID") or 0

        risk = item.get("risk_score") or item.get("score") or item.get("threat_score") or 0
        severity = item.get("severity") or _severity_from_score(risk)
        threat_level = item.get("threat_level") or item.get("classification") or "normal"

        if isinstance(threat_level, str):
            tl = threat_level.lower()
            if tl in ("malicious", "c2", "botnet"):
                threat_level = "malicious"
            elif tl in ("suspicious", "anomalous"):
                threat_level = "suspicious"
            else:
                threat_level = "normal"

        networks.append({
            "id": net_id,
            "local_ip": str(local_ip),
            "local_port": _safe_int(local_port) if local_port else 0,
            "remote_ip": str(remote_ip),
            "remote_port": _safe_int(remote_port) if remote_port else 0,
            "protocol": str(protocol).upper(),
            "status": str(status).upper(),
            "process_name": str(proc_name),
            "pid": _safe_int(pid) if pid else 0,
            "severity": str(severity).lower(),
            "threat_level": threat_level,
            "created_at": int(time.time()),
        })
        net_id += 1

    if networks:
        _safe_write(DASH_DATA / "networks.json", networks)
    return len(networks)


# ═══════════════════════════════════════════════════════════════════════════════
#  3. Log Analysis → dashboard/data/logs.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_logs() -> int:
    """Transform log analysis results to dashboard logs format."""
    def _extract(d):
        if isinstance(d, dict):
            return d.get("incidents") or d.get("alerts") or d.get("results") or d.get("findings") or []
        elif isinstance(d, list):
            return d
        return []

    items = _extract(_safe_load(LOG_ANALYSIS))
    if not items:
        items = _extract(_get_report_section(r"Evidence Analysis\log Analysis\incidents.json"))
    if not items:
        return 0

    logs: List[Dict] = []
    log_id = 1

    for incident_item in items:
        if not isinstance(incident_item, dict):
            continue

        # If it's an incident with a timeline of events, extract them
        events_to_process = incident_item.get("timeline") or [incident_item]

        for item in events_to_process:
            if not isinstance(item, dict):
                continue

            ts = item.get("timestamp") or item.get("time") or _now_iso()
            severity = item.get("severity") or item.get("level") or incident_item.get("max_severity") or "info"
            source = item.get("source") or item.get("log_source") or item.get("provider") or incident_item.get("incident_id") or "Log Analyzer"
            message = (item.get("message") or item.get("description") or item.get("details") or
                       item.get("summary") or item.get("title") or "")
            if not message and incident_item.get("attack_types"):
                message = ", ".join(incident_item.get("attack_types"))
            event_type = item.get("event_type") or item.get("type") or item.get("rule_id") or item.get("category") or "log_event"
            proc = item.get("process_name") or item.get("process") or None
            pid_val = item.get("pid") or None
            mitre = item.get("mitre_technique") or item.get("mitre") or None

            event_id = _generate_event_id(ts, source, event_type)
            entry: Dict[str, Any] = {
                "id": log_id,
                "event_id": event_id,
                "timestamp": str(ts),
                "severity": str(severity).lower(),
                "source": str(source)[:100],
                "message": str(message),
                "event_type": str(event_type),
                "created_at": int(time.time()),
            }
            if proc:
                entry["process_name"] = str(proc)
            if pid_val:
                entry["pid"] = _safe_int(pid_val)
            if mitre:
                entry["mitre_technique"] = str(mitre)

            logs.append(entry)
            log_id += 1

    if logs:
        _safe_write(DASH_DATA / "logs.json", logs)
    return len(logs)


# ═══════════════════════════════════════════════════════════════════════════════
#  4. Timeline Analysis → dashboard/data/timeline.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_timeline() -> int:
    """Transform timeline analysis results to dashboard timeline format."""
    def _extract(d):
        if isinstance(d, dict):
            return d.get("events") or d.get("timeline") or d.get("entries") or d.get("results") or []
        elif isinstance(d, list):
            return d
        return []

    events = _extract(_safe_load(TIMELINE_ANALYSIS))
    if not events:
        events = _extract(_safe_load(TIMELINE_ANALYSIS_2))
    if not events:
        for alt in ["timeline_output.json", "unified_timeline.json", "timeline.json"]:
            alt_path = EA_ROOT / "timeline analysis" / alt
            events = _extract(_safe_load(alt_path))
            if events: break
    if not events:
        events = _extract(_get_report_section(r"Evidence Analysis\timeline analysis\advanced_analyzed_timeline.json"))
    if not events:
        return 0

    timeline: List[Dict] = []
    tl_id = 1

    for item in events:
        if not isinstance(item, dict):
            continue

        ts = item.get("timestamp") or item.get("time") or item.get("datetime") or _now_iso()
        ev_type = item.get("type") or item.get("event_type") or item.get("log_type") or item.get("category") or "System"
        category = item.get("category") or item.get("source_name") or item.get("sub_type") or item.get("source") or "System Event"
        event = item.get("event") or item.get("title") or item.get("summary") or item.get("message") or ""
        desc = item.get("description") or item.get("detail") or str(item.get("strings") or "") or str(item.get("message") or "")
        
        severity = item.get("severity") or item.get("level") or "low"
        if isinstance(severity, int):
            if severity >= 4: severity = "critical"
            elif severity == 3: severity = "high"
            elif severity == 2: severity = "medium"
            else: severity = "low"
            
        process = item.get("process") or item.get("process_name") or None
        pid_val = item.get("pid") or None
        related_ip = item.get("related_ip") or item.get("ip") or item.get("remote_ip") or None
        evidence_id = item.get("evidence_id") or None
        host = item.get("host") or item.get("computer_name") or item.get("hostname") or item.get("computer") or None

        event_id = _generate_event_id(ts, category, ev_type)
        timeline.append({
            "id": f"TL-{tl_id:03d}",
            "event_id": event_id,
            "timestamp": str(ts),
            "type": str(ev_type),
            "category": str(category),
            "event": str(event)[:200] if event else str(desc)[:200],
            "description": str(desc)[:500] if desc else str(event)[:500],
            "severity": str(severity).lower(),
            "process": process,
            "pid": _safe_int(pid_val) if pid_val else None,
            "related_ip": related_ip,
            "evidence_id": evidence_id,
            "host": host,
        })
        tl_id += 1

    if timeline:
        _safe_write(DASH_DATA / "timeline.json", timeline)
    return len(timeline)


# ═══════════════════════════════════════════════════════════════════════════════
#  5. All Analysis Results → dashboard/data/evidence.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_evidence() -> int:
    """
    Aggregate findings from ALL analysers into evidence items
    matching the dashboard evidence schema.
    """
    # Pre-load critical_threats.json for quick access
    crit_data = _safe_load(CRITICAL_THREATS) or {}
    crit_details = crit_data.get("details", {})

    evidence: List[Dict] = []
    ev_counter = 1

    # ── 5a. Hash Analyzer findings ────────────────────────────────────────────
    hash_data = _safe_load(HASH_ANALYSIS)
    if hash_data is None:
        hash_data = _get_report_section(r"Evidence Analysis\hash analyzer\analysis_results.json")
    if hash_data is None:
        # Use critical_threats hash_analysis section
        ha = crit_details.get("hash_analysis", {})
        if ha:
            hash_data = {"threats_by_severity": ha}
    if hash_data and isinstance(hash_data, dict):
        threats_by_sev = hash_data.get("threats_by_severity", {})
        for sev_key in ("critical", "high", "medium", "low"):
            items = threats_by_sev.get(sev_key, [])
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                ev_id = f"EV-{ev_counter:03d}"
                file_path = item.get("file") or item.get("path") or item.get("filename") or "unknown"
                threat = item.get("threat") or item.get("detection") or item.get("threat_name") or ""
                score = item.get("risk_score") or item.get("score") or item.get("confidence") or 0

                evidence.append({
                    "id": ev_id,
                    "timestamp": item.get("timestamp") or _now_iso(),
                    "source": "Hash Analysis",
                    "type": "File Hash Analysis",
                    "description": f"Malicious file detected: {os.path.basename(str(file_path))} — {threat}",
                    "risk_score": _safe_int(score, 50),
                    "severity": sev_key,
                    "mitre_technique": item.get("mitre_technique") or item.get("mitre") or None,
                    "mitre_name": item.get("mitre_name") or None,
                    "related_process": None,
                    "related_ip": None,
                    "status": "Confirmed" if sev_key in ("critical", "high") else "Investigating",
                    "tags": [sev_key, "hash-analysis", "file-scan"],
                    "raw_log": json.dumps(item, indent=2, default=str)[:2000],
                    "parsed_fields": {
                        "File": str(file_path),
                        "Threat": str(threat),
                        "SHA256": item.get("sha256") or item.get("hash") or "N/A",
                        "Risk Score": str(score),
                    },
                    "ai_explanation": item.get("explanation") or item.get("analysis") or f"File hash analysis detected a {sev_key}-severity threat in {os.path.basename(str(file_path))}. {threat}",
                    "remediation": item.get("remediation") or [
                        f"Quarantine file: {file_path}",
                        "Run full system scan",
                        "Check for related persistence mechanisms",
                    ],
                })
                ev_counter += 1

    # ── 5b. Network Analyzer suspicious IPs ───────────────────────────────────
    net_data = _safe_load(NETWORK_ANALYSIS)
    if net_data is None:
        net_data = _get_report_section(r"Digital Evidence\Network Connections\external_connections.json")
    if net_data and isinstance(net_data, dict):
        suspicious = net_data.get("suspicious_ips") or net_data.get("alerts") or []
        for item in suspicious:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "medium").lower()
            ip = item.get("ip") or item.get("remote_ip") or item.get("dst_ip") or "unknown"
            desc = item.get("reason") or item.get("description") or f"Suspicious network connection to {ip}"
            score = item.get("risk_score") or item.get("score") or 0

            ev_id = f"EV-{ev_counter:03d}"
            evidence.append({
                "id": ev_id,
                "timestamp": item.get("timestamp") or _now_iso(),
                "source": "Network",
                "type": "Network Connection",
                "description": str(desc),
                "risk_score": _safe_int(score, 60),
                "severity": sev,
                "mitre_technique": item.get("mitre_technique") or "T1071.001",
                "mitre_name": item.get("mitre_name") or "Application Layer Protocol",
                "related_process": item.get("process") or item.get("process_name") or None,
                "related_ip": str(ip),
                "status": "Investigating",
                "tags": ["network", "suspicious-ip"],
                "raw_log": json.dumps(item, indent=2, default=str)[:2000],
                "parsed_fields": {
                    "Remote IP": str(ip),
                    "Protocol": item.get("protocol") or "TCP",
                    "Risk Score": str(score),
                },
                "ai_explanation": item.get("explanation") or str(desc),
                "remediation": item.get("remediation") or [
                    f"Block IP {ip} at firewall",
                    "Monitor for further communication",
                    "Check related processes",
                ],
            })
            ev_counter += 1

    # ── 5c. Memory Analysis findings ──────────────────────────────────────────
    mem_data = _safe_load(MEMORY_ANALYSIS)
    if mem_data is None:
        mem_data = _get_report_section(r"Evidence Analysis\memory_analysis\mem_report\mem_analysis_summary.json")
    if mem_data is None:
        # Use critical_threats memory_analysis section
        ma = crit_details.get("memory_analysis")
        if ma:
            mem_data = ma
    if mem_data and isinstance(mem_data, dict):
        for indicator_key, indicator_sev in [("critical_indicators", "critical"), ("high_indicators", "high")]:
            indicators = mem_data.get(indicator_key, [])
            for item in indicators:
                if not isinstance(item, dict):
                    continue
                ev_id = f"EV-{ev_counter:03d}"
                indicator_text = item.get("indicator") or item.get("name") or item.get("description") or ""
                ind_score = item.get("score") or item.get("risk_score") or 0

                evidence.append({
                    "id": ev_id,
                    "timestamp": _now_iso(),
                    "source": "Memory",
                    "type": "Memory Analysis",
                    "description": str(indicator_text),
                    "risk_score": _safe_int(ind_score) if ind_score else (95 if indicator_sev == "critical" else 80),
                    "severity": indicator_sev,
                    "mitre_technique": item.get("mitre") or "T1055",
                    "mitre_name": item.get("mitre_name") or "Process Injection",
                    "related_process": item.get("process") or None,
                    "related_ip": None,
                    "status": "Investigating",
                    "tags": ["memory", indicator_sev],
                    "raw_log": json.dumps(item, indent=2, default=str)[:2000],
                    "parsed_fields": {
                        "Indicator": str(indicator_text),
                        "Score": str(ind_score),
                        "Risk Level": mem_data.get("risk_level", "UNKNOWN"),
                    },
                    "ai_explanation": f"Memory analysis detected a {indicator_sev}-severity indicator: {indicator_text}",
                    "remediation": [
                        "Capture full memory dump for preservation",
                        "Investigate the affected process",
                        "Check for injected code",
                    ],
                })
                ev_counter += 1

    # ── 5d. Persistence Analysis findings ─────────────────────────────────────
    persist_data = _safe_load(PERSISTENCE_ANALYSIS)
    if persist_data is None:
        persist_data = _get_report_section(r"Evidence Analysis\persistence_analyzer\persistence_analysis.json")
    if persist_data:
        persist_items = []
        if isinstance(persist_data, dict):
            persist_items = (persist_data.get("detections") or persist_data.get("findings") or
                             persist_data.get("results") or persist_data.get("persistence_mechanisms") or [])
        elif isinstance(persist_data, list):
            persist_items = persist_data

        for item in persist_items:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or item.get("risk_level") or "medium").lower()
            desc = (item.get("description") or item.get("detail") or
                    item.get("name") or "Persistence mechanism detected")
            score = item.get("risk_score") or item.get("score") or 0

            ev_id = f"EV-{ev_counter:03d}"
            evidence.append({
                "id": ev_id,
                "timestamp": item.get("timestamp") or _now_iso(),
                "source": "Persistence",
                "type": "Persistence Mechanism",
                "description": str(desc),
                "risk_score": _safe_int(score, 75),
                "severity": sev,
                "mitre_technique": item.get("mitre_technique") or item.get("mitre") or "T1547.001",
                "mitre_name": item.get("mitre_name") or "Registry Run Keys",
                "related_process": item.get("process") or None,
                "related_ip": None,
                "status": "Confirmed",
                "tags": ["persistence", sev],
                "raw_log": json.dumps(item, indent=2, default=str)[:2000],
                "parsed_fields": {k: str(v) for k, v in item.items() if isinstance(v, (str, int, float))},
                "ai_explanation": item.get("explanation") or f"Persistence mechanism detected: {desc}",
                "remediation": item.get("remediation") or [
                    "Remove the persistence entry",
                    "Scan for related files",
                    "Check for reboot survival",
                ],
            })
            ev_counter += 1

    # ── 5e. Log Analysis incidents as evidence ────────────────────────────────
    log_data = _safe_load(LOG_ANALYSIS)
    if log_data is None:
        log_data = _get_report_section(r"Evidence Analysis\log Analysis\incidents.json")
    if log_data:
        log_items = []
        if isinstance(log_data, dict):
            log_items = (log_data.get("incidents") or log_data.get("alerts") or
                         log_data.get("findings") or [])
        elif isinstance(log_data, list):
            log_items = log_data

        for item in log_items:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "medium").lower()
            # Only promote high/critical log events to evidence
            if sev not in ("critical", "high"):
                continue

            desc = (item.get("description") or item.get("message") or
                    item.get("summary") or item.get("title") or "")
            score = item.get("risk_score") or item.get("score") or item.get("confidence_score") or 0

            ev_id = f"EV-{ev_counter:03d}"
            evidence.append({
                "id": ev_id,
                "timestamp": item.get("timestamp") or _now_iso(),
                "source": "Event Log",
                "type": "Windows Event Log",
                "description": str(desc),
                "risk_score": int(score) if score else (90 if sev == "critical" else 75),
                "severity": sev,
                "mitre_technique": item.get("mitre_technique") or item.get("mitre") or None,
                "mitre_name": item.get("mitre_name") or None,
                "related_process": item.get("process") or item.get("process_name") or None,
                "related_ip": item.get("source_ip") or item.get("ip") or None,
                "status": "Investigating",
                "tags": ["event-log", sev],
                "raw_log": json.dumps(item, indent=2, default=str)[:2000],
                "parsed_fields": {k: str(v) for k, v in item.items()
                                  if isinstance(v, (str, int, float)) and k not in ("id",)},
                "ai_explanation": item.get("explanation") or item.get("analysis") or str(desc),
                "remediation": item.get("remediation") or ["Investigate the event further"],
            })
            ev_counter += 1

    if evidence:
        _safe_write(DASH_DATA / "evidence.json", evidence)
    return len(evidence)


# ═══════════════════════════════════════════════════════════════════════════════
#  6. Correlation + IDE → dashboard/data/incidents.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_incidents() -> int:
    """Transform correlation engine + incident detection engine results to incidents."""
    incidents: List[Dict] = []
    inc_counter = 1

    # ── 6a. Correlation Engine ────────────────────────────────────────────────
    corr_data = _safe_load(CORR_ENGINE_OUTPUT)
    crit_data2 = _safe_load(CRITICAL_THREATS) or {}
    crit_details2 = crit_data2.get("details", {})
    if corr_data is None:
        ce2 = crit_details2.get("correlation_engine", {})
        if ce2 and (ce2.get("critical") or ce2.get("high")):
            all_t = ce2.get("critical", []) + ce2.get("high", [])
            corr_data = {"threats": all_t}
    if corr_data:
        threats = corr_data if isinstance(corr_data, list) else corr_data.get("threats", [])
        for item in threats:
            if not isinstance(item, dict):
                continue

            sev = str(item.get("severity") or "medium").lower()
            name = (item.get("name") or item.get("rule_id") or
                    item.get("scenario_name") or item.get("title") or "Correlated Threat")
            desc = (item.get("description") or item.get("summary") or
                    item.get("detail") or str(name))
            score = item.get("confidence_score") or item.get("score") or item.get("risk_score") or 0
            category = item.get("category") or item.get("classification") or item.get("type") or "Threat"

            # Build MITRE techniques list
            mitre_list = []
            mt = item.get("mitre_techniques") or item.get("mitre") or []
            if isinstance(mt, list):
                for t in mt:
                    if isinstance(t, dict):
                        mitre_list.append(t)
                    elif isinstance(t, str):
                        mitre_list.append({"id": t, "name": t, "tactic": "Unknown"})
            elif isinstance(mt, str):
                mitre_list.append({"id": mt, "name": mt, "tactic": "Unknown"})

            # Build attack timeline
            atk_timeline = []
            raw_timeline = item.get("timeline") or item.get("events") or item.get("attack_timeline") or []
            for step_idx, step in enumerate(raw_timeline, 1):
                if isinstance(step, dict):
                    atk_timeline.append({
                        "step": step_idx,
                        "time": step.get("time") or step.get("timestamp") or _now_iso(),
                        "event": step.get("event") or step.get("description") or "",
                        "severity": step.get("severity") or sev,
                        "evidence_id": step.get("evidence_id") or None,
                    })

            inc_id = f"INC-{inc_counter:03d}"
            incidents.append({
                "id": inc_id,
                "title": str(name),
                "status": "Investigating",
                "severity": sev,
                "classification": str(category),
                "attack_type": item.get("attack_type") or [str(category)],
                "timestamp": item.get("timestamp") or _now_iso(),
                "last_updated": _now_iso(),
                "affected_host": item.get("host") or item.get("affected_host") or "Analyzed System",
                "affected_user": item.get("user") or item.get("affected_user") or "SYSTEM",
                "mitre_techniques": mitre_list,
                "attack_timeline": atk_timeline,
                "correlated_evidence": item.get("evidence_ids") or item.get("correlated_evidence") or [],
                "summary": str(desc),
                "notes": "",
                "analyst": "AEGIS Correlation Engine",
            })
            inc_counter += 1

    # ── 6b. Incident Detection Engine ─────────────────────────────────────────
    ide_data = _safe_load(IDE_OUTPUT)
    if ide_data and isinstance(ide_data, dict):
        threats = ide_data.get("threats", [])
        for item in threats:
            if not isinstance(item, dict):
                continue

            sev = str(item.get("severity") or "medium").lower()
            name = (item.get("scenario_name") or item.get("source_name") or
                    item.get("name") or item.get("title") or "Detected Incident")
            desc = (item.get("description") or item.get("summary") or
                    item.get("detail") or str(name))
            score = item.get("confidence_score") or item.get("score") or 0
            category = item.get("category") or item.get("type") or "Incident"

            mitre_list = []
            mt = item.get("mitre_techniques") or item.get("mitre") or []
            if isinstance(mt, list):
                for t in mt:
                    if isinstance(t, dict):
                        mitre_list.append(t)
                    elif isinstance(t, str):
                        mitre_list.append({"id": t, "name": t, "tactic": "Unknown"})

            inc_id = f"INC-{inc_counter:03d}"
            incidents.append({
                "id": inc_id,
                "title": str(name),
                "status": "Active" if sev in ("critical", "high") else "Investigating",
                "severity": sev,
                "classification": str(category),
                "attack_type": item.get("attack_type") or [str(category)],
                "timestamp": item.get("timestamp") or _now_iso(),
                "last_updated": _now_iso(),
                "affected_host": item.get("host") or item.get("affected_host") or "Analyzed System",
                "affected_user": item.get("user") or item.get("affected_user") or "SYSTEM",
                "mitre_techniques": mitre_list,
                "attack_timeline": [],
                "correlated_evidence": item.get("evidence_ids") or [],
                "summary": str(desc),
                "notes": "",
                "analyst": "AEGIS Incident Detection Engine",
            })
            inc_counter += 1

    if incidents:
        _safe_write(DASH_DATA / "incidents.json", incidents)
    return len(incidents)


# ═══════════════════════════════════════════════════════════════════════════════
#  6.5. Risk Fusion Engine → dashboard/data/fusion.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_fusion() -> int:
    """Transform Risk Fusion Engine decisions for the dashboard."""
    data = _safe_load(FUSION_REPORT)
    if not data or not isinstance(data, dict):
        return 0

    decisions = data.get("decisions", [])
    if not decisions:
        return 0

    # We save these as a separate file for specific fusion views
    _safe_write(DASH_DATA / "fusion.json", decisions)

    # Also, we may want to append these to incidents or ensure they are reflected
    # In the dashboard's evidence view.
    return len(decisions)


# ═══════════════════════════════════════════════════════════════════════════════
#  7. Aggregate Events → dashboard/data/events.json (Master Event Stream)
# ═══════════════════════════════════════════════════════════════════════════════

def feed_events() -> int:
    """Create unified Master Event Stream from all analysis results."""
    events: List[Dict] = []
    
    # helper for master stream format
    def _add_event(ts, src, sev, ev_type, raw_data, norm_data):
        events.append({
            "event_id": _generate_event_id(str(ts), str(src), str(ev_type)),
            "timestamp": str(ts),
            "source": str(src),
            "severity": str(sev).lower(),
            "type": str(ev_type),
            "raw": raw_data,
            "normalized": norm_data
        })

    # System Scan Event
    scan_ts = _now_iso()
    _add_event(scan_ts, "system", "info", "scan", {}, {"message": "AEGIS Pipeline Scan Complete"})

    # Check Process events
    proc_raw = _safe_load(DASH_DATA / "process.json") or []
    for p in proc_raw:
        sev = p.get("severity", "low")
        ts = _coerce_ts(p.get("created_at", scan_ts))
        norm = {
            "title": f"{p.get('threat_level', 'Process').title()} Detected",
            "process": p.get("name"),
            "pid": p.get("pid")
        }
        _add_event(ts, "process", sev, "process_anomaly" if p.get("threat_level") in ["malicious", "suspicious"] else "process_info", p, norm)

    # Check Network events
    net_raw = _safe_load(DASH_DATA / "networks.json") or []
    for n in net_raw:
        sev = n.get("severity", "low")
        ts = _coerce_ts(n.get("created_at", scan_ts))
        norm = {
            "title": "Network Connection",
            "remote_ip": n.get("remote_ip"),
            "protocol": n.get("protocol")
        }
        _add_event(ts, "network", sev, "network_anomaly" if sev in ["high", "critical"] else "network_info", n, norm)

    # Check Log events
    log_raw = _safe_load(DASH_DATA / "logs.json") or []
    for l in log_raw:
        sev = l.get("severity", "info")
        ts = l.get("timestamp", scan_ts)
        norm = {
            "title": l.get("event_type", "Log Alert"),
            "message": l.get("message", "")
        }
        _add_event(ts, "log", sev, l.get("event_type", "log_event"), l, norm)

    # Missing Evidence directly loaded
    ev_raw = _safe_load(DASH_DATA / "evidence.json") or []
    for e in ev_raw:
        sev = e.get("severity", "info")
        ts = e.get("timestamp", scan_ts)
        src = str(e.get("source", "evidence")).lower()
        if "process" in src: cat = "process"
        elif "network" in src: cat = "network"
        elif "memory" in src: cat = "memory"
        elif "registry" in src or "persistence" in src: cat = "registry"
        else: cat = "evidence"
        
        norm = {
            "title": e.get("type", "Evidence Detected"),
            "message": e.get("description", "")
        }
        _add_event(ts, cat, sev, e.get("type", "evidence_finding").replace(" ", "_").lower(), e, norm)

    if events:
        _safe_write(DASH_DATA / "events.json", events)
    return len(events)



# ═══════════════════════════════════════════════════════════════════════════════
#  8. Summary Data → dashboard/data/summary.json (Final Verdict)
# ═══════════════════════════════════════════════════════════════════════════════

def feed_summary() -> int:
    """Calculate Final Verdict. Uses heuristic scoring."""
    crit_data    = _safe_load(CRITICAL_THREATS) or {}
    crit_details = crit_data.get("details", {})

    incidents              = _safe_load(DASH_DATA / "incidents.json") or []
    evidence               = _safe_load(DASH_DATA / "evidence.json") or []
    high_critical_incidents = [i for i in incidents if i.get("severity") in ("high", "critical")]
    high_critical_evidence  = [e for e in evidence if e.get("severity") in ("high", "critical")]

    total_score  = min(len(high_critical_incidents) * 150 + len(high_critical_evidence) * 85, 1000)
    _mem = crit_details.get("memory_analysis", {})
    if isinstance(_mem, list):  # aegis_cli may initialise this as [] before populating
        _mem = _mem[0] if _mem else {}
    mem_risk     = _safe_int(_mem.get("total_risk_score", 0))
    total_score  = min(total_score + mem_risk, 1000)

    # Try to get the Fused Risk Score (Intelligence Layer)
    fusion_data = _safe_load(FUSION_REPORT)
    source = "heuristic_fallback"
    if fusion_data and isinstance(fusion_data, dict):
        decisions = fusion_data.get("decisions", [])
        if decisions:
            # Take the max fusion score as the system-wide risk
            max_fusion = max((d.get("risk_score", 0) for d in decisions), default=0)
            # Normalize 0-100 score to 0-1000 for dashboard UI if needed, 
            # but dashboard seems to handle 0-100 or 0-1000 differently. 
            # Looking at line 953, it likes up to 1000.
            # However, fusion score is 0-100. Let's scale it.
            if max_fusion > 0:
                total_score = max_fusion * 10
                source = "risk_fusion_engine"

    if total_score >= 400 or high_critical_incidents:
        status, confidence = "COMPROMISED",   0.9 + min(total_score, 1000) / 10000.0
    elif total_score >= 100 or high_critical_evidence:
        status, confidence = "INVESTIGATING", 0.7
    else:
        status, confidence = "SECURE",        0.95

    attack_graph = []
    if status != "SECURE":
        if any("process"     in str(e.get("tags", [])) for e in evidence): attack_graph.append("Malicious Process Execution")
        if any("network"     in str(e.get("tags", [])) for e in evidence): attack_graph.append("External Command & Control (C2)")
        if any("memory"      in str(e.get("tags", [])) for e in evidence): attack_graph.append("Memory Injection/Evasion")
        if any("persistence" in str(e.get("tags", [])) for e in evidence): attack_graph.append("System Persistence Established")

    _safe_write(DASH_DATA / "summary.json", {
        "risk_score":   total_score,
        "status":       status,
        "confidence":   round(confidence, 2),
        "attack_graph": attack_graph,
        "generated_at": _now_iso(),
        "source":       source,
    })
    return 1

# ═══════════════════════════════════════════════════════════════════════════════
#  9. Scan Info metadata → dashboard/data/scan_info.json
# ═══════════════════════════════════════════════════════════════════════════════

def feed_scan_info(stats: Optional[Dict] = None):
    """Write metadata about the last AEGIS scan."""
    report = _safe_load(AEGIS_REPORT)
    meta = {}
    if report and isinstance(report, dict):
        meta = report.get("aegis_report_metadata", {})

    scan_info = {
        "scan_completed_at": _now_iso(),
        "collection_stats": meta.get("collection_stats") or (stats or {}).get("collection", {}),
        "analysis_stats": meta.get("analysis_stats") or (stats or {}).get("analysis", {}),
        "total_output_files": meta.get("total_output_files", 0),
        "pipeline_version": "AEGIS v2.0",
        "dashboard_feed_version": "1.0",
    }
    _safe_write(DASH_DATA / "scan_info.json", scan_info)


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════
#  File System Forensics → dashboard/data/file_forensics.json
# ═══════════════════════════════════════════════════════════════════════

def feed_file_forensics() -> int:
    """
    Transform File System Forensics analysis results for the dashboard.

    Reads:
      - Evidence Analysis/file_analysis/file_analysis_results.json
      - Digital Evidence/File System/cache/deleted_files.json   (for raw counts)

    Writes:
      - dashboard/data/file_forensics.json

    Also injects high/critical file forensics findings into the evidence feed
    so they surface in the Evidence tab alongside other analysis results.

    Returns the number of findings written.
    """
    analysis = _safe_load(FILE_FORENSICS_ANALYSIS)
    deleted  = _safe_load(FILE_DELETED)

    # ── Build summary widget data ─────────────────────────────────────────────
    findings: List[Dict] = []
    stats:    Dict       = {}
    overall:  str        = "UNKNOWN"

    if analysis and isinstance(analysis, dict):
        findings = analysis.get("findings", [])
        stats    = analysis.get("statistics", {})
        overall  = analysis.get("overall_risk", "UNKNOWN")

    del_total        = stats.get("total_deleted", 0)
    high_risk_del    = stats.get("high_risk_deleted", 0)
    sys_files_del    = stats.get("system_files_deleted", 0)
    log_files_del    = stats.get("log_files_deleted", 0)
    top_dirs: List   = stats.get("top_affected_dirs", [])
    ransomware       = analysis.get("ransomware_assessment", {}) if analysis else {}

    # Extract top deleted extensions from raw deleted records if available
    top_extensions: List[Dict[str, Any]] = []
    if deleted and isinstance(deleted, dict):
        ext_counter = {}
        for rec in deleted.get("deleted_files", []):
            ext = rec.get("extension", "").lower()
            if ext:
                ext_counter[ext] = ext_counter.get(ext, 0) + 1
        top_extensions = [{"extension": k, "count": v} for k, v in sorted(ext_counter.items(), key=lambda x: x[1], reverse=True)[:10]]

    # Fallback: pull raw count from deleted_files.json if analysis didn't load
    if del_total == 0 and deleted and isinstance(deleted, dict):
        del_total = deleted.get("total_deleted", 0)

    # ── Build deletion timeline (hourly buckets) ───────────────────────────────
    deletion_timeline: List[Dict] = []
    timeline_raw = analysis.get("timeline_reconstruction", []) if analysis else []
    hourly_counts: Dict[str, int] = {}
    for entry in timeline_raw:
        ts = entry.get("timestamp", "")
        if ts:
            hour_bucket = ts[:13] + ":00"   # "2026-04-26T22" → "2026-04-26T22:00"
            hourly_counts[hour_bucket] = hourly_counts.get(hour_bucket, 0) + 1
    for hour, count in sorted(hourly_counts.items()):
        deletion_timeline.append({"hour": hour, "count": count})

    # ── Build findings list for dashboard (cap at 100) ────────────────────────
    dashboard_findings: List[Dict] = []
    for i, finding in enumerate(findings[:100]):
        sev   = finding.get("severity", "medium")
        rule  = finding.get("rule", "")
        desc  = finding.get("description", "")
        count = finding.get("affected_count", 0)
        mitres = [
            m.get("id", "") for m in finding.get("mitre_techniques", [])
            if isinstance(m, dict)
        ]
        dashboard_findings.append({
            "id":             finding.get("finding_id", f"FA-{i+1:03d}"),
            "rule":           rule,
            "severity":       sev,
            "description":    desc[:300],
            "affected_count": count,
            "confidence":     finding.get("confidence", 0.7),
            "mitre_ids":      mitres,
            "timestamp":      finding.get("timeframe", {}).get("deleted_at")
                              or finding.get("timeframe", {}).get("start")
                              or _now_iso(),
        })

    # ── Write file_forensics.json ─────────────────────────────────────────────
    payload: Dict = {
        "generated_at":       _now_iso(),
        "overall_risk":       overall,
        "total_deleted":      del_total,
        "high_risk_deleted":  high_risk_del,
        "system_files_deleted": sys_files_del,
        "log_files_deleted":  log_files_del,
        "top_affected_dirs":  top_dirs[:10],
        "top_extensions":     top_extensions,
        "ransomware_assessment": ransomware,
        "deletion_timeline":  deletion_timeline,
        "findings":           dashboard_findings,
        "total_findings":     len(dashboard_findings),
    }
    _safe_write(DASH_DATA / "file_forensics.json", payload)

    # ── Inject critical/high findings into evidence.json ──────────────────────
    # We append to any already-written evidence file so the Evidence tab
    # shows file forensics findings alongside hash, memory, etc.
    high_findings = [
        f for f in findings
        if f.get("severity") in ("critical", "high")
    ]
    if high_findings:
        ev_path = DASH_DATA / "evidence.json"
        existing_ev: List[Dict] = []
        try:
            if ev_path.exists():
                with open(ev_path, "r", encoding="utf-8") as fh:
                    existing_ev = json.load(fh)
                if not isinstance(existing_ev, list):
                    existing_ev = []
        except Exception:
            existing_ev = []

        # Determine next ev_counter
        existing_ids = [
            int(e.get("id", "EV-0").split("-")[-1])
            for e in existing_ev
            if isinstance(e.get("id"), str) and e["id"].startswith("EV-")
        ]
        ev_counter = (max(existing_ids) + 1) if existing_ids else 1

        for finding in high_findings:
            rule    = finding.get("rule", "")
            sev     = finding.get("severity", "high")
            desc    = finding.get("description", "")
            mitres  = finding.get("mitre_techniques", [])
            first_m = mitres[0] if mitres else {}
            affected = finding.get("affected_files", [])

            existing_ev.append({
                "id":             f"EV-{ev_counter:03d}",
                "timestamp":      finding.get("timeframe", {}).get("deleted_at")
                                  or finding.get("timeframe", {}).get("start")
                                  or _now_iso(),
                "source":         "File System Forensics",
                "type":           rule.replace("_", " ").title(),
                "description":    desc[:300],
                "risk_score":     _safe_int(round(finding.get("confidence", 0.7) * 100)),
                "severity":       sev,
                "mitre_technique": first_m.get("id") if isinstance(first_m, dict) else None,
                "mitre_name":      first_m.get("name") if isinstance(first_m, dict) else None,
                "related_process": None,
                "related_ip":      None,
                "status":          "Confirmed" if sev == "critical" else "Investigating",
                "tags":            [sev, "file-forensics", rule],
                "raw_log":         json.dumps(finding, default=str)[:2000],
                "parsed_fields":   {
                    "Rule":           rule,
                    "Affected Files": str(len(affected)),
                    "Confidence":     str(finding.get("confidence", 0.7)),
                },
                "ai_explanation":  desc,
                "remediation": [
                    "Investigate the deleted files immediately",
                    "Check for associated running processes",
                    "Review Windows Event Logs for deletion events (ID 4663)",
                    "Isolate the system if ransomware indicators are present",
                ],
            })
            ev_counter += 1

        _safe_write(ev_path, existing_ev)

    return len(dashboard_findings)


def feed_dashboard(stats: Optional[Dict] = None, verbose: bool = True) -> Dict[str, int]:
    """
    Run all feed transformers. Returns a dict of {entity: count_of_items}.
    """
    DASH_DATA.mkdir(parents=True, exist_ok=True)

    results: Dict[str, int] = {}

    feeds = [
        ("process",         feed_processes),
        ("networks",        feed_networks),
        ("logs",            feed_logs),
        ("timeline",        feed_timeline),
        ("evidence",        feed_evidence),
        ("incidents",       feed_incidents),
        ("fusion",          feed_fusion),
        ("events",          feed_events),
        ("summary",         feed_summary),
        # File System Forensics ─ runs AFTER evidence so it can append to it
        ("file_forensics",  feed_file_forensics),
    ]

    for name, func in feeds:
        try:
            count = func()
            results[name] = count
            if verbose:
                status = f"\u2713 {count} items" if count > 0 else "— no data"
                print(f"  [{name:>10}]  {status}")
        except Exception as exc:
            results[name] = 0
            if verbose:
                print(f"  [{name:>10}]  \u2717 Error: {exc}")

    # Write scan info
    try:
        feed_scan_info(stats)
        if verbose:
            print(f"  [{'scan_info':>10}]  \u2713 metadata saved")
    except Exception as exc:
        if verbose:
            print(f"  [{'scan_info':>10}]  \u2717 Error: {exc}")

    return results


# ─── CLI entrypoint ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="AEGIS Dashboard Feed — transform analysis results for the dashboard"
    )
    parser.add_argument("--launch", action="store_true",
                        help="After feeding data, start dashboard server and open browser")
    parser.add_argument("--port", type=int, default=5000,
                        help="Port for the dashboard server (default: 5000)")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  AEGIS Dashboard Feed")
    print("=" * 60)
    print(f"  Scanning analysis outputs...\n")

    results = feed_dashboard(verbose=True)

    total = sum(results.values())
    print(f"\n  Total items fed to dashboard: {total}")
    print("=" * 60)

    if args.launch:
        import subprocess
        import webbrowser

        dash_app = ROOT / "dashboard" / "app.py"
        print(f"\n  Starting dashboard server on port {args.port} ...")
        proc = subprocess.Popen(
            [sys.executable, str(dash_app)],
            cwd=str(ROOT / "dashboard"),
        )
        time.sleep(2)
        url = f"http://localhost:{args.port}"
        print(f"  Opening {url} in browser ...")
        webbrowser.open(url)
        print(f"  Dashboard PID: {proc.pid} — press Ctrl+C to stop\n")
        try:
            proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            print("\n  Dashboard stopped.")

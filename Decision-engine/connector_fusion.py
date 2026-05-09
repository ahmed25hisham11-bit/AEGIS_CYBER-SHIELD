#!/usr/bin/env python3
"""
connector_fusion.py — AEGIS Risk Fusion Engine
==========================================
Aggregates findings from all AEGIS forensic modules and feeds them 
into the Risk Fusion Engine.
"""

import json
import os
import sys
import uuid
from pathlib import Path
from datetime import datetime, timezone
import socket

# ── Paths & Setup ───────────────────────────────────────────────────────────
ROOT = Path(__file__).parent.resolve()
sys.path.append(str(ROOT))

try:
    from aegis.decision_engine import create_engine
except ImportError:
    print("Error: Could not import aegis.decision_engine. Ensure 'aegis' folder is present.")
    sys.exit(1)

AEGIS_ROOT = ROOT.parent
EA_ROOT = AEGIS_ROOT / "Evidence Analysis"
DE_ROOT = AEGIS_ROOT / "Digital Evidence"
CL_ROOT = AEGIS_ROOT / "classification"

FINDINGS_PATHS = {
    "correlation": CL_ROOT / "correlation_engine" / "correlation_engine" / "output" / "threat_report.json",
    "incident": CL_ROOT / "incident_detection_engine" / "output" / "threat_report.json",
    "hash": EA_ROOT / "hash analyzer" / "analysis_results.json",
    "process": EA_ROOT / "process analysis" / "analysis_results.json",
    "timeline": EA_ROOT / "timeline analysis" / "advanced_analyzed_timeline.json",
    "log": EA_ROOT / "log Analysis" / "incidents.json",
    "memory": EA_ROOT / "memory_analysis" / "mem_report" / "mem_analysis_summary.json",
    "persistence": EA_ROOT / "persistence_analyzer" / "persistence_analysis.json",
    # ── File System Forensics (Phase 7 integration) ─────────────────────
    "file_analysis": EA_ROOT / "file_analysis" / "file_analysis_results.json",
    # ── Advanced AI Engine (Phase 10 integration) ───────────────────────
    "ai_engine": AEGIS_ROOT / "AI_AEGIS_Final" / "classification_report.json",
}

def load_json(path: Path):
    if not path.exists(): return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except: return None

# ── Mapping Logic ───────────────────────────────────────────────────────────

def get_normalized_events() -> list:
    """Read all finding files and convert them into DecisionEngine events."""
    events = []
    
    # Fallback host
    local_host = socket.gethostname()
    
    def add_event(evt: dict, confidence: float = 0.5):
        # Ensure event_id and timestamp are present to conform strictly to EventProcessor schema
        if "event_id" not in evt:
            evt["event_id"] = f"EVT-{str(uuid.uuid4())[:8].upper()}"
        if "timestamp" not in evt or not evt["timestamp"]:
            evt["timestamp"] = datetime.now(timezone.utc).isoformat()
        if "host" not in evt or evt["host"] == "unknown":
            evt["host"] = local_host
        if "metadata" not in evt:
            evt["metadata"] = {}
        
        evt["metadata"]["confidence"] = confidence
        events.append(evt)

    # 1. Incident Detection Engine (IDE) — Highest Signal
    ide = load_json(FINDINGS_PATHS["incident"])
    if ide:
        for t in ide.get("threats", []):
            add_event({
                "host": t.get("host", "unknown"),
                "event_type": "ransomware_activity" if "ransomware" in str(t).lower() else "defense_evasion",
                "timestamp": t.get("timestamp"),
                "user": t.get("user", "SYSTEM"),
                "process": t.get("process", "unknown_process"),
                "metadata": {"source": "IDE", "details": t}
            }, confidence=0.95)

    corr = load_json(FINDINGS_PATHS["correlation"])
    if corr:
        threats = corr if isinstance(corr, list) else corr.get("threats", [])
        for t in threats:
            raw = str(t).lower()
            if "ransomware" in raw or "encrypt" in raw:
                etype = "ransomware_activity"
            elif "lateral" in raw or "pass the hash" in raw or "wmi" in raw:
                etype = "lateral_movement"
            elif "brute" in raw or "password spray" in raw:
                etype = "brute_force"
            elif "persist" in raw or "registry run" in raw or "scheduled task" in raw:
                etype = "persistence"
            elif "credential" in raw or "lsass" in raw or "mimikatz" in raw or "kerberos" in raw:
                etype = "credential_dump"
            elif "inject" in raw or "hollowing" in raw:
                etype = "reflective_dll_injection"
            elif "exfil" in raw or "c2" in raw or "beacon" in raw:
                etype = "defense_evasion"
            else:
                etype = "defense_evasion"
            add_event({
                "host": t.get("host", "unknown"),
                "event_type": etype,
                "timestamp": t.get("timestamp"),
                "user": t.get("user", "unknown"),
                "process": t.get("process_name", t.get("process", "unknown")),
                "metadata": {"source": "Correlation", "details": t}
            }, confidence=0.85)

    # 3. Hash Analysis
    hash_res = load_json(FINDINGS_PATHS["hash"])
    if hash_res:
        for sev in ["critical", "high"]:
            for t in hash_res.get("threats_by_severity", {}).get(sev, []):
                add_event({
                    "host": t.get("host", "unknown"), # Extract host if possible
                    "event_type": "defense_evasion",
                    "process": t.get("file"),
                    "metadata": {"source": "Hash", "details": t}
                }, confidence=0.7)

    # 4. Memory Analysis
    mem = load_json(FINDINGS_PATHS["memory"])
    if mem:
        for ind in mem.get("critical_indicators", []) + mem.get("high_indicators", []):
            text = ind.get("indicator", "").lower()
            etype = "defense_evasion"
            if "lsass" in text or "credential" in text: etype = "credential_dump"
            elif "ransomware" in text: etype = "ransomware_activity"
            elif "dll" in text or "appdata" in text: etype = "reflective_dll_injection"  # Maps to T1574 conceptually
            
            add_event({
                "host": mem.get("host", "unknown"), 
                "event_type": etype,
                "process": ind.get("process", "unknown"),
                "metadata": {"source": "Memory", "details": ind, "mitre_mapping": "T1574" if etype == "reflective_dll_injection" else None}
            }, confidence=0.90)

    # 5. Persistence Analysis
    pers = load_json(FINDINGS_PATHS["persistence"])
    if pers:
        items = pers if isinstance(pers, list) else pers.get("results", [])
        for p in items:
            add_event({
                "host": p.get("host", "unknown"),
                "event_type": "persistence",
                "process": p.get("process"),
                "metadata": {"source": "Persistence", "details": p}
            }, confidence=0.8)

    # 6. Log Analysis
    logs = load_json(FINDINGS_PATHS["log"])
    if logs:
        items = logs.get("incidents", []) if isinstance(logs, dict) else logs
        for l in items:
            raw_log = str(l).lower()
            if "brute" in raw_log or "password spray" in raw_log or "logon failure" in raw_log:
                etype = "brute_force"
            elif "ransomware" in raw_log:
                etype = "ransomware_activity"
            elif "rdp" in raw_log or "lateral" in raw_log:
                etype = "lateral_movement"
            elif "persist" in raw_log or "scheduled task" in raw_log or "run key" in raw_log:
                etype = "persistence"
            elif "credential" in raw_log or "lsass" in raw_log:
                etype = "credential_dump"
            else:
                etype = "failed_login"
            add_event({
                "host": l.get("host", "unknown"),
                "event_type": etype,
                "timestamp": l.get("timestamp"),
                "source_ip": l.get("source_ip", "unknown"),
                "user": l.get("user", "unknown"),
                "metadata": {"source": "Log", "details": l}
            }, confidence=0.75)

    # 7. File System Forensics ────────────────────────────────────────────
    # Maps each file forensics rule to the appropriate DecisionEngine event_type
    FILE_RULE_TO_EVENT = {
        "mass_file_deletion":   "mass_file_deletion",
        "system_file_deletion": "indicator_removal",
        "log_file_deletion":    "indicator_removal",
        "shadow_copy_deletion": "ransomware_activity",
        "executable_deletion":  "indicator_removal",
        "high_entropy_deleted": "defense_evasion",
        "recent_mass_creation": "ransomware_activity",
    }
    file_res = load_json(FINDINGS_PATHS["file_analysis"])
    if file_res:
        overall_risk = file_res.get("overall_risk", "LOW")
        for finding in file_res.get("findings", []):
            rule       = finding.get("rule", "")
            severity   = finding.get("severity", "medium")
            confidence = finding.get("confidence", 0.70)
            etype      = FILE_RULE_TO_EVENT.get(rule, "defense_evasion")

            # Boost confidence when overall risk is CRITICAL
            if overall_risk == "CRITICAL":
                confidence = min(confidence + 0.10, 1.0)

            add_event({
                "host":       local_host,
                "event_type": etype,
                "timestamp":  finding.get("timeframe", {}).get("deleted_at") or
                              finding.get("timeframe", {}).get("start"),
                "user":       "SYSTEM",
                "process":    "file_system",
                "metadata": {
                    "source":          "FileSystemForensics",
                    "rule":            rule,
                    "finding_id":      finding.get("finding_id"),
                    "affected_count":  finding.get("affected_count", 0),
                    "description":     finding.get("description", ""),
                    "mitre_techniques": finding.get("mitre_techniques", []),
                    "details":         finding,
                },
            }, confidence=confidence)

    # 8. Advanced AI Engine (Phase 10)
    ai_res = load_json(FINDINGS_PATHS["ai_engine"])
    if ai_res:
        for res in ai_res:
            if res.get("status") == "success" and res.get("classification") == "malware":
                confidence = float(res.get("confidence", 0.85))
                mtype = str(res.get("malware_type", "")).lower()
                
                # Map malware type to event_type
                if "ransomware" in mtype:
                    etype = "ransomware_activity"
                elif "trojan" in mtype or "backdoor" in mtype or "dropper" in mtype:
                    etype = "defense_evasion"
                elif "stealer" in mtype or "spyware" in mtype or "credential" in mtype:
                    etype = "credential_dump"
                elif "worm" in mtype:
                    etype = "lateral_movement"
                else:
                    etype = "defense_evasion"
                    
                add_event({
                    "host": local_host,
                    "event_type": etype,
                    "process": res.get("file", "unknown"),
                    "metadata": {
                        "source": "Advanced AI",
                        "malware_type": res.get("malware_type"),
                        "hash": res.get("hash"),
                        "details": res
                    }
                }, confidence=confidence)

    # ── Event Deduplication ───────────────────────────────────────────────────
    # Prevents the same logical event from being counted twice (e.g. if a
    # deleted file appears in both Recycle Bin and MFT records) which would
    # artificially inflate the risk score sent to the AI engine.
    #
    # Deduplication key = (event_type, process/file, truncated-hour timestamp)
    # Within the same key, keep the highest-confidence copy.
    deduped: dict = {}
    for evt in events:
        etype   = evt.get("event_type", "")
        process = evt.get("process", evt.get("process_name", ""))
        ts      = (evt.get("timestamp") or "")[:13]   # truncate to hour
        key     = f"{etype}||{process}||{ts}"
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = evt
        else:
            # Keep higher-confidence copy
            existing_conf = existing.get("metadata", {}).get("confidence", 0.0)
            new_conf      = evt.get("metadata", {}).get("confidence", 0.0)
            if new_conf > existing_conf:
                deduped[key] = evt

    events_out = list(deduped.values())
    return events_out

# ── Dashboard Auto-Embed (Option B) ─────────────────────────────────────────

TEMPLATE_HTML = ROOT / "attack_graph.html"
# Save the live graph directly into the dashboard folder so the dashboard iframe can load it
DASHBOARD_OUT = AEGIS_ROOT / "dashboard" / "attack_graph_live.html"

def embed_dashboard(summary: dict) -> None:
    """
    Reads attack_graph.html template, replaces __AEGIS_FUSION_DATA__ with
    the real JSON payload, and writes attack_graph_live.html — ready to open
    in any browser with no server needed.
    """
    if not TEMPLATE_HTML.exists():
        print(f" [!] Dashboard template not found at {TEMPLATE_HTML.name} — skipping embed.")
        return

    try:
        html = TEMPLATE_HTML.read_text(encoding="utf-8")
        payload = json.dumps(summary, indent=2, ensure_ascii=False, default=str)
        html    = html.replace("__AEGIS_FUSION_DATA__", payload)
        DASHBOARD_OUT.write_text(html, encoding="utf-8")
        print(f" [OK] Dashboard: {DASHBOARD_OUT}")
    except Exception as exc:
        print(f" [!] Dashboard embed failed: {exc}")


# ── Main Execution ──────────────────────────────────────────────────────────

def main():
    print("┌──────────────────────────────────────────────┐")
    print("│  AEGIS Risk Fusion Engine Connector          │")
    print("└──────────────────────────────────────────────┘")

    output_dir = ROOT / "cache"
    output_dir.mkdir(parents=True, exist_ok=True)

    engine = create_engine(output_dir=output_dir)

    raw_events = get_normalized_events()
    if not raw_events:
        print(" [!] No analysis findings found to process.")
        return

    print(f" [+] Found {len(raw_events)} finding(s). Orchestrating fusion...")

    # Process batch
    decisions = engine.analyze_batch(raw_events)

    # Save JSON report
    summary_path = output_dir / "fusion_report.json"
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_events": len(raw_events),
        "decisions": [d.to_dict() for d in decisions],
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f" [OK] Processed {len(decisions)} events with risk scores.")
    print(f" [OK] Fusion report: {summary_path}")

    # ── Option B: auto-embed JSON into dashboard HTML ────────────────
    embed_dashboard(summary)


if __name__ == "__main__":
    main()

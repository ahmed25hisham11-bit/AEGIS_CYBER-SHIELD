"""
rebuild_dataset.py — Production-Grade AEGIS XDR Dataset Builder
================================================================

Implements sequence-level labeling with realistic attack kill-chains.

Key principles:
  1. Sequence-level labels (not event-level) -> LSTM learns patterns
  2. Realistic attack sequences following MITRE ATT&CK kill-chain stages
  3. Noisy mitre_risk -> no feature leakage / shortcut learning
  4. Multi-condition attack detection (escalation + lateral + persistence)
  5. Balanced class distribution with realistic noise

Output: aegis/ai_risk_engine/botsv3_clean.json

Usage:
    set PYTHONPATH=.;%PYTHONPATH%
    python aegis/ai_risk_engine/rebuild_dataset.py
"""

import json
import re
import os
import random
import sys
from pathlib import Path
from collections import Counter
from typing import List, Dict, Any

random.seed(42)

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR    = Path(__file__).parent
INPUT_FILE  = BASE_DIR / "botsv3_training_data.json"
OUTPUT_FILE = BASE_DIR / "botsv3_clean.json"

# ─── Environment constants ────────────────────────────────────────────────────
HOSTS = [
    "DESKTOP-WIN10-01", "DESKTOP-WIN10-02", "SERVER-DC-01",
    "LAPTOP-HR-03",     "WORKSTATION-IT-05"
]

VALID_HIVES = {"HKLM", "HKCU", "HKCR", "HKU", "HKCC"}

# MITRE technique -> registry hive mapping
MITRE_TO_HIVE = {
    "T1059": "HKLM", "T1547": "HKLM", "T1112": "HKCU",
    "T1012": "HKLM", "T1036": "HKCU", "T1055": "HKLM",
    "T1003": "HKCU", "T1021": "HKLM",
}

# Known attack processes
ATTACK_PROCS = {
    "cmd.exe", "powershell.exe", "wmic.exe", "mshta.exe",
    "regsvr32.exe", "rundll32.exe", "cscript.exe", "wscript.exe",
    "certutil.exe", "bitsadmin.exe", "psexec.exe", "net.exe",
    "sc.exe", "schtasks.exe", "at.exe", "msiexec.exe",
}

# Suspicious-but-not-attack processes
SUSPICIOUS_PROCS = {
    "reg.exe", "ping.exe", "nslookup.exe", "ipconfig.exe",
    "whoami.exe", "tasklist.exe", "netstat.exe", "systeminfo.exe",
    "findstr.exe", "xcopy.exe", "robocopy.exe",
}

# Normal benign processes
NORMAL_PROCS = [
    "explorer.exe", "svchost.exe", "lsass.exe", "services.exe",
    "spoolsv.exe", "taskhostw.exe", "ctfmon.exe", "dllhost.exe",
    "searchindexer.exe", "winlogon.exe", "dwm.exe", "csrss.exe",
    "audiodg.exe", "wuauclt.exe", "backgroundtaskhost.exe",
]

NORMAL_OPS    = ["file_read", "registry_read", "network_listen", "process_start"]
ATTACK_OPS    = ["process_inject", "file_write", "registry_write", "network_connect", "privilege_escalate"]
LATERAL_PORTS = [445, 3389, 135, 139]
C2_PORTS      = [4444, 1337, 8080, 8443, 443]


# ==============================================================================
# SECTION 1 — String Cleaning
# ==============================================================================

def clean_string(s: str) -> str:
    s = str(s)
    s = re.sub(r"^['\">]+", "", s)
    s = re.sub(r"/?>.*$", "", s)
    s = re.sub(r"ID='[^']*'", "", s)
    return s.strip() or "UNKNOWN"


def extract_process_name(raw: str) -> str:
    cleaned = clean_string(raw)
    basename = os.path.basename(cleaned.replace("\\\\", "\\"))
    return basename.lower() if basename else "unknown.exe"


def fix_registry_hive(raw: str) -> str:
    raw = str(raw).strip().upper()
    if raw in VALID_HIVES:
        return raw
    # MITRE technique mistakenly placed in hive field
    m = re.match(r"T(\d{4})", raw)
    if m:
        return MITRE_TO_HIVE.get(f"T{m.group(1)}", "HKLM")
    for hive in VALID_HIVES:
        if hive in raw:
            return hive
    return "HKLM"


# ==============================================================================
# SECTION 2 — Noisy mitre_risk (anti-leakage)
# ==============================================================================

def compute_noisy_mitre_risk(proc: str, is_cmd: float, port: float) -> float:
    """
    Compute mitre_risk with deliberate noise so the model cannot shortcut.
    Signal is present but not deterministic.
    """
    base = random.uniform(0.0, 0.2)   # background noise for every event

    if proc in ATTACK_PROCS:
        base += random.uniform(0.3, 0.5)   # signal + ~20% variance
    elif proc in SUSPICIOUS_PROCS:
        base += random.uniform(0.1, 0.3)

    if is_cmd:
        base += random.uniform(0.05, 0.2)

    if port in C2_PORTS:
        base += random.uniform(0.1, 0.25)
    elif port in LATERAL_PORTS:
        base += random.uniform(0.05, 0.15)

    # Inject random false positives / false negatives
    if random.random() < 0.08:          # 8% chance: benign event gets high score
        base += random.uniform(0.3, 0.5)
    if random.random() < 0.05:          # 5% chance: attack event gets low score
        base = random.uniform(0.0, 0.15)

    return round(min(base, 1.0), 4)


# ==============================================================================
# SECTION 3 — Kill-Chain Stage Definitions
# ==============================================================================
#
#  A "sequence" is a list of events for one session.
#  Sequence label is determined by what STAGES are present.
#
#  Attack stages (MITRE ATT&CK):
#    recon -> initial_access -> execution -> escalation -> lateral -> persistence -> exfil
#
#  Label rules:
#    Normal      -> zero or one recon stage, no attack stages
#    Suspicious  -> one attack-adjacent stage (execution or recon only)
#    Critical    -> two or more of: escalation / lateral / persistence / exfil

STAGE_PROCS = {
    "recon":           ["nslookup.exe", "ping.exe", "ipconfig.exe", "whoami.exe", "systeminfo.exe"],
    "execution":       ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe"],
    "escalation":      ["mshta.exe", "regsvr32.exe", "rundll32.exe"],
    "lateral":         ["net.exe", "sc.exe", "psexec.exe", "wmic.exe"],
    "persistence":     ["schtasks.exe", "reg.exe", "msiexec.exe"],
    "exfil":           ["certutil.exe", "bitsadmin.exe"],
}

STAGE_OPS = {
    "recon":           "network_connect",
    "execution":       "process_start",
    "escalation":      "privilege_escalate",
    "lateral":         "network_connect",
    "persistence":     "registry_write",
    "exfil":           "file_write",
}

STAGE_PORTS = {
    "recon":       0,
    "execution":   0,
    "escalation":  0,
    "lateral":     445,
    "persistence": 0,
    "exfil":       443,
}


def sequence_label_from_stages(stages_present: set) -> int:
    """
    Sequence-level label from which kill-chain stages are present.
      Critical (2): escalation + lateral, or persistence + exfil, or 3+ attack stages
      Suspicious (1): execution only, or recon + one attack stage
      Normal (0): recon only, or nothing
    """
    critical_stages = {"escalation", "lateral", "persistence", "exfil"}
    present_critical = stages_present & critical_stages

    if len(present_critical) >= 2:
        return 2   # Critical: multi-stage attack chain

    if "escalation" in stages_present or "exfil" in stages_present:
        return 2   # Single dangerous stage = Critical

    if "execution" in stages_present or "lateral" in stages_present or "persistence" in stages_present:
        return 1   # Suspicious

    return 0  # Normal / recon noise


# ==============================================================================
# SECTION 4 — Sequence Generators
# ==============================================================================

def _make_event(
    proc: str,
    operation: str,
    port: float = 0.0,
    is_cmd: float = 0.0,
    is_sus_ip: float = 0.0,
    host: str = "DESKTOP-WIN10-01",
    time_base: float = 0.0,
) -> Dict[str, Any]:
    """Build a single clean event dict."""
    mitre_risk = compute_noisy_mitre_risk(proc, is_cmd, port)
    return {
        "event_id":           str(random.choice([4688, 4624, 7045, 4720, 4625])),
        "process_name":       proc,
        "operation":          operation,
        "access_level":       random.choice(["standard", "elevated", "system"]),
        "file_type":          random.choice(["exe", "dll", "ps1", "bat", "log", "tmp"]),
        "registry_hive":      random.choice(["HKLM", "HKCU"]),
        "frequency_count":    float(random.randint(1, 30)),
        "process_parent_id":  float(random.randint(100, 9000)),
        "network_port":       port,
        "file_size":          float(random.randint(0, 2_000_000)),
        "time_delta":         round(time_base + random.uniform(0.01, 2.0), 4),
        "is_suspicious_ip":   is_sus_ip,
        "is_cmd_shell":       is_cmd,
        "mitre_risk":         mitre_risk,
        "host":               host,
        "label":              -1,   # will be overridden at sequence level
    }


def make_normal_sequence(length: int = 30, host: str = "DESKTOP-WIN10-01") -> List[Dict]:
    """Pure background noise: no attack stages."""
    events = []
    for i in range(length):
        proc = random.choice(NORMAL_PROCS)
        op   = random.choice(NORMAL_OPS)
        events.append(_make_event(proc, op, port=random.choice([80, 443, 53, 0]),
                                  host=host, time_base=float(i)))
    # Optionally add one recon step (benign curiosity, still Normal)
    if random.random() < 0.3:
        recon_proc = random.choice(STAGE_PROCS["recon"])
        events.insert(random.randint(0, len(events)),
                      _make_event(recon_proc, "network_connect", host=host))
    return events


def make_suspicious_sequence(length: int = 30, host: str = "DESKTOP-WIN10-01") -> List[Dict]:
    """
    Contains execution stage or a single suspicious indicator.
    No escalation / lateral / persistence / exfil -> label = Suspicious.
    """
    events = []
    # Benign prefix
    for i in range(length // 2):
        proc = random.choice(NORMAL_PROCS)
        events.append(_make_event(proc, random.choice(NORMAL_OPS), host=host, time_base=float(i)))

    # Add recon
    for _ in range(random.randint(1, 3)):
        proc = random.choice(STAGE_PROCS["recon"])
        events.append(_make_event(proc, "network_connect", host=host))

    # Add execution (but NOT escalation)
    for _ in range(random.randint(1, 4)):
        proc = random.choice(STAGE_PROCS["execution"])
        events.append(_make_event(proc, "process_start", is_cmd=1.0, host=host))

    # Benign suffix
    for i in range(length // 4):
        proc = random.choice(NORMAL_PROCS)
        events.append(_make_event(proc, random.choice(NORMAL_OPS), host=host))

    random.shuffle(events)   # Mix stages for realism
    return events


def make_attack_sequence(
    stages: List[str],
    length: int = 40,
    host: str = "DESKTOP-WIN10-01",
) -> List[Dict]:
    """
    Realistic multi-stage kill-chain sequence.
    stages: subset of ['recon', 'execution', 'escalation', 'lateral', 'persistence', 'exfil']
    """
    events = []

    # Benign cover traffic (attacker blends in)
    cover_count = random.randint(5, 15)
    for i in range(cover_count):
        proc = random.choice(NORMAL_PROCS)
        events.append(_make_event(proc, random.choice(NORMAL_OPS), host=host, time_base=float(i)))

    # Ordered attack stages
    for stage in stages:
        stage_procs = STAGE_PROCS.get(stage, ["cmd.exe"])
        stage_op    = STAGE_OPS.get(stage, "process_start")
        stage_port  = float(STAGE_PORTS.get(stage, 0))
        stage_count = random.randint(2, 6)

        for _ in range(stage_count):
            proc      = random.choice(stage_procs)
            is_cmd    = 1.0 if proc in ATTACK_PROCS else 0.0
            is_sus_ip = 1.0 if stage in ("lateral", "exfil") and random.random() > 0.4 else 0.0
            events.append(_make_event(
                proc, stage_op,
                port=stage_port, is_cmd=is_cmd, is_sus_ip=is_sus_ip,
                host=host,
            ))

        # Interleave normal events between stages (camouflage)
        if random.random() < 0.5:
            proc = random.choice(NORMAL_PROCS)
            events.append(_make_event(proc, random.choice(NORMAL_OPS), host=host))

    # Pad to target length with benign events
    while len(events) < length:
        proc = random.choice(NORMAL_PROCS)
        events.append(_make_event(proc, random.choice(NORMAL_OPS), host=host))

    return events[:length]


# ==============================================================================
# SECTION 5 — Sequence-level labeling & flattening
# ==============================================================================

def assign_sequence_label(events: List[Dict]) -> int:
    """Determine the sequence label from stages present in the event list."""
    stages_found = set()
    for e in events:
        proc = e.get("process_name", "")
        for stage, stage_procs in STAGE_PROCS.items():
            if proc in stage_procs:
                stages_found.add(stage)
    return sequence_label_from_stages(stages_found)


def flatten_sequences_to_events(
    sequences: List[List[Dict]],
    labels: List[int],
) -> List[Dict]:
    """
    Apply sequence-level label to all events in the sequence, then flatten.
    """
    all_events = []
    for seq_events, seq_label in zip(sequences, labels):
        for event in seq_events:
            event["label"] = seq_label
        all_events.extend(seq_events)
    return all_events


# ==============================================================================
# SECTION 6 — Clean the raw BOTS v3 events
# ==============================================================================

def clean_raw_events(raw_data: List[Dict], host_count: int = 5) -> List[Dict]:
    """Clean and normalize the 100k raw BOTS v3 events."""
    cleaned = []
    for idx, event in enumerate(raw_data):
        host      = HOSTS[idx % host_count]
        proc_name = extract_process_name(event.get("process_name", ""))
        reg_hive  = fix_registry_hive(event.get("registry_hive", ""))
        is_cmd    = float(event.get("is_cmd_shell", 0))
        port      = float(event.get("network_port", 0))
        mitre_risk = compute_noisy_mitre_risk(proc_name, is_cmd, port)

        cleaned.append({
            "event_id":           str(event.get("event_id", "0")),
            "process_name":       proc_name,
            "operation":          event.get("operation", "unknown"),
            "access_level":       clean_string(event.get("access_level", "")),
            "file_type":          event.get("file_type", "unknown"),
            "registry_hive":      reg_hive,
            "frequency_count":    float(event.get("frequency_count", 1.0)),
            "process_parent_id":  float(event.get("process_parent_id", 0.0)),
            "network_port":       port,
            "file_size":          float(event.get("file_size", 0.0)),
            "time_delta":         float(event.get("time_delta", 0.0)),
            "is_suspicious_ip":   float(event.get("is_suspicious_ip", 0.0)),
            "is_cmd_shell":       is_cmd,
            "mitre_risk":         mitre_risk,   # recomputed with noise
            "host":               host,
            "label":              -1,            # will be set at sequence level
        })

        if (idx + 1) % 20_000 == 0:
            print(f"      Cleaned {idx + 1:,} / {len(raw_data):,} ...")

    return cleaned


def weighted_sequence_label(chunk: List[Dict]) -> int:
    """
    Sequence-level label using weighted mitre_risk score + attack-ratio.

    Decision table:
      avg_risk > 0.7   OR attack_ratio >= 0.6  -> 2 (Critical)
      avg_risk > 0.3   OR (attack+sus) >= 0.2  -> 1 (Suspicious)
      otherwise                                 -> 0 (Normal)

    This prevents the model from learning any single-feature shortcut.
    """
    n = len(chunk)
    if n == 0:
        return 0

    # Primary signal: average mitre_risk across sequence (noisy but directional)
    avg_risk = sum(float(e.get("mitre_risk", 0.0)) for e in chunk) / n

    # Secondary signal: fraction of attack/suspicious processes present
    attack_count     = sum(1 for e in chunk if e.get("process_name", "") in ATTACK_PROCS)
    suspicious_count = sum(1 for e in chunk if e.get("process_name", "") in SUSPICIOUS_PROCS)
    attack_ratio     = attack_count / n
    sus_ratio        = suspicious_count / n

    # Tertiary signal: kill-chain stage detection (structural pattern)
    stages_found = set()
    for e in chunk:
        proc = e.get("process_name", "")
        for stage, stage_procs in STAGE_PROCS.items():
            if proc in stage_procs:
                stages_found.add(stage)
    stage_label = sequence_label_from_stages(stages_found)

    # Multi-threshold decision (combines all three signals)
    if avg_risk > 0.7 or attack_ratio >= 0.6 or stage_label == 2:
        return 2  # Critical
    elif avg_risk > 0.3 or (attack_ratio + sus_ratio) >= 0.2 or stage_label == 1:
        return 1  # Suspicious
    else:
        return 0  # Normal


def relabel_raw_events_by_sequence(
    cleaned: List[Dict],
    chunk_size: int = 50,
) -> List[List[Dict]]:
    """
    Group clean events into chunks of chunk_size.
    Apply weighted sequence-level label -> stamp back on each event.
    Returns: List of sequences (each sequence is a list of events).
    """
    sequences = []
    for i in range(0, len(cleaned), chunk_size):
        chunk = cleaned[i:i + chunk_size]
        if len(chunk) < 5:
            continue
        seq_label = weighted_sequence_label(chunk)
        for e in chunk:
            e["label"] = seq_label
        sequences.append(chunk)
    return sequences


# ==============================================================================
# SECTION 7 — Main Pipeline
# ==============================================================================

# Attack scenario templates: each is a list of stages in order
ATTACK_SCENARIOS = [
    ["recon", "execution", "escalation"],
    ["recon", "execution", "lateral", "persistence"],
    ["execution", "escalation", "lateral", "exfil"],
    ["recon", "execution", "escalation", "lateral", "persistence", "exfil"],
    ["execution", "persistence"],
    ["recon", "execution", "exfil"],
    ["execution", "lateral"],
]


def main():
    print("=" * 70)
    print("  AEGIS Production Dataset Builder — Sequence-Level Labels")
    print("=" * 70)

    # ── Step 1: Load raw data ──────────────────────────────────────────────
    print(f"\n[1/7] Loading raw BOTS v3 data: {INPUT_FILE}")
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        raw_data = json.load(f)
    print(f"      Loaded {len(raw_data):,} events")

    orig_labels = Counter(e.get("label") for e in raw_data)
    print(f"      Original label distribution: {dict(orig_labels)}")
    if len(orig_labels) <= 1:
        print("      ⚠️  Single-label dataset detected — sequence labeling will fix this")

    # ── Step 2: Clean raw events ───────────────────────────────────────────
    print(f"\n[2/7] Cleaning raw events (fixing schema, noise injection)...")
    cleaned = clean_raw_events(raw_data)
    print(f"      Done: {len(cleaned):,} events")

    # ── Step 3: Sequence-level relabeling of raw events ────────────────────
    print(f"\n[3/7] Applying sequence-level labels (chunk_size=50)...")
    relabeled_raw_seqs = relabel_raw_events_by_sequence(cleaned, chunk_size=50)
    raw_seq_labels = Counter(s[0]["label"] for s in relabeled_raw_seqs if s)
    print(f"      Relabeled {len(relabeled_raw_seqs)} sequences: {dict(raw_seq_labels)}")

    # ── Step 4: Generate realistic attack sequences ────────────────────────
    print(f"\n[4/7] Generating realistic kill-chain attack sequences...")

    attack_sequences = []
    attack_seq_labels = []

    # Critical: multi-stage attack sequences
    for _ in range(300):
        host     = random.choice(HOSTS)
        scenario = random.choice(ATTACK_SCENARIOS)
        seq      = make_attack_sequence(scenario, length=random.randint(30, 50), host=host)
        label    = assign_sequence_label(seq)   # must compute ≥ 2 based on stages
        label    = max(label, 1)                 # at minimum Suspicious
        attack_sequences.append(seq)
        attack_seq_labels.append(label)

    # Apply labels to events (but keep them grouped)
    for seq, lbl in zip(attack_sequences, attack_seq_labels):
        for e in seq: e["label"] = lbl
        
    print(f"      Generated {len(attack_sequences)} attack sequences")

    # ── Step 5: Generate realistic normal sequences ────────────────────────
    print(f"\n[5/7] Generating realistic normal sequences...")

    normal_sequences = []
    normal_seq_labels = []

    for _ in range(300):
        host  = random.choice(HOSTS)
        seq   = make_normal_sequence(length=random.randint(20, 50), host=host)
        label = assign_sequence_label(seq)   # expect 0
        normal_sequences.append(seq)
        normal_seq_labels.append(label)

    # Suspicious: execution-only sequences
    for _ in range(200):
        host  = random.choice(HOSTS)
        seq   = make_suspicious_sequence(length=random.randint(20, 40), host=host)
        label = assign_sequence_label(seq)   # expect 1
        label = max(label, 1)
        normal_sequences.append(seq)
        normal_seq_labels.append(label)

    # Apply labels
    for seq, lbl in zip(normal_sequences, normal_seq_labels):
        for e in seq: e["label"] = lbl
        
    print(f"      Generated {len(normal_sequences)} normal/suspicious sequences")

    # ── Step 6: Merge all sources ──────────────────────────────────────────
    print(f"\n[6/7] Merging all data sources (shuffling at sequence level)...")
    all_sequences = relabeled_raw_seqs + attack_sequences + normal_sequences
    random.shuffle(all_sequences)

    # Flatten shuffled sequences
    final_data = []
    for seq in all_sequences:
        final_data.extend(seq)

    total = len(final_data)
    final_labels = Counter(e["label"] for e in final_data)
    label_names  = {0: "Normal", 1: "Suspicious", 2: "Critical"}

    print(f"\n      === Final Dataset Statistics ===")
    for lbl in sorted(final_labels):
        cnt = final_labels[lbl]
        print(f"      {label_names.get(lbl, lbl):12} ({lbl}): {cnt:7,}  ({100*cnt/total:.1f}%)")
    print(f"      {'TOTAL':14}: {total:7,}")

    # Unique hosts / sessions
    hosts_dist = Counter(e["host"] for e in final_data)
    print(f"\n      Sessions (by host): {len(hosts_dist)} hosts")
    for host, cnt in sorted(hosts_dist.items()):
        print(f"        {host}: {cnt:,} events")

    # ── Step 7: Save ───────────────────────────────────────────────────────
    print(f"\n[7/7] Saving clean dataset...")
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(final_data, f, indent=2)

    size_mb = OUTPUT_FILE.stat().st_size / 1024 / 1024
    print(f"      Saved: {OUTPUT_FILE}")
    print(f"      Size:  {size_mb:.1f} MB")

    print("\n" + "=" * 70)
    print("  Dataset ready. Run training:")
    print()
    print("  set PYTHONPATH=.;%PYTHONPATH%")
    print("  python aegis\\ai_risk_engine\\train_sequence_models.py \\")
    print("    --model lstm --epochs 50 --batch-size 32 \\")
    print("    --data-file aegis\\ai_risk_engine\\botsv3_clean.json")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()

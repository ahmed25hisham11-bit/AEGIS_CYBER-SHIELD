"""
connection_analyzer.py
════════════════════════════════════════════════════════════════════════════════
Reads the JSON output from network_security_parser.py (external_connections.json)
and performs deep security analysis:

  • Beaconing Detection       – Periodic regular connections (C2 indicator)
  • Data Exfiltration         – High outbound data volumes
  • C2 Detection              – Process connecting to a large number of IPs
  • Suspicious Ports          – Ports known for malicious activity
  • Port Scanning             – Same IP scanning many ports
  • High-Risk Country         – IPs from high-risk countries
  • Long-Lived Connections    – Long-duration connections
  • Asymmetric Traffic        – Significantly higher uploads than downloads
  • Risk Score                – Threat score for each IP

Usage:
    python connection_analyzer.py
    python connection_analyzer.py --input external_connections.json
    python connection_analyzer.py --input external_connections.json --min-risk 30
    python connection_analyzer.py --input external_connections.json --output report.json
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Any


# ══════════════════════════════════════════════════════════════════════════════
#  Constants & Settings
# ══════════════════════════════════════════════════════════════════════════════

# ── Thresholds ────────────────────────────────────────────────────────────────
LONG_LIVED_SECONDS          = 10 * 60           # Long connection if > 10 minutes
HIGH_OUTBOUND_BYTES_PER_IP  = 50 * 1024 * 1024  # 50 MB → Suspicious
HIGH_REPEATED_CONNS         = 50                # Repeated connections to the same IP
PORT_SCAN_THRESHOLD         = 10                # > 10 ports from same IP → scanning
C2_IP_THRESHOLD             = 20                # > 20 IPs from same process → C2
BEACON_MIN_INTERVALS        = 3                 # Minimum intervals for analysis
BEACON_CV_THRESHOLD         = 0.25              # coefficient of variation
MIN_OUTBOUND_FOR_ASYMMETRIC = 5 * 1024 * 1024   # 5 MB minimum to apply asymmetric check
ASYMMETRIC_RATIO            = 10                # out/in ratio → Suspicious

# ── Risk Scores ───────────────────────────────────────────────────────────────
RISK_HIGH_COUNTRY    = 25
RISK_EXFILTRATION    = 30
RISK_C2              = 35
RISK_BEACONING       = 25
RISK_ASYMMETRIC      = 15
RISK_LONG_LIVED      = 10
RISK_HIGH_CONN_COUNT = 10
RISK_OUTBOUND_BONUS  = 5

# ── Severity thresholds ───────────────────────────────────────────────────────
SEV_CRITICAL = 80
SEV_HIGH     = 50
SEV_MEDIUM   = 20

# ── Suspicious Ports ─────────────────────────────────────────────────────────────
SUSPICIOUS_PORTS: Dict[int, str] = {
    23:    'Telnet (unencrypted)',
    2323:  'Telnet alternative',
    1080:  'SOCKS proxy',
    3128:  'Squid proxy',
    4444:  'Metasploit default port',
    4899:  'Radmin RAT',
    5555:  'Android Debug Bridge / RAT',
    5800:  'VNC web interface',
    5900:  'VNC remote access',
    6666:  'Common RAT port',
    6667:  'IRC botnet',
    7777:  'Common backdoor',
    8888:  'Common backdoor',
    9001:  'Tor default port',
    9050:  'Tor SOCKS proxy',
    9051:  'Tor control port',
    12345: 'NetBus RAT',
    27374: 'SubSeven RAT',
    31337: 'Back Orifice RAT',
    1337:  'Common hacker port',
}

# ── High-Risk Countries ─────────────────────────────────────────────────────────
HIGH_RISK_COUNTRIES: Set[str] = {'RU', 'CN', 'KP', 'IR', 'SY', 'BY', 'IQ', 'AF'}

# ── Whitelist ─────────────────────────────────────────────────────────────────
WHITELIST_IPS:   Set[str] = set()    # Add safe IPs here if needed
WHITELIST_PORTS: Set[int] = {80, 443, 53, 8080}

# ── Severity icons ────────────────────────────────────────────────────────────
SEVERITY_ICON  = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🔵'}
SEVERITY_ORDER = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}


# ══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ══════════════════════════════════════════════════════════════════════════════

def fmt_bytes(n: int) -> str:
    """Converts bytes to a readable size."""
    for unit in ('B', 'KB', 'MB', 'GB'):
        if abs(n) < 1024:
            return f'{n:.1f} {unit}'
        n /= 1024  # type: ignore[assignment]
    return f'{n:.1f} TB'


def parse_ts(value: Optional[str]) -> Optional[datetime]:
    """Converts string timestamp to datetime."""
    if not value:
        return None
    for fmt in (
        '%Y-%m-%dT%H:%M:%S.%f',
        '%Y-%m-%dT%H:%M:%S',
        '%Y-%m-%d %H:%M:%S',
    ):
        try:
            return datetime.strptime(value[:26], fmt)
        except ValueError:
            continue
    return None


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(v) if v not in (None, 'N/A', '') else default
    except (ValueError, TypeError):
        return default


# ══════════════════════════════════════════════════════════════════════════════
#  Load JSON
# ══════════════════════════════════════════════════════════════════════════════

def load_connections(path: Path) -> Tuple[List[Dict], Dict]:
    """
    Reads the JSON file produced by network_connection.py.
    Returns (connections_list, metadata).

    [FIX-2] Supports multiple key names used by different versions of the extractor:
      - 'all_connections' (current network_connection.py output)
      - 'connections'     (older format)
      - 'external'        (alternative format)
    Also handles direct list format.
    """
    with path.open('r', encoding='utf-8') as f:
        raw = json.load(f)

    if isinstance(raw, list):
        connections = raw
        metadata: Dict = {}
    elif isinstance(raw, dict):
        # [FIX-2] Try keys in priority order matching actual output format
        for key in ('all_connections', 'connections', 'external'):
            if isinstance(raw.get(key), list):
                connections = raw[key]
                break
        else:
            connections = []
        metadata = {k: v for k, v in raw.items()
                    if k not in ('all_connections', 'connections', 'external')}
    else:
        raise ValueError('Unexpected JSON format.')

    print(f'[*] Loaded {len(connections)} connections from {path.name}')
    return connections, metadata


# ══════════════════════════════════════════════════════════════════════════════
#  Build IP Stats
# ══════════════════════════════════════════════════════════════════════════════

def build_ip_stats(connections: List[Dict]) -> Dict[str, Dict]:
    """
    Collects statistics for each Remote IP from the connections.

    Each IP has:
      total_conn, long_lived_conn, bytes_out, bytes_in,
      processes (set), ports (set), timestamps (list),
      first_seen, last_seen, country
    """
    stats: Dict[str, Dict] = {}

    for conn in connections:
        remote_ip   = conn.get('remote_ip', 'N/A')
        remote_port = safe_int(conn.get('remote_port', 0))
        local_port  = safe_int(conn.get('local_port',  0))
        proc_name   = conn.get('process_name', 'Unknown')
        protocol    = conn.get('protocol', 'Unknown')
        state       = conn.get('state', 'N/A')
        ts_raw      = conn.get('timestamp')
        conn_type   = conn.get('connection_type', 'External')
        country     = conn.get('country')

        # [FIX-2] Ignore invalid IPs
        if remote_ip in ('N/A', '', None):
            continue

        # [FIX-2] Accept external connections from BOTH formats:
        #   Old format: connection_type == 'External'
        #   New format: categories.ip_external == True
        categories = conn.get('categories', {})
        is_external_new = bool(categories.get('ip_external', False))
        is_external_old = conn_type in ('External', 'Unknown')
        if not (is_external_new or is_external_old):
            continue

        if remote_ip in WHITELIST_IPS:
            continue

        ts = parse_ts(ts_raw)

        # ── Initialize entry if new ──────────────────────────────────────────
        if remote_ip not in stats:
            stats[remote_ip] = {
                'total_conn':      0,
                'long_lived_conn': 0,
                'bytes_out':       0,
                'bytes_in':        0,
                'processes':       set(),
                'ports':           set(),
                'timestamps':      [],
                'first_seen':      ts,
                'last_seen':       ts,
                'country':         country,
                'protocols':       Counter(),
                'states':          Counter(),
            }

        s = stats[remote_ip]
        s['total_conn']      += 1
        s['protocols'][protocol] += 1
        s['states'][state]       += 1

        # ── bytes (JSON from parser doesn't contain bytes directly,
        #    but if added in the future, it will work automatically)
        s['bytes_out'] += safe_int(conn.get('bytes_sent',     0))
        s['bytes_in']  += safe_int(conn.get('bytes_received', 0))

        # ── processes & ports ────────────────────────────────────────────────
        s['processes'].add(proc_name)
        if remote_port and remote_port not in WHITELIST_PORTS:
            s['ports'].add(remote_port)

        # ── timestamps ───────────────────────────────────────────────────────
        if ts:
            s['timestamps'].append(ts)
            if s['first_seen'] is None or ts < s['first_seen']:
                s['first_seen'] = ts
            if s['last_seen']  is None or ts > s['last_seen']:
                s['last_seen']  = ts

        # ── country fallback ─────────────────────────────────────────────────
        if country and not s['country']:
            s['country'] = country

    return stats


# ══════════════════════════════════════════════════════════════════════════════
#  Beaconing Detection
# ══════════════════════════════════════════════════════════════════════════════

def detect_beaconing(timestamps: List[datetime]) -> Tuple[bool, float, float]:
    """
    Detects if there is a beaconing pattern (semi-fixed intervals).
    Returns (is_beacon, mean_interval_sec, cv).
    """
    if len(timestamps) < BEACON_MIN_INTERVALS + 1:
        return False, 0.0, 0.0

    sorted_ts = sorted(timestamps)
    intervals = [
        (t2 - t1).total_seconds()
        for t1, t2 in zip(sorted_ts, sorted_ts[1:])
        if t2 > t1
    ]

    if len(intervals) < BEACON_MIN_INTERVALS:
        return False, 0.0, 0.0

    try:
        mean_iv = statistics.mean(intervals)
        std_iv  = statistics.pstdev(intervals)
    except statistics.StatisticsError:
        return False, 0.0, 0.0

    if mean_iv <= 0:
        return False, 0.0, 0.0

    cv = std_iv / mean_iv

    # beaconing if interval > 10 seconds and relative deviation is low
    is_beacon = (mean_iv > 10) and (cv <= BEACON_CV_THRESHOLD)
    return is_beacon, round(mean_iv, 2), round(cv, 4)


# ══════════════════════════════════════════════════════════════════════════════
#  Process Stats (C2 per-process)
# ══════════════════════════════════════════════════════════════════════════════

def build_process_stats(connections: List[Dict]) -> Dict[str, Dict]:
    """Calculates number of unique external IPs for each process."""
    proc_stats: Dict[str, Dict] = {}

    for conn in connections:
        proc = conn.get('process_name', 'Unknown')
        rip  = conn.get('remote_ip', 'N/A')
        pid  = conn.get('pid', 'N/A')
        exe  = conn.get('executable_path', 'Unknown')

        if rip in ('N/A', '', None):
            continue

        if proc not in proc_stats:
            proc_stats[proc] = {
                'unique_ips':  set(),
                'total_conns': 0,
                'pid':         pid,
                'exe':         exe,
            }

        proc_stats[proc]['unique_ips'].add(rip)
        proc_stats[proc]['total_conns'] += 1

    return proc_stats


# ══════════════════════════════════════════════════════════════════════════════
#  Port Analysis
# ══════════════════════════════════════════════════════════════════════════════

def analyze_ports(connections: List[Dict]) -> Dict:
    """
    Analyzes port usage:
      - Suspicious ports connected to
      - IPs performing port scanning
    """
    # remote_port → count + list of IPs
    port_hits: Dict[int, List[str]] = defaultdict(list)
    # IP → set of ports connected to
    ip_port_map: Dict[str, Set[int]] = defaultdict(set)

    for conn in connections:
        rip  = conn.get('remote_ip', 'N/A')
        port = safe_int(conn.get('remote_port', 0))
        if rip in ('N/A', '', None) or port == 0:
            continue
        port_hits[port].append(rip)
        ip_port_map[rip].add(port)

    # Suspicious ports used
    suspicious_used = {
        p: {'desc': desc, 'ips': list(set(port_hits[p])), 'count': len(port_hits[p])}
        for p, desc in SUSPICIOUS_PORTS.items()
        if p in port_hits
    }

    # IPs performing port scanning
    scanners = {
        ip: sorted(list(ports))
        for ip, ports in ip_port_map.items()
        if len(ports) > PORT_SCAN_THRESHOLD
    }

    return {
        'suspicious_ports_used': suspicious_used,
        'port_scanners':         scanners,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Risk Scoring & Suspicious IPs
# ══════════════════════════════════════════════════════════════════════════════

def score_ip(ip: str, s: Dict, is_beacon: bool, beacon_interval: float, beacon_cv: float) -> Dict:
    """
    Calculates Risk Score and Severity for each IP and returns a full dict.
    """
    country      = (s['country'] or '').upper()
    high_country = country in HIGH_RISK_COUNTRIES
    total_out    = s['bytes_out']
    total_in     = s['bytes_in']
    total_conn   = s['total_conn']
    long_lived   = s['long_lived_conn']
    processes    = list(s['processes'])

    # ── Flags ─────────────────────────────────────────────────────────────────
    flags: List[str] = []

    if long_lived > 0:
        flags.append('long_lived_connections')
    if total_out >= HIGH_OUTBOUND_BYTES_PER_IP:
        flags.append('high_outbound_bytes')
    if total_conn >= HIGH_REPEATED_CONNS:
        flags.append('high_connection_count')
    if high_country:
        flags.append('high_risk_country')
    if not country:
        flags.append('unknown_country')

    # Asymmetric traffic
    ratio = (total_out / total_in) if total_in > 0 else float('inf')
    if ratio >= ASYMMETRIC_RATIO and total_out > MIN_OUTBOUND_FOR_ASYMMETRIC:
        flags.append('asymmetric_traffic')

    if is_beacon:
        flags.append('beaconing_pattern')

    # ── Threat types ──────────────────────────────────────────────────────────
    possible_exfil = (
        'high_outbound_bytes' in flags and (total_conn >= 5 or long_lived > 0)
    )
    possible_c2 = (
        long_lived > 0 and total_conn >= 10
    ) or is_beacon

    threat_types: List[str] = []
    if possible_c2 or is_beacon:
        threat_types.append('Possible C2 / Backdoor')
    if possible_exfil or 'asymmetric_traffic' in flags:
        threat_types.append('Possible Data Exfiltration')
    if 'high_connection_count' in flags and not is_beacon:
        threat_types.append('High Volume / Brute-force / Scanning')

    # ── Risk Score ────────────────────────────────────────────────────────────
    score = 0
    if high_country:       score += RISK_HIGH_COUNTRY
    if possible_exfil:     score += RISK_EXFILTRATION
    if possible_c2:        score += RISK_C2
    if is_beacon:          score += RISK_BEACONING
    if 'asymmetric_traffic'    in flags: score += RISK_ASYMMETRIC
    if 'long_lived_connections' in flags: score += RISK_LONG_LIVED
    if 'high_connection_count'  in flags: score += RISK_HIGH_CONN_COUNT
    if total_out > 0:      score += RISK_OUTBOUND_BONUS

    # Time Boost: continuous activity > 1 hour with beaconing
    if s['first_seen'] and s['last_seen'] and is_beacon:
        lifetime = s['last_seen'] - s['first_seen']
        if lifetime >= timedelta(hours=1):
            score += 10

    # Boost if more than one main indicator
    main = int(possible_exfil) + int(possible_c2) + int(is_beacon)
    if main >= 2:
        score = int(score * 1.2)

    # ── Severity ──────────────────────────────────────────────────────────────
    if score >= SEV_CRITICAL:   severity = 'CRITICAL'
    elif score >= SEV_HIGH:     severity = 'HIGH'
    elif score >= SEV_MEDIUM:   severity = 'MEDIUM'
    else:                       severity = 'LOW'

    return {
        'ip':                   ip,
        'country':              country or 'Unknown',
        'processes':            processes,
        'total_connections':    total_conn,
        'long_lived_conn':      long_lived,
        'bytes_out':            total_out,
        'bytes_out_fmt':        fmt_bytes(total_out),
        'bytes_in':             total_in,
        'bytes_in_fmt':         fmt_bytes(total_in),
        'unique_ports':         sorted(list(s['ports'])),
        'protocols':            dict(s['protocols']),
        'flags':                flags,
        'beaconing':            is_beacon,
        'beacon_interval_sec':  beacon_interval,
        'beacon_cv':            beacon_cv,
        'possible_exfiltration':possible_exfil,
        'possible_c2':          possible_c2,
        'threat_types':         threat_types,
        'risk_score':           score,
        'severity':             severity,
        'first_seen':           s['first_seen'].isoformat() if s['first_seen'] else None,
        'last_seen':            s['last_seen'].isoformat()  if s['last_seen']  else None,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Main Analyzer
# ══════════════════════════════════════════════════════════════════════════════

def analyze(connections: List[Dict], min_risk: int = 0) -> Dict:
    """
    Performs full analysis and returns a dict containing all results.
    """
    if not connections:
        print('[!] No connections for analysis.')
        return {}

    # ── IP Stats ──────────────────────────────────────────────────────────────
    ip_stats    = build_ip_stats(connections)

    # ── Process Stats ─────────────────────────────────────────────────────────
    proc_stats  = build_process_stats(connections)

    # ── Port Analysis ─────────────────────────────────────────────────────────
    port_report = analyze_ports(connections)

    # ── Scoring & Beaconing per IP ────────────────────────────────────────────
    suspicious_ips: List[Dict] = []

    for ip, s in ip_stats.items():
        is_beacon, beacon_iv, beacon_cv = detect_beaconing(s['timestamps'])
        result = score_ip(ip, s, is_beacon, beacon_iv, beacon_cv)

        if result['risk_score'] >= min_risk and result['flags']:
            suspicious_ips.append(result)

    suspicious_ips.sort(key=lambda x: x['risk_score'], reverse=True)

    # ── C2 per Process ────────────────────────────────────────────────────────
    c2_processes = [
        {
            'process':      p,
            'pid':          d['pid'],
            'exe':          d['exe'],
            'unique_ips':   len(d['unique_ips']),
            'total_conns':  d['total_conns'],
            'alert':        f'{p} connecting to {len(d["unique_ips"])} unique IPs → C2 Indicator',
            'severity':     'CRITICAL' if len(d['unique_ips']) > 50 else 'HIGH',
        }
        for p, d in proc_stats.items()
        if len(d['unique_ips']) > C2_IP_THRESHOLD
    ]
    c2_processes.sort(key=lambda x: x['unique_ips'], reverse=True)

    # ── Summary ───────────────────────────────────────────────────────────────
    total_unique_ips = len(ip_stats)
    critical_count   = sum(1 for x in suspicious_ips if x['severity'] == 'CRITICAL')
    high_count       = sum(1 for x in suspicious_ips if x['severity'] == 'HIGH')

    return {
        'analysis_time':        datetime.now(timezone.utc).isoformat(),
        'total_connections':    len(connections),
        'total_unique_ips':     total_unique_ips,
        'suspicious_ip_count':  len(suspicious_ips),
        'critical_count':       critical_count,
        'high_count':           high_count,
        'suspicious_ips':       suspicious_ips,
        'c2_processes':         c2_processes,
        'port_analysis':        port_report,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Printing
# ══════════════════════════════════════════════════════════════════════════════

def print_report(result: Dict):
    if not result:
        return

    W = 72   # Separator width

    # ── Header ────────────────────────────────────────────────────────────────
    print(f"\n{'═' * W}")
    print(f"  📊  CONNECTION ANALYSIS REPORT")
    print(f"  🕐  {result['analysis_time']}")
    print(f"{'═' * W}")
    print(f"  Total Connections        : {result['total_connections']}")
    print(f"  Unique Remote IPs        : {result['total_unique_ips']}")
    print(f"  Suspicious IPs           : {result['suspicious_ip_count']}")
    print(f"  🔴 CRITICAL              : {result['critical_count']}")
    print(f"  🟠 HIGH                  : {result['high_count']}")
    print(f"{'═' * W}\n")

    # ── Suspicious IPs ────────────────────────────────────────────────────────
    sus = result.get('suspicious_ips', [])
    if sus:
        print(f"  ⚠️   SUSPICIOUS REMOTE IPs  ({len(sus)})")
        print(f"  {'─' * 68}")
        for ip_info in sus:
            sev  = ip_info['severity']
            icon = SEVERITY_ICON.get(sev, '⚪')
            print(f"\n  {icon} [{sev}]  {ip_info['ip']}  (Score: {ip_info['risk_score']})")
            print(f"       Country       : {ip_info['country']}")
            print(f"       Processes     : {', '.join(ip_info['processes'])}")
            print(f"       Connections   : {ip_info['total_connections']}  |  Long-lived: {ip_info['long_lived_conn']}")
            print(f"       Bytes Out     : {ip_info['bytes_out_fmt']}  |  In: {ip_info['bytes_in_fmt']}")
            print(f"       Ports         : {ip_info['unique_ports'][:15]}")
            print(f"       Protocols     : {ip_info['protocols']}")
            print(f"       Flags         : {', '.join(ip_info['flags']) or 'None'}")
            print(f"       Threat Types  : {', '.join(ip_info['threat_types']) or 'None'}")

            if ip_info['beaconing']:
                print(f"       🔁 Beaconing  : every ~{ip_info['beacon_interval_sec']}s  (CV={ip_info['beacon_cv']})")

            print(f"       First Seen    : {ip_info['first_seen']}")
            print(f"       Last Seen     : {ip_info['last_seen']}")
    else:
        print('  ✅  No suspicious IPs detected with current settings.')

    print()

    # ── C2 Processes ──────────────────────────────────────────────────────────
    c2 = result.get('c2_processes', [])
    if c2:
        print(f"  🕵️   C2 PROCESS INDICATORS  ({len(c2)})")
        print(f"  {'─' * 68}")
        for p in c2:
            icon = SEVERITY_ICON.get(p['severity'], '⚪')
            print(f"  {icon} [{p['severity']}]  {p['process']}  (PID: {p['pid']})")
            print(f"       Unique IPs    : {p['unique_ips']}  |  Total Conns: {p['total_conns']}")
            print(f"       Executable    : {p['exe']}")
        print()

    # ── Suspicious Ports ──────────────────────────────────────────────────────
    port_report = result.get('port_analysis', {})
    sus_ports   = port_report.get('suspicious_ports_used', {})
    if sus_ports:
        print(f"  🚪  SUSPICIOUS PORTS DETECTED  ({len(sus_ports)})")
        print(f"  {'─' * 68}")
        for port, info in sorted(sus_ports.items()):
            print(f"  🔴  Port {port:5d}  ({info['desc']})")
            print(f"       Count : {info['count']}  |  IPs: {info['ips'][:5]}")
        print()

    # ── Port Scanners ─────────────────────────────────────────────────────────
    scanners = port_report.get('port_scanners', {})
    if scanners:
        print(f"  🔍  PORT SCANNERS DETECTED  ({len(scanners)})")
        print(f"  {'─' * 68}")
        for ip, ports in scanners.items():
            print(f"  🔴  {ip}  →  {len(ports)} ports")
            print(f"       Sample: {ports[:10]}")
        print()

    print(f"{'═' * W}\n")


# ══════════════════════════════════════════════════════════════════════════════
#  Export
# ══════════════════════════════════════════════════════════════════════════════

def export_json(result: Dict, output_path: Path):
    """Exports results to JSON."""
    with output_path.open('w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False, default=str)
    print(f'[+] Report saved → {output_path}')


# ══════════════════════════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════════════════════════

def prompt_input() -> Path:
    """Prompts user for file path if not specified."""
    print('═' * 60)
    print('  Connection Analyzer – Select connections file')
    print('═' * 60)
    print('  Enter path for external_connections.json')
    print()
    while True:
        raw = input('  Path: ').strip().strip('"\'')
        if not raw:
            print('  [!] No input provided, try again.')
            continue
        p = Path(raw)
        if not p.exists():
            print(f'  [!] File does not exist: {raw}')
            retry = input('  Try again? (y/n): ').strip().lower()
            if retry not in ('y', 'yes'):
                print('  Cancelled.')
                raise SystemExit(0)
            continue
        return p


def main():
    global LONG_LIVED_SECONDS, HIGH_OUTBOUND_BYTES_PER_IP

    ap = argparse.ArgumentParser(
        description='Analyzes JSON output from network_security_parser and detects suspicious IPs / C2 / Exfiltration.'
    )
    ap.add_argument(
        '--input', '-i',
        type=str,
        default=None,
        help='Path to external_connections.json (leave empty to prompt)',
    )
    ap.add_argument(
        '--output', '-o',
        type=str,
        default=None,
        help='Path for output JSON file (optional)',
    )
    ap.add_argument(
        '--min-risk',
        type=int,
        default=0,
        dest='min_risk',
        help='Minimum Risk Score to show IP in results (default: 0)',
    )
    ap.add_argument(
        '--long-lived',
        type=int,
        default=LONG_LIVED_SECONDS,
        dest='long_lived',
        help=f'Connection duration in seconds to consider long-lived (default: {LONG_LIVED_SECONDS})',
    )
    ap.add_argument(
        '--exfil-bytes',
        type=int,
        default=HIGH_OUTBOUND_BYTES_PER_IP,
        dest='exfil_bytes',
        help=f'Outbound bytes considered exfiltration (default: {HIGH_OUTBOUND_BYTES_PER_IP})',
    )

    args = ap.parse_args()

    # ── Apply CLI thresholds ──────────────────────────────────────────────────
    LONG_LIVED_SECONDS         = args.long_lived
    HIGH_OUTBOUND_BYTES_PER_IP = args.exfil_bytes

    # ── Path Selection ────────────────────────────────────────────────────────
    default_path_str = r"Digital Evidence\Network Connections\external_connection.json"
    
    # Try to find the file relative to workspace root if it exists
    workspace_root = Path(__file__).parents[2]
    potential_path = workspace_root / default_path_str
    
    if args.input:
        input_path = Path(args.input)
    elif potential_path.exists():
        input_path = potential_path
    else:
        input_path = prompt_input()

    if not input_path.exists():
        print(f'[!] File does not exist: {input_path}')
        raise SystemExit(1)

    # ── Load ──────────────────────────────────────────────────────────────────
    connections, metadata = load_connections(input_path)

    if metadata:
        gen = metadata.get('report_generated', 'Unknown')
        print(f'[*] File generated at: {gen}')
        print(f'[*] Total Connections in file: {metadata.get("total_connections", "?")}')

    # ── Analyze ───────────────────────────────────────────────────────────────
    result = analyze(connections, min_risk=args.min_risk)

    # ── Print ─────────────────────────────────────────────────────────────────
    print_report(result)

    # ── تصدير ─────────────────────────────────────────────────────────────────
    if args.output:
        export_json(result, Path(args.output))


if __name__ == '__main__':
    main()
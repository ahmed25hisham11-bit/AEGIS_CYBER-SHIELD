from flask import Flask, jsonify, request, abort, send_from_directory, session, redirect, url_for, make_response, Response, stream_with_context
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_session import Session
import os
import json
import tempfile
import time
import hashlib
import secrets
import functools
import glob
import bcrypt
from datetime import datetime, timedelta, timezone
from threading import Lock
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BASE_DIR, 'data')
ENTITIES = ['networks', 'logs', 'process', 'events', 'evidence', 'incidents', 'timeline', 'analysis']
lock = Lock()

os.makedirs(DATA_DIR, exist_ok=True)

# ============================================================
# AEGIS Engine Output Paths
# ============================================================
AEGIS_ROOT = os.path.abspath(os.path.join(BASE_DIR, '..'))
CRITICAL_THREATS_PATH = os.path.join(AEGIS_ROOT, 'critical_threats.json')
DIGITAL_EVIDENCE_PATH = os.path.join(AEGIS_ROOT, 'Digital Evidence')
EVIDENCE_ANALYSIS_PATH = os.path.join(AEGIS_ROOT, 'Evidence Analysis')

MEM_EXEC_REPORT_PATH  = os.path.join(EVIDENCE_ANALYSIS_PATH, 'memory_analysis', 'mem_report', 'execution_report.json')
PROCESS_RESULTS_PATH  = os.path.join(EVIDENCE_ANALYSIS_PATH, 'process analysis', 'analysis_results.json')
LOG_INCIDENTS_PATH    = os.path.join(EVIDENCE_ANALYSIS_PATH, 'log Analysis', 'incidents.json')
TIMELINE_PATH         = os.path.join(EVIDENCE_ANALYSIS_PATH, 'timeline analysis', 'advanced_analyzed_timeline.json')
NET_CONNECTIONS_PATH  = os.path.join(DIGITAL_EVIDENCE_PATH, 'Network Connections', 'external_connections.json')

# File System Forensics paths
FILE_FORENSICS_PATH   = os.path.join(EVIDENCE_ANALYSIS_PATH, 'file_analysis', 'file_analysis_results.json')
FILE_INVENTORY_PATH   = os.path.join(DIGITAL_EVIDENCE_PATH,  'File System', 'cache', 'file_inventory.json')
FILE_DELETED_PATH     = os.path.join(DIGITAL_EVIDENCE_PATH,  'File System', 'cache', 'deleted_files.json')

# ============================================================
# Admin credentials (BCRYPT — from environment variables)
# ============================================================
ADMIN_USERNAME = os.getenv('AEGIS_ADMIN_USER', 'admin')
# Pre-computed bcrypt hash for default password 'aegis2024'
# Generated once via: bcrypt.hashpw(b"aegis2024", bcrypt.gensalt()).decode()
_DEFAULT_HASH = '$2b$12$igispUGnrbLsev0jddxPReagl3IOxE3VTCSMQXYGLLtcJAN6dNRC2'
ADMIN_PASSWORD_HASH = os.getenv('AEGIS_ADMIN_HASH', _DEFAULT_HASH)

# Secret key persistence
SECRET_KEY = os.getenv('AEGIS_SECRET_KEY', secrets.token_hex(32))

# Brute-force protection
login_attempts = {}  # {ip: [timestamp, ...]}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutes

# CSRF tokens store: {csrf_token: session_token}
csrf_tokens = {}

# SSE (Server-Sent Events) client queues for real-time dashboard updates
_sse_clients = []


def _path(entity):
    return os.path.join(DATA_DIR, f"{entity}.json")


def read(entity):
    p = _path(entity)
    if not os.path.exists(p):
        return []
    with open(p, 'r', encoding='utf-8') as f:
        try:
            return json.load(f)
        except Exception:
            return []


def write(entity, data):
    p = _path(entity)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, text=True)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def load_aegis_json(path, default=None):
    """Safely load a JSON file from the AEGIS engine output tree."""
    if default is None:
        default = {}
    if not os.path.exists(path):
        return default
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


# ============================================================
# AEGIS ↔ Dashboard Translation Layer
# ============================================================

def _score_to_severity(score):
    """Map a numeric risk score (0-100) to a severity label."""
    if score >= 90:
        return 'critical'
    if score >= 70:
        return 'high'
    if score >= 40:
        return 'medium'
    return 'low'


def sync_from_aegis():
    """
    Read all AEGIS engine output files, translate them into the dashboard
    schema, and write the results to dashboard/data/*.json.
    """
    try:
        _sync_evidence()
        _sync_analysis()
        _sync_incidents()
        _sync_process()
        _sync_networks()
        _sync_timeline()
        _sync_logs()
        _sync_events()
        
        # Broadcast update event to SSE clients
        _broadcast_event("SCAN_COMPLETE", {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": load_aegis_json(CRITICAL_THREATS_PATH).get('summary', {})
        })
    except Exception as e:
        print(f'[AEGIS sync] ERROR: {e}')

socketio_instance = None

def _broadcast_event(evt_type, data):
    if socketio_instance:
        socketio_instance.emit('aegis_event', {"type": evt_type, "data": data})


def _sync_evidence():
    """Populate evidence recursively from Digital Evidence folder."""
    evidence = []
    eid = 1
    if os.path.exists(DIGITAL_EVIDENCE_PATH):
        for root, _, files in os.walk(DIGITAL_EVIDENCE_PATH):
            for file in files:
                if file.endswith('.json'):
                    filepath = os.path.join(root, file)
                    rel_path = os.path.relpath(filepath, DIGITAL_EVIDENCE_PATH)
                    parts = rel_path.split(os.sep)
                    source_name = parts[0] if parts else rel_path
                    # Show Event Log subfolder (Application, Security, System) in source name
                    if len(parts) >= 2 and 'event' in source_name.lower():
                        sub = parts[1].strip()
                        if sub and sub.lower() in ('application', 'security', 'system', 'syslogs', 'setup'):
                            source_name = f"{source_name} — {sub}"
                    data = load_aegis_json(filepath)
                    
                    items = []
                    if isinstance(data, list):
                        items = data
                    elif isinstance(data, dict):
                        for k, v in data.items():
                            if isinstance(v, list):
                                items.extend(v)
                        if not items and data:
                            items = [data]
                            
                    for item in items:
                        if not isinstance(item, dict): continue
                            
                        desc = item.get('description') or item.get('name') or item.get('indicator') or item.get('image_path') or item.get('process_name') or item.get('title') or ""
                        if not desc:
                            for v in item.values():
                                if isinstance(v, str) and len(v) > 3:
                                    desc = v
                                    break
                            if not desc: desc = str(item)[:150]
                        
                        sev = str(item.get('severity', item.get('level', str('info')))).lower()
                        
                        raw_str = str(item).lower()
                        evt_type = str(item.get('event_type', item.get('type', ''))).lower()
                        if sev in ['info', 'low', 'unknown', 'none', '']:
                            if any(k in raw_str for k in ['malware', 'trojan', 'inject', 'payload', 'exploit', 'ransomware', 'mimikatz', 'backdoor']):
                                sev = 'critical'
                            elif any(k in raw_str for k in ['fail', 'block', 'deny', 'suspicious', 'unauthorized', 'error', 'warning']):
                                sev = 'high'
                            elif 'audit failure' in evt_type or 'timeout' in raw_str or 'exception' in raw_str:
                                sev = 'medium'
                        
                        score = item.get('risk_score', item.get('score', 0))
                        
                        raw_json_str = ""
                        try:
                            raw_json_str = json.dumps(item, indent=2)
                        except Exception:
                            raw_json_str = str(item)
                            
                        parsed_fields = {}
                        for k, v in item.items():
                            if isinstance(v, (str, int, float, bool)):
                                parsed_fields[k] = v
                                
                        evidence.append({
                            'id': eid,
                            'timestamp': item.get('timestamp', item.get('time', datetime.utcnow().isoformat())),
                            'source': source_name,
                            'description': str(desc)[:200],
                            'risk_score': score,
                            'severity': sev,
                            'tags': [],
                            'raw_log': raw_json_str,
                            'parsed_fields': parsed_fields,
                            'mitre_technique': item.get('mitre_id', item.get('mitre_technique', '')),
                            'mitre_name': item.get('mitre_name', '')
                        })
                        eid += 1
                    

    write('evidence', evidence)
    print(f'[AEGIS sync] evidence: {len(evidence)} items')


def _sync_analysis():
    """Populate analysis recursively from Evidence Analysis folder."""
    analysis = []
    aid = 1
    if os.path.exists(EVIDENCE_ANALYSIS_PATH):
        for root, _, files in os.walk(EVIDENCE_ANALYSIS_PATH):
            for file in files:
                if file.endswith('.json'):
                    filepath = os.path.join(root, file)
                    source_name = os.path.basename(os.path.dirname(filepath))
                    data = load_aegis_json(filepath)
                    
                    items = []
                    if isinstance(data, list):
                        items = data
                    elif isinstance(data, dict):
                        for k, v in data.items():
                            if isinstance(v, list):
                                items.extend(v)
                        if not items and data:
                            items = [data]
                            
                    for item in items:
                        if not isinstance(item, dict): continue
                            
                        desc = item.get('description') or item.get('message') or item.get('details') or item.get('summary') or ""
                        if not desc:
                            for v in item.values():
                                if isinstance(v, str) and len(v) > 5:
                                    desc = v
                                    break
                            if not desc: desc = str(item)[:150]
                                
                        sev = str(item.get('severity', item.get('level', str('info')))).lower()
                        if sev not in ['critical', 'high', 'medium', 'low', 'info']: sev = 'info'
                        score = item.get('risk_score', item.get('score', 0))
                        
                        analysis.append({
                            'id': aid,
                            'timestamp': item.get('timestamp', item.get('time', datetime.utcnow().isoformat())),
                            'module': source_name,
                            'finding': str(desc)[:250],
                            'risk_score': score,
                            'severity': sev,
                            'raw_data': item,
                        })
                        aid += 1
                        if aid > 2000: break
                    if aid > 2000: break

    write('analysis', analysis)
    print(f'[AEGIS sync] analysis: {len(analysis)} items')


def _sync_incidents():
    """Populate incidents from log analysis."""
    log_incidents = load_aegis_json(LOG_INCIDENTS_PATH, default=[])

    incidents = []
    iid = 1

    for inc in log_incidents[:1000]:
        timeline_entries = inc.get('timeline', [])
        max_sev = inc.get('max_severity', 'LOW').upper()
        sev_map = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low', 'COMPROMISED': 'high'}
        severity = sev_map.get(max_sev, 'low')

        attack_timeline = []
        for idx, ev in enumerate(timeline_entries):
            attack_timeline.append({
                "step": idx + 1,
                "time": ev.get('timestamp', ''),
                "event": ev.get('type', ev.get('rule_id', 'Unknown')),
                "severity": (ev.get('severity') or 'LOW').lower(),
                "evidence_id": ev.get('evidence_id') or ev.get('id'),
            })
        # Sort attack timeline by time so order is chronological
        attack_timeline.sort(key=lambda x: (x['time'] or ''))
        for idx, step in enumerate(attack_timeline, start=1):
            step['step'] = idx

        mitre_list = []
        raw_mitre = inc.get('mitre_mappings', [])
        for mid, t in enumerate(raw_mitre, start=1):
            parts = str(t).split(' - ', 1)
            tid = parts[0] if len(parts) > 0 else f'T000{mid}'
            tname = parts[1] if len(parts) > 1 else str(t)
            mitre_list.append({
                "id": tid,
                "name": tname,
                "tactic": "Execution"
            })

        incidents.append({
            'id': iid,
            'incident_id': inc.get('incident_id', str(iid)),
            'title': ', '.join(inc.get('attack_types', ['Security Incident']))[:120],
            'summary': f"Detected {len(timeline_entries)} anomalous events resulting in {severity} threat level.",
            'affected_host': str(inc.get('affected_host', timeline_entries[0].get('computer', 'Unknown Host') if timeline_entries else 'Unknown')),
            'affected_user': str(inc.get('affected_user', 'System')),
            'status': 'Open',
            'severity': severity,
            'risk_score': inc.get('risk_score', 0),
            'attack_timeline': attack_timeline,
            'mitre_techniques': mitre_list,
            'correlated_evidence': [f"Log entries: {len(timeline_entries)}"],
            'notes': '',
            'created_at': time.time(),
        })
        iid += 1

    write('incidents', incidents)
    print(f'[AEGIS sync] incidents: {len(incidents)} items')


def _sync_process():
    """Populate process list from process analysis results."""
    proc_data = load_aegis_json(PROCESS_RESULTS_PATH)
    procs = []
    for idx, p in enumerate(proc_data.get('suspicious_processes', []), start=1):
        procs.append({
            'id': idx,
            'process_name': p.get('process_name', ''),
            'process_id': p.get('process_id', 0),
            'parent_process_id': p.get('parent_process_id'),
            'parent_process_name': p.get('parent_process_name', ''),
            'image_path': p.get('image_path', ''),
            'command_line': p.get('command_line', ''),
            'risk_score': p.get('risk_score', 0),
            'severity': p.get('severity', 'Unknown').lower(),
            'attack_stage': p.get('attack_stage', ''),
            'techniques': p.get('techniques', []),
            'reasons': p.get('reasons', []),
            'created_at': time.time(),
        })
    summary = proc_data.get('analysis_summary', {})
    write('process', procs)
    print(f'[AEGIS sync] process: {len(procs)} suspicious / {summary.get("total_processes", "?")} total')


def _sync_networks():
    """Populate network connections from external_connections.json."""
    net_data = load_aegis_json(NET_CONNECTIONS_PATH)
    nets = []
    for idx, conn in enumerate(net_data.get('connections', []), start=1):
        nets.append({
            'id': idx,
            'timestamp': net_data.get('report_generated', datetime.utcnow().isoformat()),
            'remote_ip': conn.get('remote_ip', conn.get('foreign_addr', '')),
            'remote_port': conn.get('remote_port', conn.get('foreign_port', 0)),
            'local_ip': conn.get('local_ip', conn.get('local_addr', '')),
            'local_port': conn.get('local_port', 0),
            'protocol': conn.get('protocol', 'TCP'),
            'state': conn.get('state', ''),
            'process': conn.get('process', conn.get('program_name', '')),
            'severity': 'info',
            'created_at': time.time(),
        })
    # If empty connections list, add a summary record from statistics
    if not nets:
        stats = net_data.get('statistics', {})
        nets.append({
            'id': 1,
            'timestamp': net_data.get('report_generated', datetime.utcnow().isoformat()),
            'remote_ip': 'N/A',
            'remote_port': 0,
            'local_ip': 'N/A',
            'local_port': 0,
            'protocol': 'N/A',
            'state': 'No external connections detected',
            'process': '',
            'total_connections': net_data.get('total_connections', 0),
            'unique_remote_ips': stats.get('unique_remote_ips_count', 0),
            'severity': 'info',
            'created_at': time.time(),
        })
    write('networks', nets)
    print(f'[AEGIS sync] networks: {len(nets)} item(s)')


def _sync_timeline():
    """
    Populate timeline from advanced_analyzed_timeline.json.
    """
    raw = load_aegis_json(TIMELINE_PATH, default=[])
    events = []
    
    for idx, ev in enumerate(raw[:1000], start=1):
        sev_num = ev.get('severity', 1)
        sev_label = 'critical' if sev_num >= 4 else ('high' if sev_num == 3 else ('medium' if sev_num == 2 else 'low'))
        
        raw_str = ev.get('strings', ev.get('message', ''))
        desc = str(raw_str)
        if isinstance(raw_str, str) and raw_str.strip().startswith('[') and raw_str.strip().endswith(']'):
            try:
                parsed = json.loads(raw_str)
                if isinstance(parsed, list):
                    desc = " | ".join(str(x) for x in parsed if x)
            except:
                pass
                
        # Determine better type categorization based on log_type or event_type
        log_type = str(ev.get('log_type', '')).lower()
        evt_type = str(ev.get('event_type', '')).lower()
        
        if 'network' in log_type or 'firewall' in log_type or 'connection' in evt_type:
            cat_type = 'Network'
        elif 'security' in log_type or 'sysmon' in log_type or sev_num >= 3:
            cat_type = 'Suspicious'
        elif 'application' in log_type:
            cat_type = 'Application'
        elif 'system' in log_type or 'setup' in log_type:
            cat_type = 'System'
        else:
            cat_type = ev.get('stage', 'Other')

        events.append({
            'id': idx,
            'timestamp': ev.get('timestamp', ''),
            'event': ev.get('event_type', ev.get('log_type', 'Event')),
            'description': desc[:200],
            'process': ev.get('source_name', ''),
            'related_ip': ev.get('ip', 'N/A'),
            'host': ev.get('computer_name', ''),
            'type': cat_type,
            'severity': sev_label,
            'risk_score': ev.get('risk_score', 0),
            'created_at': time.time(),
        })
    write('timeline', events)
    print(f'[AEGIS sync] timeline: {len(events)} events (capped at 1000)')


def _sync_logs():
    """Populate logs from log analysis incident timeline events."""
    log_incidents = load_aegis_json(LOG_INCIDENTS_PATH, default=[])
    logs = []
    lid = 1
    for inc in log_incidents[:50]:  # 50 incidents, first few timeline events each
        for ev in inc.get('timeline', [])[:5]:
            sev_label = ev.get('severity', 'LOW').lower()
            logs.append({
                'id': lid,
                'timestamp': ev.get('timestamp', ''),
                'rule_id': ev.get('rule_id', ''),
                'type': ev.get('type', ''),
                'severity': sev_label,
                'mitre': ev.get('mitre', ''),
                'computer': ev.get('computer', ''),
                'details': ev.get('details', '')[:300],
                'incident_id': inc.get('incident_id', ''),
                'created_at': time.time(),
            })
            lid += 1
    write('logs', logs)
    print(f'[AEGIS sync] logs: {len(logs)} entries')


def _sync_events():
    """Populate events from critical_threats + memory execution report."""
    threats = load_aegis_json(CRITICAL_THREATS_PATH)
    exec_rep = load_aegis_json(MEM_EXEC_REPORT_PATH)

    events = []
    eid = 1
    gen_ts = threats.get('generated_at', datetime.utcnow().isoformat())

    # Overview event
    summary = threats.get('summary', {})
    events.append({
        'id': eid, 'eid': eid,
        'timestamp': gen_ts,
        'type': 'AEGIS Scan Completed',
        'description': f'AEGIS scan finished. Critical: {summary.get("critical", 0)}, High: {summary.get("high", 0)}',
        'severity': 'info',
        'created_at': time.time(),
    })
    eid += 1

    # Memory scan event
    if exec_rep:
        events.append({
            'id': eid,
            'timestamp': exec_rep.get('end_time', gen_ts),
            'type': 'Memory Analysis Completed',
            'description': f'Memory dump analyzed. Risk: {exec_rep.get("risk_level", "?")} '
                           f'(score {exec_rep.get("total_risk_score", 0)}). '
                           f'{exec_rep.get("indicators_count", 0)} indicator(s) found.',
            'severity': 'critical' if exec_rep.get('risk_level') == 'CRITICAL' else 'high',
            'duration_seconds': exec_rep.get('duration_seconds', 0),
            'created_at': time.time(),
        })
        eid += 1

    # Per-category threat events
    for category, results in threats.get('details', {}).items():
        if isinstance(results, dict):
            items = results.get('critical', []) + results.get('high', [])
            if items:
                events.append({
                    'id': eid,
                    'timestamp': gen_ts,
                    'type': f'Threat Detected — {category.replace("_", " ").title()}',
                    'description': f'{len(items)} threat(s) identified by {category}.',
                    'severity': 'critical' if results.get('critical') else 'high',
                    'created_at': time.time(),
                })
                eid += 1

    write('events', events)
    print(f'[AEGIS sync] events: {len(events)} items')


def log_activity(action, detail=""):
    """Log admin activity to activity_log.json"""
    log_path = os.path.join(DATA_DIR, 'activity_log.json')
    try:
        if os.path.exists(log_path):
            with open(log_path, 'r', encoding='utf-8') as f:
                logs = json.load(f)
        else:
            logs = []
        logs.append({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "action": action,
            "detail": detail,
            "ip": request.remote_addr
        })
        logs = logs[-500:]
        with open(log_path, 'w', encoding='utf-8') as f:
            json.dump(logs, f, ensure_ascii=False, indent=2)
    except Exception as exc:
        print(f'[AEGIS] Activity log write error: {exc}')


def check_brute_force(ip):
    """Returns True if IP is locked out."""
    now = time.time()
    attempts = login_attempts.get(ip, [])
    attempts = [t for t in attempts if now - t < LOCKOUT_SECONDS]
    login_attempts[ip] = attempts
    return len(attempts) >= MAX_ATTEMPTS


def record_attempt(ip):
    now = time.time()
    attempts = login_attempts.get(ip, [])
    attempts = [t for t in attempts if now - t < LOCKOUT_SECONDS]
    attempts.append(now)
    login_attempts[ip] = attempts


def clear_attempts(ip):
    login_attempts.pop(ip, None)


def require_auth(f):
    """Decorator to protect API routes."""
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('X-Auth-Token') or request.cookies.get('aegis_token')
        if not token or token != session.get('token'):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


def require_csrf(f):
    """Decorator to validate CSRF token on mutating requests."""
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            # Skip CSRF for login/logout
            if request.path in ('/api/auth/login', '/api/auth/logout'):
                return f(*args, **kwargs)
            csrf = request.headers.get('X-CSRF-Token')
            sess_token = session.get('token')
            if not csrf or csrf_tokens.get(csrf) != sess_token:
                return jsonify({"error": "CSRF validation failed"}), 403
        return f(*args, **kwargs)
    return decorated


app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_FILE_DIR'] = os.path.join(BASE_DIR, 'flask_session')
app.config['SESSION_PERMANENT'] = False
Session(app)
CORS(app, supports_credentials=True)

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')
socketio_instance = socketio

@socketio.on('connect')
def test_connect():
    emit('aegis_event', {'type': 'CONNECTED', 'data': 'WebSocket connected'})


# ============================================================
# Static file serving
# ============================================================

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'login.html')


@app.route('/dashboard')
def dashboard():
    token = request.cookies.get('aegis_token')
    if not token or token != session.get('token'):
        return redirect('/')
    return send_from_directory(BASE_DIR, 'dashboard.html')


@app.route('/<path:filename>')
def static_files(filename):
    return send_from_directory(BASE_DIR, filename)


# ============================================================
# Authentication Endpoints
# ============================================================

@app.route('/api/auth/login', methods=['POST'])
def login():
    ip = request.remote_addr

    if check_brute_force(ip):
        return jsonify({
            "error": "Too many failed attempts. Account locked.",
            "lockout_seconds": LOCKOUT_SECONDS
        }), 429

    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    # Verify bcrypt hash
    is_valid = False
    if username == ADMIN_USERNAME:
        try:
            if bcrypt.checkpw(password.encode(), ADMIN_PASSWORD_HASH.encode()):
                is_valid = True
        except Exception:
            pass

    if not is_valid:
        record_attempt(ip)
        attempts_left = MAX_ATTEMPTS - len(login_attempts.get(ip, []))
        return jsonify({
            "error": "Invalid credentials",
            "attempts_remaining": max(0, attempts_left)
        }), 401

    clear_attempts(ip)
    token = secrets.token_hex(32)
    session['token'] = token
    session['username'] = username
    session['login_time'] = time.time()

    log_activity("LOGIN", f"Admin '{username}' logged in")

    response = make_response(jsonify({
        "success": True,
        "token": token,
        "username": username
    }))
    response.set_cookie(
        'aegis_token', token,
        httponly=True,
        samesite='Strict',
        max_age=3600
    )
    return response


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    username = session.get('username', 'unknown')
    log_activity("LOGOUT", f"Admin '{username}' logged out")
    # Revoke CSRF tokens for this session
    token = session.get('token')
    for k in list(csrf_tokens.keys()):
        if csrf_tokens[k] == token:
            del csrf_tokens[k]
    session.clear()
    response = make_response(jsonify({"success": True}))
    response.delete_cookie('aegis_token')
    return response


@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    token = request.headers.get('X-Auth-Token') or request.cookies.get('aegis_token')
    if token and token == session.get('token'):
        return jsonify({
            "authenticated": True,
            "username": session.get('username'),
            "login_time": session.get('login_time')
        })
    return jsonify({"authenticated": False}), 401


@app.route('/api/csrf-token', methods=['GET'])
@require_auth
def get_csrf_token():
    """Generate a CSRF token for the current session."""
    csrf = secrets.token_hex(24)
    csrf_tokens[csrf] = session.get('token')
    # Clean old tokens (keep max 20 per session)
    sess_token = session.get('token')
    sess_tokens = [k for k, v in csrf_tokens.items() if v == sess_token]
    if len(sess_tokens) > 20:
        for old in sess_tokens[:-20]:
            csrf_tokens.pop(old, None)
    return jsonify({"csrf_token": csrf})


@app.route('/api/auth/change-password', methods=['POST'])
@require_auth
def change_password():
    global ADMIN_PASSWORD_HASH
    data = request.get_json() or {}
    current = data.get('current_password', '')
    new_pwd = data.get('new_password', '')

    if not current or not new_pwd:
        return jsonify({"error": "Both current and new password required"}), 400
    if len(new_pwd) < 8:
        return jsonify({"error": "New password must be at least 8 characters"}), 400

    if not bcrypt.checkpw(current.encode(), ADMIN_PASSWORD_HASH.encode()):
        return jsonify({"error": "Current password is incorrect"}), 401

    new_hash = bcrypt.hashpw(new_pwd.encode(), bcrypt.gensalt()).decode()
    ADMIN_PASSWORD_HASH = new_hash

    # Persist new hash to .env file so it survives server restarts
    env_path = os.path.join(BASE_DIR, '.env')
    try:
        lines = []
        if os.path.exists(env_path):
            with open(env_path, 'r', encoding='utf-8') as fh:
                lines = fh.readlines()
        new_lines = []
        found = False
        for line in lines:
            if line.startswith('AEGIS_ADMIN_HASH='):
                new_lines.append(f'AEGIS_ADMIN_HASH={new_hash}\n')
                found = True
            else:
                new_lines.append(line)
        if not found:
            new_lines.append(f'AEGIS_ADMIN_HASH={new_hash}\n')
        with open(env_path, 'w', encoding='utf-8') as fh:
            fh.writelines(new_lines)
    except Exception:
        pass  # In-memory update above is still applied

    log_activity("CHANGE_PASSWORD", "Admin changed their password")
    return jsonify({"success": True, "message": "Password updated successfully"})


# ============================================================
# Data API Endpoints (protected)
# ============================================================

@app.route('/api/<entity>', methods=['GET', 'POST'])
@require_auth
def collection(entity):
    if entity not in ENTITIES:
        abort(404)
    if request.method == 'GET':
        with lock:
            return jsonify(read(entity))

    payload = request.get_json() or {}
    with lock:
        items = read(entity)
        new_id = max((i.get('id', 0) if isinstance(i.get('id', 0), int) else 0 for i in items), default=0) + 1
        payload['id'] = new_id
        payload.setdefault('created_at', time.time())
        items.append(payload)
        write(entity, items)
    log_activity("CREATE", f"Added item to {entity}")
    return jsonify(payload), 201


@app.route('/api/<entity>/<item_id>', methods=['GET', 'PUT', 'DELETE'])
@require_auth
def item(entity, item_id):
    if entity not in ENTITIES:
        abort(404)
    with lock:
        items = read(entity)
        found = next((x for x in items if str(x.get('id')) == str(item_id)), None)
        if request.method == 'GET':
            if found is None:
                abort(404)
            return jsonify(found)

        if request.method == 'PUT':
            if found is None:
                abort(404)
            update = request.get_json() or {}
            found.update(update)
            write(entity, items)
            log_activity("UPDATE", f"Updated {entity}/{item_id}")
            return jsonify(found)

        if found is None:
            abort(404)
        items = [x for x in items if str(x.get('id')) != str(item_id)]
        write(entity, items)
        log_activity("DELETE", f"Deleted {entity}/{item_id}")
        return ('', 204)


@app.route('/api/stats', methods=['GET'])
@require_auth
def stats():
    """Aggregate statistics for dashboard overview."""
    evidence = read('evidence')
    incidents = read('incidents')
    processes = read('process')
    networks = read('networks')
    timeline = read('timeline')

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for e in evidence:
        s = e.get('severity', 'low').lower()
        if s in severity_counts:
            severity_counts[s] += 1

    active_incidents = sum(1 for i in incidents if i.get('status') in ('Active', 'Investigating', 'Open'))
    suspicious_procs = sum(1 for p in processes if p.get('severity') in ['critical', 'high'])

    # Timeline events by day (last 7 days)
    timeline_by_day = {}
    for event in timeline:
        ts = event.get('timestamp', '')
        if ts:
            day = ts[:10]
            timeline_by_day[day] = timeline_by_day.get(day, 0) + 1

    # Evidence by type
    evidence_by_type = {}
    for e in evidence:
        t = e.get('source', 'Unknown')
        evidence_by_type[t] = evidence_by_type.get(t, 0) + 1

    return jsonify({
        "total_incidents": len(incidents),
        "active_incidents": active_incidents,
        "total_evidence": len(evidence),
        "high_risk_alerts": severity_counts['critical'] + severity_counts['high'],
        "suspicious_processes": suspicious_procs,
        "network_connections": len(networks),
        "severity_distribution": severity_counts,
        "timeline_events": len(timeline),
        "timeline_by_day": timeline_by_day,
        "evidence_by_type": evidence_by_type,
        "last_updated": datetime.utcnow().isoformat() + "Z"
    })


@app.route('/api/sync', methods=['POST'])
@require_auth
def trigger_sync():
    """Re-sync dashboard data from all AEGIS engine outputs on demand."""
    try:
        sync_from_aegis()
        log_activity("SYNC", "Manual dashboard sync triggered")
        return jsonify({"success": True, "message": "Dashboard data refreshed successfully"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/activity_log', methods=['GET'])
@require_auth
def activity_log():
    log_path = os.path.join(DATA_DIR, 'activity_log.json')
    if not os.path.exists(log_path):
        return jsonify([])
    with open(log_path, 'r', encoding='utf-8') as f:
        try:
            logs = json.load(f)
            # Return newest first
            return jsonify(list(reversed(logs)))
        except Exception:
            return jsonify([])


# ============================================================
# File System Forensics API
# ============================================================

@app.route('/api/file-forensics', methods=['GET'])
@require_auth
def file_forensics():
    """
    Return file system forensics summary for the dashboard widget.

    Primary source : dashboard/data/file_forensics.json  (pre-built by feed_file_forensics())
    Live fallback  : Evidence Analysis/file_analysis/file_analysis_results.json
                     + Digital Evidence/File System/cache/deleted_files.json

    Query params:
      ?source=raw   force live fallback even if cached file exists
    """
    force_raw = request.args.get('source', '').lower() == 'raw'

    # ── Try pre-built dashboard cache first ──────────────────────────────────
    cached_path = os.path.join(DATA_DIR, 'file_forensics.json')
    if not force_raw and os.path.exists(cached_path):
        data = load_aegis_json(cached_path)
        if data:
            return jsonify(data)

    # ── Live fallback: read directly from analyzer output ────────────────────
    analysis = load_aegis_json(FILE_FORENSICS_PATH)
    deleted  = load_aegis_json(FILE_DELETED_PATH)

    findings = []
    stats    = {}
    overall  = 'UNKNOWN'

    if analysis:
        findings = analysis.get('findings', [])
        stats    = analysis.get('statistics', {})
        overall  = analysis.get('overall_risk', 'UNKNOWN')

    del_total     = stats.get('total_deleted', 0)
    high_risk_del = stats.get('high_risk_deleted', 0)
    ransomware    = analysis.get('ransomware_assessment', {}) if analysis else {}

    # Extract top deleted extensions from raw deleted records if available
    top_extensions = []
    if deleted and isinstance(deleted, dict):
        ext_counter = {}
        for rec in deleted.get('deleted_files', []):
            ext = rec.get('extension', '').lower()
            if ext:
                ext_counter[ext] = ext_counter.get(ext, 0) + 1
        top_extensions = [{'extension': k, 'count': v} for k, v in sorted(ext_counter.items(), key=lambda x: x[1], reverse=True)[:10]]

    # Fallback count from raw deleted_files.json
    if del_total == 0 and deleted:
        del_total = deleted.get('total_deleted', 0)

    # Build hourly deletion timeline
    deletion_timeline = []
    hourly: dict = {}
    for entry in analysis.get('timeline_reconstruction', []) if analysis else []:
        ts = entry.get('timestamp', '')
        if ts:
            bucket = ts[:13] + ':00'
            hourly[bucket] = hourly.get(bucket, 0) + 1
    for hour, count in sorted(hourly.items()):
        deletion_timeline.append({'hour': hour, 'count': count})

    # Trim findings for API response
    api_findings = []
    for i, f in enumerate(findings[:100]):
        mitres = [
            m.get('id', '') for m in f.get('mitre_techniques', [])
            if isinstance(m, dict)
        ]
        api_findings.append({
            'id':             f.get('finding_id', f'FA-{i+1:03d}'),
            'rule':           f.get('rule', ''),
            'severity':       f.get('severity', 'medium'),
            'description':    f.get('description', '')[:300],
            'affected_count': f.get('affected_count', 0),
            'confidence':     f.get('confidence', 0.7),
            'mitre_ids':      mitres,
            'timestamp':      (
                f.get('timeframe', {}).get('deleted_at') or
                f.get('timeframe', {}).get('start') or
                datetime.utcnow().isoformat() + 'Z'
            ),
        })

    payload = {
        'generated_at':          datetime.utcnow().isoformat() + 'Z',
        'overall_risk':          overall,
        'total_deleted':         del_total,
        'high_risk_deleted':     high_risk_del,
        'system_files_deleted':  stats.get('system_files_deleted', 0),
        'log_files_deleted':     stats.get('log_files_deleted', 0),
        'top_affected_dirs':     stats.get('top_affected_dirs', [])[:10],
        'top_extensions':        top_extensions,
        'ransomware_assessment': ransomware,
        'deletion_timeline':     deletion_timeline,
        'findings':              api_findings,
        'total_findings':        len(api_findings),
        'source':                'live' if force_raw or not os.path.exists(cached_path) else 'cache',
    }
    return jsonify(payload)


@app.route('/api/export/pdf', methods=['GET'])
@require_auth
def export_pdf():
    """Generate a full forensic PDF report and return as download."""
    import io
    from jinja2 import Template

    try:
        # 1. Collect all data
        evidence = read('evidence')
        incidents = read('incidents')
        analysis = read('analysis')
        threats = load_aegis_json(CRITICAL_THREATS_PATH)

        # 2. Load pipeline metadata (generated by aegis_cli.py)
        meta_path = os.path.join(AEGIS_ROOT, 'pipeline_metadata.json')
        pipeline = load_aegis_json(meta_path, default={
            "pipeline_start": "N/A", "pipeline_end": "N/A",
            "duration_seconds": 0,
            "system_info": {}, "phases": []
        })

        # 3. Compute severity counts from ALL evidence
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        for e in evidence:
            s = (e.get('severity') or 'low').lower()
            if s in sev_counts:
                sev_counts[s] += 1
            sev_counts['total'] += 1

        total = max(sev_counts['total'], 1)
        sev_pct = {
            "critical": round(sev_counts['critical'] / total * 100, 1),
            "high":     round(sev_counts['high'] / total * 100, 1),
            "medium":   round(sev_counts['medium'] / total * 100, 1),
            "low":      round(sev_counts['low'] / total * 100, 1),
        }

        # 4. Top critical/high findings
        top_findings = sorted(
            [e for e in evidence if (e.get('severity') or '').lower() in ('critical', 'high')],
            key=lambda x: x.get('risk_score', 0), reverse=True
        )[:20]

        # Total failures across phases
        total_failed = sum(
            p.get('stats', {}).get('failed', 0) for p in pipeline.get('phases', [])
        )

        # 5. Limit evidence passed to template (appendix shows top 50 anyway)
        #    to prevent massive HTML and PDF memory issues with 90K+ items
        evidence_for_template = sorted(
            evidence,
            key=lambda x: x.get('risk_score', 0), reverse=True
        )[:50]

        # 6. Render the HTML template
        template_path = os.path.join(BASE_DIR, 'report_template.html')
        if not os.path.exists(template_path):
            return jsonify({"error": "report_template.html not found"}), 500

        with open(template_path, 'r', encoding='utf-8') as f:
            template = Template(f.read())

        report_date = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        html = template.render(
            report_date=report_date,
            pipeline=pipeline,
            evidence=evidence_for_template,
            incidents=incidents,
            threats=threats,
            sev_counts=sev_counts,
            sev_pct=sev_pct,
            top_findings=top_findings,
            total_failed=total_failed,
        )

        # 7. Convert HTML → PDF
        try:
            from xhtml2pdf import pisa  # type: ignore[import-untyped]
        except ImportError:
            return jsonify({
                "error": "PDF engine is not installed on the running server environment.",
                "details": "Install xhtml2pdf in the same Python environment used to run dashboard/app.py."
            }), 500

        pdf_buffer = io.BytesIO()
        pisa_status = pisa.CreatePDF(io.StringIO(html), dest=pdf_buffer)

        if pisa_status.err:
            return jsonify({"error": "PDF generation failed", "details": str(pisa_status.err)}), 500

        pdf_buffer.seek(0)
        log_activity("EXPORT", "Generated full forensic PDF report")

        response = make_response(pdf_buffer.read())
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = (
            f'attachment; filename=AEGIS_Forensic_Report_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.pdf'
        )
        return response

    except Exception as exc:
        import traceback
        traceback.print_exc()
        return jsonify({
            "error": "PDF generation failed unexpectedly",
            "details": str(exc)
        }), 500


@app.route('/api/export/evidence', methods=['GET'])
@require_auth
def export_evidence():
    """Export all evidence as JSON download."""
    evidence = read('evidence')
    log_activity("EXPORT", "Exported evidence as JSON")
    response = make_response(json.dumps(evidence, ensure_ascii=False, indent=2))
    response.headers['Content-Type'] = 'application/json'
    response.headers['Content-Disposition'] = f'attachment; filename=aegis_evidence_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.json'
    return response


@app.route('/api/export/incidents', methods=['GET'])
@require_auth
def export_incidents():
    """Export all incidents as JSON download."""
    incidents = read('incidents')
    log_activity("EXPORT", "Exported incidents as JSON")
    response = make_response(json.dumps(incidents, ensure_ascii=False, indent=2))
    response.headers['Content-Type'] = 'application/json'
    response.headers['Content-Disposition'] = f'attachment; filename=aegis_incidents_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.json'
    return response


@app.route('/api/evidence/<evidence_id>/tag', methods=['POST'])
@require_auth
def tag_evidence(evidence_id):
    """Add or remove a tag from an evidence item."""
    data = request.get_json() or {}
    tag = data.get('tag', '').strip()
    action = data.get('action', 'add')  # 'add' or 'remove'

    if not tag:
        return jsonify({"error": "Tag is required"}), 400

    with lock:
        items = read('evidence')
        found = next((x for x in items if str(x.get('id')) == str(evidence_id)), None)
        if found is None:
            abort(404)
        tags = found.get('tags', [])
        if action == 'add' and tag not in tags:
            tags.append(tag)
        elif action == 'remove' and tag in tags:
            tags.remove(tag)
        found['tags'] = tags
        write('evidence', items)

    log_activity("TAG", f"{'Added' if action == 'add' else 'Removed'} tag '{tag}' on evidence {evidence_id}")
    return jsonify({"success": True, "tags": found['tags']})


@app.route('/api/incidents/<incident_id>/notes', methods=['POST'])
@require_auth
def update_incident_notes(incident_id):
    """Update notes for an incident."""
    data = request.get_json() or {}
    notes = data.get('notes', '')

    with lock:
        items = read('incidents')
        found = next((x for x in items if str(x.get('id')) == str(incident_id)), None)
        if found is None:
            abort(404)
        found['notes'] = notes
        found['notes_updated'] = datetime.utcnow().isoformat() + "Z"
        write('incidents', items)

    log_activity("NOTES", f"Updated notes for incident {incident_id}")
    return jsonify({"success": True, "notes": notes})


# ============================================================
# Reactive & Graph Endpoints
# ============================================================

@app.route('/api/events/stream')
@require_auth
def sse_stream():
    """Server-Sent Events for real-time dashboard updates."""
    from queue import Queue
    q = Queue()
    _sse_clients.append(q)

    def _stream():
        yield f"data: {json.dumps({'type': 'CONNECTED'})}\n\n"
        try:
            while True:
                msg = q.get()
                yield f"data: {msg}\n\n"
        finally:
            # Always clean up — prevents memory leak on disconnect or error
            if q in _sse_clients:
                _sse_clients.remove(q)

    return Response(stream_with_context(_stream()), mimetype="text/event-stream")


@app.route('/api/attack-graph', methods=['GET'])
@require_auth
def attack_graph_api():
    """
    Generates a graph structure (nodes/edges) from the latest fusion report.
    Used by vis.js on the frontend.
    """
    fusion_path = os.path.join(AEGIS_ROOT, 'Decision-engine', 'cache', 'fusion_report.json')
    report = load_aegis_json(fusion_path)
    
    nodes = []
    edges = []
    seen_nodes = set()

    def add_node(nid, label, group, severity='low', data=None):
        if nid not in seen_nodes:
            nodes.append({
                "id": str(nid),
                "label": str(label),
                "group": group,
                "severity": severity,
                "title": json.dumps(data, indent=2) if data else label
            })
            seen_nodes.add(nid)

    # 1. Root Node (The System)
    add_node("root", "AEGIS Shield", "system", "info")

    # 2. Extract entities from fusion report
    threats = report.get('details', {})
    for cat, results in threats.items():
        cat_id = f"cat_{cat}"
        add_node(cat_id, cat.replace('_', ' ').title(), "category", "medium")
        edges.append({"from": "root", "to": cat_id, "label": "monitoring"})

        # Drill down into critical/high threats
        items = results.get('critical', []) + results.get('high', [])
        for i, item in enumerate(items):
            item_id = f"{cat}_{i}"
            label = item.get('description', item.get('name', 'Threat'))[:30]
            sev = 'critical' if item in results.get('critical', []) else 'high'
            add_node(item_id, label, "threat", sev, data=item)
            edges.append({"from": cat_id, "to": item_id})

            # Connect to indicators (IPs, Files, etc.)
            for key in ['remote_ip', 'file_hash', 'process_name', 'image_path']:
                val = item.get(key)
                if val:
                    ind_id = f"ind_{val}"
                    add_node(ind_id, str(val), "indicator", "high")
                    edges.append({"from": item_id, "to": ind_id})

    return jsonify({"nodes": nodes, "edges": edges})


def analyze_behavior(timeline_data):
    """Simple Behavioral Detection Engine based on timeline sequences."""
    events = [str(e.get('event', '')) + " " + str(e.get('description', '')) for e in timeline_data]
    events_str = " | ".join(events).lower()
    
    detections = []
    
    # Rule 1: Ransomware Behavior
    if "shadow copy" in events_str or "vssadmin" in events_str:
        detections.append({
            "sequence": ["Volume Shadow Copy Deletion", "File Encryption/Deletion", "System State Alteration"],
            "attack": "Ransomware Behavior",
            "confidence": 0.95,
            "severity": "critical"
        })
            
    # Rule 2: Credential Dumping
    if "lsass" in events_str or "minidump" in events_str:
        detections.append({
            "sequence": ["Privilege Escalation", "LSASS Process Access", "Credential Extraction"],
            "attack": "Credential Dumping",
            "confidence": 0.88,
            "severity": "critical"
        })
            
    # Rule 3: Lateral Movement
    if "psexec" in events_str or "wmi" in events_str or "admin$" in events_str:
        detections.append({
            "sequence": ["Network Share Discovery", "Admin Share Access", "Remote Execution"],
            "attack": "Lateral Movement",
            "confidence": 0.75,
            "severity": "high"
        })
        
    # Rule 4: Evasion
    if "log cleared" in events_str or "eventvwr" in events_str:
        detections.append({
            "sequence": ["Security Tool Evasion", "Event Log Clearing", "Trace Deletion"],
            "attack": "Defense Evasion",
            "confidence": 0.85,
            "severity": "medium"
        })
            
    return detections

@app.route('/api/fusion', methods=['GET'])
@require_auth
def fusion_data():
    """Return Risk Fusion Engine decisions for the dashboard fusion panel."""
    fusion_path = os.path.join(AEGIS_ROOT, 'Decision-engine', 'cache', 'fusion_report.json')
    data = load_aegis_json(fusion_path, default={})
    
    # Inject dynamic behavioral detection
    timeline = load_aegis_json(TIMELINE_PATH, default=[])
    behaviors = analyze_behavior(timeline)
    
    # Calculate synthetic overall risk if none exists
    decisions = data.get('decisions', [])
    avg_risk = 0
    if decisions:
        avg_risk = sum(d.get('risk_score', 0) for d in decisions) / len(decisions)
    if behaviors and avg_risk < 70:
        avg_risk = 85 # Boost risk if critical behaviors detected
        
    data["overall_risk"] = int(avg_risk)
    data["behavioral_analysis"] = behaviors
    
    return jsonify(data)


@app.route('/api/decision', methods=['GET'])
@require_auth
def decision_data():
    """Return Decision Engine interactive approval results."""
    decision_path = os.path.join(AEGIS_ROOT, 'Decision-engine', 'cache', 'decision_engine_report.json')
    data = load_aegis_json(decision_path, default={})
    return jsonify(data)


if __name__ == '__main__':
    # Initial sync on startup
    with app.app_context():
        sync_from_aegis()
    
    debug_mode = os.getenv('AEGIS_DEBUG', 'False').lower() == 'true'
    socketio.run(app, host='0.0.0.0', port=int(os.getenv('AEGIS_PORT', 5000)), debug=debug_mode)

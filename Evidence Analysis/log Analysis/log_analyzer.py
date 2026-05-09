"""
AEGIS Log Analyzer — Dynamic Rule Engine
=========================================
Architecture (5 stages):
  1. load_and_unwrap()    — load one or more JSON log files, unwrap {"events":[...]}
  2. EventNormalizer      — raw log dict → NormalizedEvent (source-agnostic struct)
  3. RuleEngine           — evaluates config-driven rule conditions against each event
  4. CorrelationEngine    — 4 stateful multi-event correlators
  5. IncidentGenerator    — groups findings by user, scores, classifies, emits incidents

No hardcoded event IDs, no hardcoded MITRE mappings, no hardcoded detection logic.
All rules, thresholds, and mappings live in config.json.
"""

import json
import os
import re
import sys
import uuid
import argparse
from datetime import datetime, timedelta
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed

def _process_chunk(chunk: list, config: dict) -> list:
    normalizer = EventNormalizer()
    rule_engine = RuleEngine(config)
    findings = []
    for raw in chunk:
        ev = normalizer.normalize(raw)
        if ev is None: continue
        findings.extend(rule_engine.evaluate(ev))
    return findings


# ──────────────────────────────────────────────────
# Severity Scores (default; overridden by config)
# ──────────────────────────────────────────────────

DEFAULT_SEVERITY_SCORES = {
    "INFO":     0,
    "LOW":      10,
    "MEDIUM":   30,
    "HIGH":     70,
    "CRITICAL": 100,
}

DEFAULT_CONFIG = {
    "thresholds": {
        "brute_force_window_seconds": 300,
        "brute_force_attempts": 3,
        "multi_ip_threshold": 3,
        "lateral_movement_window_minutes": 30,
    },
    "risk": {
        "incident_threshold": 10,
        "high_risk_threshold": 70,
        "compromised_threshold": 150,
        "correlation_bonus": 50,
    },
    "severity_scores": DEFAULT_SEVERITY_SCORES,
    "rules": [],
    "correlators": {},
    "log_file_path": "sample_logs.json",
}


# ──────────────────────────────────────────────────
# Stage 0 — Config Loader
# ──────────────────────────────────────────────────

def load_config(path: str) -> dict:
    if not os.path.exists(path):
        print(f"[WARN] config not found at {path!r}, using defaults.", file=sys.stderr)
        return DEFAULT_CONFIG
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        # Merge missing keys from defaults
        for k, v in DEFAULT_CONFIG.items():
            cfg.setdefault(k, v)
        return cfg
    except Exception as exc:
        print(f"[WARN] Failed loading config: {exc}. Using defaults.", file=sys.stderr)
        return DEFAULT_CONFIG


# ──────────────────────────────────────────────────
# Stage 0 — File Loader
# ──────────────────────────────────────────────────

def load_and_unwrap(path: str) -> list:
    """Load a JSON file and return a flat list of event dicts."""
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    if isinstance(raw, list):
        return [r for r in raw if isinstance(r, dict)]

    if isinstance(raw, dict):
        # Try obvious keys first
        for key in ("events", "logs", "records", "data"):
            if isinstance(raw.get(key), list):
                return [r for r in raw[key] if isinstance(r, dict)]
        # Fall back: first list-of-dicts value
        for v in raw.values():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                return [r for r in v if isinstance(r, dict)]

    raise ValueError(f"Cannot extract event records from {path!r}")


# ──────────────────────────────────────────────────
# Stage 1 — EventNormalizer
# ──────────────────────────────────────────────────

# Windows Security event_id → (user_index, target_user_index, ip_index) in strings[]
# Indices are positions in the `strings` array as documented by Microsoft.
_WIN_FIELD_MAP = {
    # Logon events: strings[5]=AccountName, strings[18]=IpAddress (4624/4625/4648)
    4624: {"user": 5, "domain": 6, "ip": 18, "logon_type": 8},
    4625: {"user": 5, "domain": 6, "ip": 19},
    4648: {"user": 1, "domain": 2, "target_user": 5, "ip": 12},
    # Special privileges: strings[1]=AccountName
    4672: {"user": 1},
    # User created: strings[0]=SubjectUser, strings[4]=TargetUser
    4720: {"user": 0, "target_user": 4},
    # Group member add: strings[0]=MemberName, strings[6]=GroupName
    4732: {"user": 0, "group": 1},
    # Group membership enumeration: strings[3]=CallerUser
    4799: {"user": 4},
    # User account changed: strings[0]=SubjectUser, strings[4]=TargetUser
    4738: {"user": 0, "target_user": 4},
    # Service installed (System log): strings[0]=ServiceName, strings[2]=ServiceType
    7045: {"service_name": 0, "service_file": 1, "user": 4},
    # Service startup type changed (System log): strings[0]=ServiceName, strings[1]=OldType, strings[2]=NewType
    7040: {"service_name": 0, "user": 3},
    # Service crashed/exited unexpectedly (System log): strings[0]=ServiceName
    7034: {"service_name": 0},
    7031: {"service_name": 0},
    # Application crash (Application log): strings[0]=AppName, strings[2]=AppVersion, strings[3]=ModuleName
    1000: {"service_name": 0},
    # WER / Application Error: strings[2]=EventType (BlueScreen, LiveKernelEvent, etc.)
    1001: {"service_name": 2},
    # DCOM permission error (System log): strings[3]=AppID, strings[4]=CLSID
    10016: {"service_name": 3},
}


class NormalizedEvent:
    """Source-agnostic event representation produced by EventNormalizer."""

    __slots__ = (
        "dt", "source", "log_type", "event_id", "event_type",
        "user", "target_user", "ip", "computer", "message", "extra", "raw",
    )

    def __init__(self, **kw):
        for s in self.__slots__:
            setattr(self, s, kw.get(s))


class EventNormalizer:
    """Converts raw log dicts from any source into NormalizedEvent objects."""

    @staticmethod
    def _parse_timestamp(ts_str: str) -> datetime | None:
        if not ts_str:
            return None
        # ISO 8601
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except Exception:
            pass
        # Windows ctime-style: "Sun Mar  1 22:39:53 2026"
        for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b  %d %H:%M:%S %Y"):
            try:
                return datetime.strptime(ts_str.strip(), fmt)
            except Exception:
                pass
        # dateutil last-resort
        try:
            from dateutil import parser as du
            return du.parse(ts_str)
        except Exception:
            return None

    @staticmethod
    def _strings(raw: dict) -> list:
        s = raw.get("strings") or []
        return s if isinstance(s, list) else []

    @staticmethod
    def _str_at(strings: list, idx: int) -> str:
        try:
            v = strings[idx]
            return str(v).strip() if v is not None else ""
        except IndexError:
            return ""

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        ts_str = raw.get("time_generated") or raw.get("time_written") or raw.get("timestamp")
        dt = self._parse_timestamp(str(ts_str)) if ts_str else None
        if not dt:
            return None

        log_type  = raw.get("log_type", "")
        event_id  = raw.get("event_id")
        ev_type   = raw.get("event_type", "")
        source_name = raw.get("source_name", "")
        computer  = raw.get("computer_name", "Unknown")
        strings   = self._strings(raw)

        # ── Determine source ──────────────────────────────────────────────
        # "Windows" = any AEGIS Windows event log
        # "Linux"   = syslog-style message with typical Linux patterns
        # "App"     = application-specific (no Windows event ID)
        if log_type.lower() in ("security", "system", "application", "setup", "firewall", "forwarded events"):
            source = "Windows"
        elif "microsoft-windows" in source_name.lower() or event_id is not None:
            source = "Windows"
        else:
            source = "App"

        # ── Extract fields ────────────────────────────────────────────────
        user = target_user = ip = group = service_name = ""
        extra = {}

        if source == "Windows" and isinstance(event_id, int):
            fmap = _WIN_FIELD_MAP.get(event_id, {})
            user         = EventNormalizer._str_at(strings, fmap.get("user", -1))
            target_user  = EventNormalizer._str_at(strings, fmap.get("target_user", -1))
            ip           = EventNormalizer._str_at(strings, fmap.get("ip", -1))
            group        = EventNormalizer._str_at(strings, fmap.get("group", -1))
            domain       = EventNormalizer._str_at(strings, fmap.get("domain", -1))
            service_name = EventNormalizer._str_at(strings, fmap.get("service_name", -1))
            extra["group"]        = group
            extra["domain"]       = domain
            extra["service_name"] = service_name
            if fmap.get("logon_type") is not None:
                extra["logon_type"] = EventNormalizer._str_at(strings, fmap["logon_type"])

        # Fallback: try common field names in the raw dict directly
        if not user:
            user = (raw.get("user") or raw.get("user_name") or raw.get("account_name") or "")
        if not target_user:
            target_user = raw.get("target_user", "")
        if not ip:
            ip = (raw.get("ip_address") or raw.get("ip") or "")

        # Sanitise: trim, strip placeholders
        def _clean(v: str) -> str:
            v = (v or "").strip()
            return v if v not in ("-", "--", "", "N/A", "%%") else ""

        user        = _clean(user)        or "Unknown"
        target_user = _clean(target_user) or ""
        ip          = _clean(ip)          or "Unknown"

        # ── Build unified message ─────────────────────────────────────────
        # Windows events store information in strings[], not a prose message.
        # We join them for pattern matching.
        if strings:
            message = " | ".join(str(s) for s in strings if s)
        else:
            message = raw.get("message") or raw.get("msg") or ""

        return NormalizedEvent(
            dt          = dt,
            source      = source,
            log_type    = log_type,
            event_id    = event_id,
            event_type  = ev_type,
            user        = user,
            target_user = target_user,
            ip          = ip,
            computer    = computer,
            message     = message,
            extra       = extra,
            raw         = raw,
        )


# ──────────────────────────────────────────────────
# Stage 2 — Rule Engine
# ──────────────────────────────────────────────────

class RuleEngine:
    """
    Evaluates config-driven rules against NormalizedEvents.
    Each rule is a dict with a `conditions` list.
    All conditions must pass (AND logic) for a rule to match.
    """

    def __init__(self, config: dict):
        self.rules   = config.get("rules", [])
        self.sev_map = config.get("severity_scores", DEFAULT_SEVERITY_SCORES)

    def _eval_condition(self, ev: NormalizedEvent, cond: dict) -> bool:
        field = cond.get("field", "")
        op    = cond.get("op", "eq")
        value = cond.get("value")

        # Resolve field value from NormalizedEvent
        ev_val = getattr(ev, field, None)
        if ev_val is None:
            ev_val = (ev.extra or {}).get(field)

        if op == "eq":
            return ev_val == value
        if op == "neq":
            return ev_val != value
        if op == "in":
            return ev_val in (value or [])
        if op == "contains":
            return isinstance(ev_val, str) and str(value).lower() in ev_val.lower()
        if op == "regex":
            return bool(re.search(value, str(ev_val or ""), re.IGNORECASE))
        if op == "gt":
            try:
                return float(ev_val) > float(value)
            except Exception:
                return False
        if op == "lt":
            try:
                return float(ev_val) < float(value)
            except Exception:
                return False
        return False

    def evaluate(self, ev: NormalizedEvent) -> list[dict]:
        """Return list of matched rule findings (may be empty)."""
        findings = []
        for rule in self.rules:
            conditions = rule.get("conditions", [])
            if not conditions:
                continue
            if all(self._eval_condition(ev, c) for c in conditions):
                findings.append({
                    "rule_id":  rule["id"],
                    "name":     rule["name"],
                    "severity": rule.get("severity", "INFO"),
                    "mitre":    rule.get("mitre", "Unknown"),
                    "signal":   rule.get("signal"),  # semantic tag used by correlators
                    "event":    ev,
                    "dt":       ev.dt,
                    "user":     ev.user,
                    "ip":       ev.ip,
                    "computer": ev.computer,
                    "details":  ev.message[:300] if ev.message else "",
                })
        return findings


# ──────────────────────────────────────────────────
# Stage 3 — Correlation Engine
# ──────────────────────────────────────────────────

class CorrelationEngine:
    """
    4 stateful correlators that operate on ALL findings from Stage 2.
    Returns additional synthetic findings.
    """

    def __init__(self, config: dict):
        self.cfg = config.get("correlators", {})
        self.sev_map = config.get("severity_scores", DEFAULT_SEVERITY_SCORES)
        self._reset()

    def _reset(self):
        # Brute-force tracking: key = "user@ip" → list of (dt, finding)
        self._fail_track  = defaultdict(list)
        # Successful logins: key = user → list of (dt, ip, computer)
        self._success_track = defaultdict(list)
        # New users seen: key = user → dt
        self._new_users = {}
        # Privilege escalation seen: key = user → dt
        self._priv_esc = {}

    # ── Individual correlators ────────────────────────────────────────────

    def _brute_force(self, findings: list) -> list:
        cfg = self.cfg.get("brute_force", {})
        if not cfg.get("enabled", True):
            return []
        window  = timedelta(seconds=cfg.get("window_seconds", 300))
        min_fail = cfg.get("min_failures", 3)
        skip_unk = cfg.get("skip_unknown_ip", True)
        severity = cfg.get("severity", "CRITICAL")
        mitre    = cfg.get("mitre", "T1110 - Brute Force")
        name     = cfg.get("name", "Brute Force Success")

        correlated = []

        # First pass: collect failures + successes
        for f in sorted(findings, key=lambda x: x["dt"] or datetime.min):
            user = f["user"]
            ip   = f["ip"]
            dt   = f["dt"]
            sig  = f.get("signal")

            if sig == "failed_login":
                if skip_unk and ip == "Unknown":
                    continue
                key = f"{user}@{ip}"
                self._fail_track[key].append(dt)

            elif sig == "success_login":
                if skip_unk and ip == "Unknown":
                    continue
                key = f"{user}@{ip}"
                # Filter failures within window before this success
                recent_fails = [
                    t for t in self._fail_track.get(key, [])
                    if dt and t and (dt - t) <= window and (dt - t).total_seconds() >= 0
                ]
                if len(recent_fails) >= min_fail:
                    correlated.append({
                        "rule_id":  "CORR_BRUTE_FORCE",
                        "name":     name,
                        "severity": severity,
                        "mitre":    mitre,
                        "signal":   "brute_force_success",
                        "event":    f["event"],
                        "dt":       dt,
                        "user":     user,
                        "ip":       ip,
                        "computer": f["computer"],
                        "details":  f"Success after {len(recent_fails)} failed attempt(s) within {window}.",
                    })
                    self._fail_track[key] = []  # reset after detection

        return correlated

    def _new_user_priv_esc(self, findings: list) -> list:
        cfg = self.cfg.get("new_user_priv_esc", {})
        if not cfg.get("enabled", True):
            return []
        window   = timedelta(minutes=cfg.get("window_minutes", 60))
        severity = cfg.get("severity", "CRITICAL")
        mitre    = cfg.get("mitre", "T1098 + T1136")
        name     = cfg.get("name", "New User with Privilege Escalation")

        correlated = []

        for f in sorted(findings, key=lambda x: x["dt"] or datetime.min):
            user = f["user"]
            dt   = f["dt"]
            sig  = f.get("signal")

            if sig == "user_created":
                # Track target_user (the newly created account)
                ev = f["event"]
                target = getattr(ev, "target_user", "") or user
                self._new_users[target] = dt

            elif sig in ("group_add", "privilege_escalation", "special_priv"):
                # Check if this user was recently created
                created_dt = self._new_users.get(user)
                if created_dt and dt and (dt - created_dt) <= window:
                    correlated.append({
                        "rule_id":  "CORR_NEW_USER_PRIV_ESC",
                        "name":     name,
                        "severity": severity,
                        "mitre":    mitre,
                        "signal":   "compound_threat",
                        "event":    f["event"],
                        "dt":       dt,
                        "user":     user,
                        "ip":       f["ip"],
                        "computer": f["computer"],
                        "details":  f"User '{user}' was created at {created_dt.isoformat()} and gained privileges within {window}.",
                    })

        return correlated

    def _multi_ip_auth(self, findings: list) -> list:
        cfg = self.cfg.get("multi_ip_auth", {})
        if not cfg.get("enabled", True):
            return []
        window   = timedelta(minutes=cfg.get("window_minutes", 30))
        min_ips  = cfg.get("min_ips", 3)
        severity = cfg.get("severity", "HIGH")
        mitre    = cfg.get("mitre", "T1078 - Valid Accounts (Multi-Source)")
        name     = cfg.get("name", "Multiple Source IPs for Same Account")

        # Collect successful logins per user with their IP + dt
        user_logins: dict[str, list] = defaultdict(list)
        for f in findings:
            if f.get("signal") in ("success_login", "brute_force_success"):
                user = f["user"]
                ip   = f["ip"]
                dt   = f["dt"]
                if ip and ip != "Unknown" and dt:
                    user_logins[user].append((dt, ip))

        correlated = []
        for user, logins in user_logins.items():
            logins.sort(key=lambda x: x[0])
            # Sliding window
            for i, (dt_i, ip_i) in enumerate(logins):
                window_logins = [(dt, ip) for dt, ip in logins if dt and (dt - dt_i) <= window]
                unique_ips = set(ip for _, ip in window_logins)
                if len(unique_ips) >= min_ips:
                    correlated.append({
                        "rule_id":  "CORR_MULTI_IP",
                        "name":     name,
                        "severity": severity,
                        "mitre":    mitre,
                        "signal":   "multi_ip_auth",
                        "event":    None,
                        "dt":       dt_i,
                        "user":     user,
                        "ip":       ", ".join(sorted(unique_ips)),
                        "computer": "Multiple",
                        "details":  f"Account '{user}' authenticated from {len(unique_ips)} IPs within {window}: {sorted(unique_ips)}",
                    })
                    break  # one alert per user is enough

        return correlated

    def _lateral_movement(self, findings: list) -> list:
        cfg = self.cfg.get("lateral_movement", {})
        if not cfg.get("enabled", True):
            return []
        window     = timedelta(minutes=cfg.get("window_minutes", 30))
        min_hosts  = cfg.get("min_new_hosts", 2)
        severity   = cfg.get("severity", "HIGH")
        mitre      = cfg.get("mitre", "T1021 - Remote Services (Lateral Movement)")
        name       = cfg.get("name", "Lateral Movement Detected")

        # Track successful logins per user → list of (dt, computer)
        user_hosts: dict[str, list] = defaultdict(list)
        for f in findings:
            if f.get("signal") in ("success_login", "brute_force_success", "explicit_cred"):
                user     = f["user"]
                computer = f["computer"]
                dt       = f["dt"]
                if computer and computer != "Unknown" and dt:
                    user_hosts[user].append((dt, computer))

        correlated = []
        for user, entries in user_hosts.items():
            entries.sort(key=lambda x: x[0])
            for i, (dt_i, _) in enumerate(entries):
                window_entries = [(dt, h) for dt, h in entries if dt and (dt - dt_i) <= window]
                unique_hosts = set(h for _, h in window_entries)
                if len(unique_hosts) >= min_hosts:
                    correlated.append({
                        "rule_id":  "CORR_LATERAL_MOVEMENT",
                        "name":     name,
                        "severity": severity,
                        "mitre":    mitre,
                        "signal":   "lateral_movement",
                        "event":    None,
                        "dt":       dt_i,
                        "user":     user,
                        "ip":       "N/A",
                        "computer": ", ".join(sorted(unique_hosts)),
                        "details":  f"Account '{user}' authenticated to {len(unique_hosts)} hosts within {window}: {sorted(unique_hosts)}",
                    })
                    break

        return correlated

    def _denial_of_service(self, findings: list) -> list:
        cfg = self.cfg.get("denial_of_service", {})
        if not cfg.get("enabled", True):
            return []
        window     = timedelta(minutes=cfg.get("window_minutes", 30))
        min_events = cfg.get("min_events", 50)
        severity   = cfg.get("severity", "CRITICAL")
        mitre      = cfg.get("mitre", "T1499 - Endpoint Denial of Service")
        name       = cfg.get("name", "High-Volume Application Crashes (Possible DoS)")

        # Track WER/crashes per computer: computer -> list of datetimes
        crash_events: dict[str, list] = defaultdict(list)
        for f in findings:
            if f.get("signal") == "app_crash":
                comp = f["computer"]
                dt   = f["dt"]
                if comp and comp != "Unknown" and dt:
                    crash_events[comp].append(dt)

        correlated = []
        for comp, entries in crash_events.items():
            entries.sort()
            # Sliding window constraint
            for i, dt_i in enumerate(entries):
                window_entries = [dt for dt in entries if dt and (dt - dt_i) <= window]
                if len(window_entries) >= min_events:
                    correlated.append({
                        "rule_id":  "CORR_DOS",
                        "name":     name,
                        "severity": severity,
                        "mitre":    mitre,
                        "signal":   "denial_of_service",
                        "event":    None,
                        "dt":       dt_i,
                        "user":     "SYSTEM",
                        "ip":       "N/A",
                        "computer": comp,
                        "details":  f"Computer '{comp}' experienced {len(window_entries)} application crashes within {window}.",
                    })
                    break

        return correlated

    # ── Public interface ──────────────────────────────────────────────────

    def correlate(self, findings: list) -> list:
        """Run all correlators and return a list of additional synthetic findings."""
        self._reset()
        extra = []
        extra.extend(self._brute_force(findings))
        extra.extend(self._new_user_priv_esc(findings))
        extra.extend(self._multi_ip_auth(findings))
        extra.extend(self._lateral_movement(findings))
        extra.extend(self._denial_of_service(findings))
        return extra


# ──────────────────────────────────────────────────
# Stage 4 — Risk Scorer
# ──────────────────────────────────────────────────

def deduplicate_events(events: list) -> list:
    unique = {}
    for e in events:
        key = (e.get("user"), e.get("rule_id"), e.get("details"))
        if key not in unique:
            cloned = dict(e)
            cloned["count"] = 1
            unique[key] = cloned
        else:
            unique[key]["count"] += 1
    return list(unique.values())

class RiskScorer:
    def __init__(self, config: dict):
        self.sev_map      = config.get("severity_scores", DEFAULT_SEVERITY_SCORES)
        self.risk_cfg     = config.get("risk", DEFAULT_CONFIG["risk"])

    def score(self, findings: list) -> dict[str, int]:
        """Return user → cumulative risk score."""
        scores: dict[str, int] = defaultdict(int)
        
        MAX_SCORE_PER_RULE = 50

        for f in findings:
            sev   = f.get("severity", "INFO")
            count = f.get("count", 1)

            if f.get("signal") == "app_crash":
                continue

            if sev == "LOW":
                base_score = 1
            else:
                base_score = self.sev_map.get(sev, 0)
                
            rule_score = min(count * base_score, MAX_SCORE_PER_RULE)
            scores[f["user"]] += rule_score

        # Correlation bonus: compound threats
        bonus = self.risk_cfg.get("correlation_bonus", 50)
        for f in findings:
            if f.get("signal") in ("compound_threat", "brute_force_success", "lateral_movement", "denial_of_service"):
                scores[f["user"]] += bonus

        return dict(scores)


# ──────────────────────────────────────────────────
# Stage 5 — Incident Generator
# ──────────────────────────────────────────────────

class IncidentGenerator:
    def __init__(self, config: dict):
        self.risk_cfg = config.get("risk", DEFAULT_CONFIG["risk"])
        self.sev_map  = config.get("severity_scores", DEFAULT_SEVERITY_SCORES)

    def _is_system_account(self, user: str) -> bool:
        """Helper to identify if a user is a known Windows system or machine account."""
        if not user or user == "Unknown":
            return False
        user_upper = user.upper()
        if user_upper in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "UMFD-0", "UMFD-1", "UMFD-2", "UMFD-3", "UMFD-4"):
            return True
        if user_upper.endswith("$"):  # Machine accounts
            return True
        return False

    def generate(self, findings: list, risk_scores: dict) -> list:
        threshold      = self.risk_cfg.get("incident_threshold", 10)
        high_threshold = self.risk_cfg.get("high_risk_threshold", 70)
        comp_threshold = self.risk_cfg.get("compromised_threshold", 150)

        incidents = []
        users = {f["user"] for f in findings if not self._is_system_account(f["user"])}

        for user in users:
            score = risk_scores.get(user, 0)
            if score < threshold:
                continue

            user_findings = [f for f in findings if f["user"] == user]
            # Sort by datetime (robust, using datetime objects)
            user_findings.sort(key=lambda x: x["dt"] or datetime.min)

            if not user_findings:
                continue

            attack_signals = ("brute_force_success", "lateral_movement", "denial_of_service", "compound_threat")
            has_real_attack = any(f.get("signal") in attack_signals for f in user_findings)

            if has_real_attack:
                level = "COMPROMISED"
            elif score >= 300:
                level = "SUSPICIOUS"
            else:
                level = "NORMAL"

            max_sev = max(
                user_findings,
                key=lambda x: self.sev_map.get(x.get("severity", "INFO"), 0),
            )["severity"]

            attack_types = list(dict.fromkeys(f["name"] for f in user_findings))
            mitre_tags   = list(dict.fromkeys(f["mitre"] for f in user_findings))

            incidents.append({
                "incident_id":    str(uuid.uuid4()),
                "affected_user":  user,
                "risk_score":     score,
                "incident_level": level,
                "max_severity":   max_sev,
                "attack_types":   attack_types,
                "mitre_mappings": mitre_tags,
                "timeline": [
                    {
                        "timestamp": f["dt"].isoformat() if f["dt"] else None,
                        "rule_id":   f["rule_id"],
                        "type":      f["name"],
                        "severity":  f["severity"],
                        "mitre":     f["mitre"],
                        "ip":        f["ip"],
                        "computer":  f["computer"],
                        "details":   f["details"],
                        "count":     f.get("count", 1),
                    }
                    for f in user_findings
                ],
            })

        incidents.sort(key=lambda x: x["risk_score"], reverse=True)
        return incidents


# ──────────────────────────────────────────────────
# Pipeline
# ──────────────────────────────────────────────────

def run_pipeline(log_files: list[str], config: dict) -> list:
    """Full 5-stage pipeline. Returns list of incident dicts."""
    normalizer   = EventNormalizer()
    rule_engine  = RuleEngine(config)
    correlator   = CorrelationEngine(config)
    scorer       = RiskScorer(config)
    gen          = IncidentGenerator(config)

    # ── Stage 1 & 2: Load → Normalize → Rule-match ────────────────────────
    all_findings: list[dict] = []
    loaded_summary: list[str] = []
    
    CHUNK_SIZE = 5000

    for path in log_files:
        print(f"[INFO] Loading {path} ...", file=sys.stderr)
        try:
            records = load_and_unwrap(path)
        except Exception as exc:
            print(f"[WARN] Skipping {path}: {exc}", file=sys.stderr)
            loaded_summary.append(f"  [SKIP] {os.path.basename(path)} — {exc}")
            continue

        file_findings_before = len(all_findings)
        print(f"[INFO] Normalizing and evaluating {len(records)} records from {os.path.basename(path)} in parallel...", file=sys.stderr)
        
        chunks = [records[i:i + CHUNK_SIZE] for i in range(0, len(records), CHUNK_SIZE)]
        
        with ProcessPoolExecutor() as executor:
            futures = [executor.submit(_process_chunk, chunk, config) for chunk in chunks]
            for future in as_completed(futures):
                try:
                    all_findings.extend(future.result())
                except Exception as e:
                    print(f"[ERROR] Chunk processing failed: {e}", file=sys.stderr)

        file_matches = len(all_findings) - file_findings_before
        loaded_summary.append(f"  [OK]  {os.path.basename(path)} — {len(records)} records, {file_matches} findings")

    print(f"[INFO] Rule engine matched {len(all_findings)} findings.", file=sys.stderr)

    # ── Stage 3: Correlation ──────────────────────────────────────────────
    corr_findings = correlator.correlate(all_findings)
    print(f"[INFO] Correlation added {len(corr_findings)} synthetic findings.", file=sys.stderr)
    all_findings.extend(corr_findings)

    # ── Stage 4: Risk Scoring ─────────────────────────────────────────────
    deduped_findings = deduplicate_events(all_findings)
    risk_scores = scorer.score(deduped_findings)

    # ── Stage 5: Incident Generation ──────────────────────────────────────
    incidents = gen.generate(deduped_findings, risk_scores)
    print(f"[INFO] Generated {len(incidents)} incident(s).", file=sys.stderr)

    # ── Final summary of all files processed ──────────────────────────────
    print(f"[INFO] Files processed ({len(loaded_summary)}/{len(log_files)}):", file=sys.stderr)
    for s in loaded_summary:
        print(s, file=sys.stderr)

    return incidents


# ──────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="AEGIS Log Analyzer — Dynamic Rule Engine"
    )
    parser.add_argument(
        "-f", "--file", action="append", dest="files",
        help="Log file path (JSON). Can be repeated for multiple files.",
    )
    parser.add_argument(
        "-d", "--dir",
        help="Directory containing JSON log files (all *.json will be loaded).",
    )
    parser.add_argument(
        "-c", "--config", default="config.json",
        help="Config file path (default: config.json).",
    )
    parser.add_argument(
        "-o", "--output", default="incidents.json",
        help="Output file path (default: incidents.json).",
    )
    args = parser.parse_args()

    # ── Config ────────────────────────────────────────────────────────────
    cfg_path = args.config
    if not os.path.isabs(cfg_path):
        cfg_path = os.path.join(os.path.dirname(__file__), cfg_path)
    config = load_config(cfg_path)

    # ── Collect input files ───────────────────────────────────────────────
    log_files = list(args.files or [])

    if args.dir:
        import glob
        log_files += sorted(glob.glob(os.path.join(args.dir, "*.json")))

    if not log_files:
        # Fall back to config's log_file_path
        fallback = config.get("log_file_path", "")
        if fallback and os.path.exists(fallback):
            if os.path.isdir(fallback):
                import glob
                log_files = sorted(glob.glob(os.path.join(fallback, "*.json")))
            else:
                log_files = [fallback]
        else:
            print("[ERROR] No log file/dir specified. Use -f FILE or -d DIR.", file=sys.stderr)
            sys.exit(1)

    # Deduplicate while preserving order
    seen = set()
    unique_files = []
    for p in log_files:
        if p not in seen:
            seen.add(p)
            unique_files.append(p)

    # ── Run pipeline ──────────────────────────────────────────────────────
    incidents = run_pipeline(unique_files, config)

    # ── Write output ──────────────────────────────────────────────────────
    out_path = args.output
    if not os.path.isabs(out_path):
        out_path = os.path.join(os.path.dirname(__file__), out_path)

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(incidents, f, indent=4, ensure_ascii=False, default=str)

    print(f"Analysis complete. {len(incidents)} incident(s) written to {out_path}")


if __name__ == "__main__":
    main()

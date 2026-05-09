"""
hash_analyzer.py
================================================================================
AEGIS Hash Analyzer — Production-Level Malware Analysis Engine
Performs risk scoring, entropy analysis, digital signature validation,
and hash correlation on collected scan data.

Architecture:
  ConfigManager       — Loads, validates, and provides OS-specific config
  FileAnalyzer        — Per-file analysis (masquerading, entropy, signature …)
  CorrelationEngine   — Cross-file hash correlation
  ReportGenerator     — Produces structured SOC-friendly JSON reports
  Pipeline (main)     — Orchestrates all stages

FIX LOG (vs original):
  [FIX-1]  Safe permissions[3] access via `_safe_char()` helper
  [FIX-2]  Entropy calc errors are logged, not silently swallowed
  [FIX-3]  PowerShell sig check validates stdout content, not just returncode
  [FIX-4]  Empty / placeholder hashes skipped in correlation
  [FIX-5]  score is clamped to >= 0 at every accumulation point
  [FIX-6]  Whitelist uses path-component matching, not raw substring
  [FIX-7]  All paths normalised with pathlib before comparison
  [FIX-8]  Single unified `enable_entropy` flag (entropy_thresholds.enable)
  [FIX-9]  Entropy=0 files included in entropy report (visibility)
  [FIX-10] Signature check results are cached per file path
  [FIX-11] Debug mode logs skipped (whitelisted) files
  [FIX-12] Logging replaces bare print() calls throughout
  [FIX-13] Input JSON structure validated before processing
  [FIX-14] All dict accesses use .get() with safe defaults
  [FIX-15] Arabic strings removed from entropy level descriptions
================================================================================
"""

from __future__ import annotations

import json
import logging
import math
import os
import platform
import subprocess
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ──────────────────────────────────────────────────────────────────────────────
#  Logging setup
# ──────────────────────────────────────────────────────────────────────────────

def _setup_logger(debug: bool = False) -> logging.Logger:
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    return logging.getLogger("hash_analyzer")

log = _setup_logger()


# ──────────────────────────────────────────────────────────────────────────────
#  Default Configuration
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_CONFIG: Dict[str, Any] = {
    "correlation_threshold": 60,
    "min_confidence_score": 40,
    "enable_hash_correlation": True,
    "debug_mode": False,                         # [FIX-11] debug flag
    "modules": {                                  # [DESIGN] module toggles
        "entropy":    True,
        "signature":  True,
        "correlation": True,
    },
    "windows": {
        "system_names": [
            "svchost.exe", "lsass.exe", "explorer.exe", "winlogon.exe",
            "smss.exe", "csrss.exe", "services.exe", "spoolsv.exe",
            "taskmgr.exe", "dwm.exe", "conhost.exe",
        ],
        "system_paths": [
            "c:/windows/system32",
            "c:/windows/syswow64",
            "c:/windows",
            "c:/program files",
            "c:/program files (x86)",
        ],
        # [FIX-6] whitelist entries are now matched against individual path
        # *components* (lowercase), not raw substrings of the full path string.
        "whitelist_components": [
            "winsxs", "installer", "servicing", "update",
        ],
        "dangerous_extensions": [
            ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1",
            ".scr", ".vbs", ".js", ".wsf", ".msi",
        ],
    },
    "linux": {
        "system_names": [
            "systemd", "init", "kthreadd", "sshd", "cron",
            "bash", "sh", "sudo", "su", "login",
        ],
        "system_paths": [
            "/bin", "/sbin", "/usr/bin", "/usr/sbin",
            "/lib", "/usr/lib", "/lib64", "/usr/lib64",
        ],
        "whitelist_components": [
            "dpkg", "rpm", "apt", "pacman", "flatpak", "snap",
        ],
        "dangerous_extensions": [
            ".sh", ".py", ".pl", ".rb", ".elf",
            ".so", ".o", ".run", ".bin",
        ],
        "suspicious_locations": [
            "/tmp", "/dev/shm", "/var/tmp",
        ],
    },
    "scoring_weights": {
        "high_risk_score":      20,
        "executable_file":      10,
        "masquerading":         35,
        "double_extension":     30,
        "recent_executable":    12,
        "suspicious_location":  25,
        "hash_correlation":     15,
        "unusual_permissions":  20,
        "hidden_file":          15,
        "setuid_bit":           30,
        "no_signature":         25,
        "invalid_signature":    35,
        "high_entropy":         30,
        "very_high_entropy":    40,
        "valid_signature_bonus": 10,    # deducted when signature is valid
    },
    # [FIX-8] Single unified entropy flag under entropy_thresholds
    "entropy_thresholds": {
        "enable": True,          # <<< unified flag (was duplicated before)
        "high": 7.0,
        "very_high": 7.5,
    },
    "signature_check": {
        "enable": True,
        "trusted_publishers": [
            "Microsoft Corporation",
            "Microsoft Windows",
            "Canonical Ltd.",
            "Red Hat, Inc.",
            "Apple Inc.",
        ],
    },
}


# ──────────────────────────────────────────────────────────────────────────────
#  ConfigManager
# ──────────────────────────────────────────────────────────────────────────────

class ConfigManager:
    """Loads, merges, and validates configuration."""

    def __init__(self, config_file: str = "analyzer_config.json") -> None:
        self.config_file = config_file
        self.config = self._load_and_merge()
        self._validate()

    # ── loading ───────────────────────────────────────────────────────────────

    def _load_and_merge(self) -> Dict[str, Any]:
        base = json.loads(json.dumps(DEFAULT_CONFIG))   # deep copy
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
                self._deep_merge(base, user_cfg)
                log.info("Configuration loaded from %s", self.config_file)
            except Exception as exc:
                log.warning("Could not load config file (%s) – using defaults.", exc)
        else:
            log.info("No config file found – using built-in defaults.")
        return base

    @staticmethod
    def _deep_merge(base: dict, override: dict) -> None:
        """Recursively merge *override* into *base* in-place."""
        for k, v in override.items():
            if k in base and isinstance(base[k], dict) and isinstance(v, dict):
                ConfigManager._deep_merge(base[k], v)
            else:
                base[k] = v

    # ── validation ────────────────────────────────────────────────────────────

    def _validate(self) -> None:
        """[FIX-13] Basic config validation with informative warnings."""
        thresh = self.config.get("correlation_threshold", 0)
        if not isinstance(thresh, (int, float)) or not (0 <= thresh <= 200):
            log.warning("correlation_threshold out of expected range (0-200): %s", thresh)

        min_conf = self.config.get("min_confidence_score", 0)
        if not isinstance(min_conf, (int, float)) or min_conf < 0:
            log.warning("min_confidence_score is invalid: %s – resetting to 40", min_conf)
            self.config["min_confidence_score"] = 40

    # ── helpers ───────────────────────────────────────────────────────────────

    def save(self) -> None:
        with open(self.config_file, "w", encoding="utf-8") as f:
            json.dump(self.config, f, indent=4)
        log.debug("Configuration saved to %s", self.config_file)

    def get_os_config(self) -> Dict[str, Any]:
        """Return the OS-specific sub-config."""
        os_type = platform.system().lower()
        if "windows" in os_type or os_type == "nt":
            return self.config["windows"]
        return self.config["linux"]

    @property
    def debug(self) -> bool:
        return bool(self.config.get("debug_mode", False))

    @property
    def entropy_enabled(self) -> bool:
        """[FIX-8] Reads from the single unified entropy flag."""
        return bool(self.config.get("entropy_thresholds", {}).get("enable", True))

    @property
    def signature_enabled(self) -> bool:
        return bool(self.config.get("modules", {}).get("signature", True))

    @property
    def correlation_enabled(self) -> bool:
        return bool(self.config.get("modules", {}).get("correlation", True))


# ──────────────────────────────────────────────────────────────────────────────
#  Path helpers (cross-platform)
# ──────────────────────────────────────────────────────────────────────────────

def _norm(path: str) -> str:
    """[FIX-7] Consistent normalisation: forward-slashes, lowercase."""
    return str(Path(path).as_posix()).lower()


def _safe_char(s: str, idx: int, default: str = "") -> str:
    """[FIX-1] Safe single-character access – avoids IndexError."""
    try:
        return s[idx]
    except IndexError:
        return default


# ──────────────────────────────────────────────────────────────────────────────
#  MITRE ATT&CK Mapping  [FIX-8]
# ──────────────────────────────────────────────────────────────────────────────

# Maps keywords found in risk_explanation strings → ATT&CK technique metadata
_MITRE_MAP: List[Dict[str, str]] = [
    {"keyword": "Masquerading",               "id": "T1036",     "name": "Masquerading",                       "tactic": "Defense Evasion"},
    {"keyword": "double extension",            "id": "T1036.007", "name": "Double File Extension",              "tactic": "Defense Evasion"},
    {"keyword": "High entropy",               "id": "T1027",     "name": "Obfuscated Files or Information",    "tactic": "Defense Evasion"},
    {"keyword": "Very high entropy",          "id": "T1027.002", "name": "Software Packing",                   "tactic": "Defense Evasion"},
    {"keyword": "No digital signature",       "id": "T1553.002", "name": "Code Signing",                       "tactic": "Defense Evasion"},
    {"keyword": "Invalid signature",          "id": "T1553.002", "name": "Code Signing (Tampered)",            "tactic": "Defense Evasion"},
    {"keyword": "External connection",        "id": "T1071",     "name": "Application Layer Protocol",         "tactic": "Command and Control"},
    {"keyword": "Suspicious port",            "id": "T1571",     "name": "Non-Standard Port",                  "tactic": "Command and Control"},
    {"keyword": "High-risk country",          "id": "T1071.001", "name": "Web Protocols (Geo-suspicious)",     "tactic": "Command and Control"},
    {"keyword": "Hash reused",                "id": "T1105",     "name": "Ingress Tool Transfer",              "tactic": "Lateral Movement"},
    {"keyword": "High outbound",              "id": "T1048",     "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    {"keyword": "Setuid",                     "id": "T1548.001", "name": "Setuid and Setgid",                  "tactic": "Privilege Escalation"},
    {"keyword": "SSH authorized_keys",        "id": "T1098.004", "name": "SSH Authorized Keys",                "tactic": "Persistence"},
    {"keyword": "Hidden file",                "id": "T1564.001", "name": "Hidden Files and Directories",       "tactic": "Defense Evasion"},
    {"keyword": "World-writable",             "id": "T1222",     "name": "File and Directory Permissions Modification", "tactic": "Defense Evasion"},
    {"keyword": "Recently created/modified",  "id": "T1070.006", "name": "Timestomp",                          "tactic": "Defense Evasion"},
    {"keyword": "Suspicious location",        "id": "T1074",     "name": "Data Staged",                        "tactic": "Collection"},
    {"keyword": "Unknown process",            "id": "T1059",     "name": "Command and Scripting Interpreter",  "tactic": "Execution"},
]


def _tag_mitre(risk_explanation: List[str]) -> List[Dict[str, str]]:
    """
    [FIX-8] Maps risk_explanation strings to MITRE ATT&CK technique IDs.
    Returns a deduplicated list of matching techniques.
    """
    joined = " ".join(risk_explanation).lower()
    seen_ids: set = set()
    tags: List[Dict[str, str]] = []
    for entry in _MITRE_MAP:
        if entry["keyword"].lower() in joined and entry["id"] not in seen_ids:
            seen_ids.add(entry["id"])
            tags.append({
                "technique_id":   entry["id"],
                "technique_name": entry["name"],
                "tactic":         entry["tactic"],
            })
    return tags


# ──────────────────────────────────────────────────────────────────────────────
#  FileAnalyzer
# ──────────────────────────────────────────────────────────────────────────────

class FileAnalyzer:
    """Per-file analysis: masquerading, double-extension, entropy, signature."""


    def __init__(self, cfg: ConfigManager) -> None:
        self.cfg       = cfg
        self.os_cfg    = cfg.get_os_config()
        self.weights   = cfg.config.get("scoring_weights", {})
        self.is_linux  = "linux" in platform.system().lower()
        # [FIX-10] Cache digital signature results to avoid repeated PowerShell calls
        self._sig_cache: Dict[str, Tuple[str, Optional[str]]] = {}

    # ── whitelist ──────────────────────────────────────────────────────────────

    def is_whitelisted(self, path: str) -> bool:
        """
        [FIX-6] Match whitelist components against individual path *parts*
        (case-insensitive) rather than doing a raw substring search on the
        full path string.  This prevents "windows" matching /home/windows_vm/.
        """
        normalised = _norm(path)
        path_parts = {p.lower() for p in Path(normalised).parts}
        whitelist  = self.os_cfg.get("whitelist_components", [])
        for component in whitelist:
            if component.lower() in path_parts:
                return True
        return False

    # ── masquerading ───────────────────────────────────────────────────────────

    def check_masquerading(self, filename: str, path: str) -> Tuple[int, List[str]]:
        score, indicators = 0, []
        system_names = set(n.lower() for n in self.os_cfg.get("system_names", []))
        system_paths = [_norm(p) for p in self.os_cfg.get("system_paths", [])]

        if filename.lower() in system_names:
            normalised = _norm(path)
            if not any(normalised.startswith(sp) for sp in system_paths):
                score += self.weights.get("masquerading", 35)
                indicators.append(f"Masquerading as system file: {filename}")

        return score, indicators

    # ── double extension ──────────────────────────────────────────────────────

    def check_double_extension(self, filename: str) -> Tuple[int, List[str]]:
        score, indicators = 0, []
        parts = filename.lower().split(".")
        if len(parts) > 2:
            last_ext       = parts[-1]
            second_last    = parts[-2]
            dangerous      = {"exe", "bat", "scr", "ps1", "sh", "elf", "bin", "run"}
            deceiving      = {"txt", "pdf", "jpg", "png", "docx", "doc", "xls", "zip"}
            if last_ext in dangerous and second_last in deceiving:
                score += self.weights.get("double_extension", 30)
                indicators.append(f"Deceptive double extension: .{second_last}.{last_ext}")
        return score, indicators

    # ── suspicious location (Linux) ───────────────────────────────────────────

    def check_suspicious_location(self, path: str) -> Tuple[int, List[str]]:
        score, indicators = 0, []
        if not self.is_linux:
            return score, indicators

        normalised = _norm(path)
        for loc in self.os_cfg.get("suspicious_locations", []):
            if normalised.startswith(_norm(loc)):
                score += self.weights.get("suspicious_location", 25)
                indicators.append(f"Suspicious location: {loc}")
                break
        return score, indicators

    # ── hidden files (Linux) ──────────────────────────────────────────────────

    def check_hidden_file(self, filename: str) -> Tuple[int, List[str]]:
        score, indicators = 0, []
        common_hidden = {
            ".bashrc", ".profile", ".bash_history", ".vimrc",
            ".gitignore", ".ssh", ".config",
        }
        if self.is_linux and filename.startswith(".") and len(filename) > 1:
            if filename not in common_hidden:
                score += self.weights.get("hidden_file", 15)
                indicators.append("Hidden file with suspicious context")
        return score, indicators

    # ── permissions (Linux) ───────────────────────────────────────────────────

    def check_permissions(self, entry: Dict[str, Any]) -> Tuple[int, List[str]]:
        """[FIX-1] Uses _safe_char() to avoid IndexError on short strings."""
        score, indicators = 0, []
        if not self.is_linux:
            return score, indicators

        permissions = str(entry.get("permissions", ""))

        # setuid/setgid: first char == 's', or char at index 3 == 's'
        if permissions.startswith("s") or _safe_char(permissions, 3) == "s":
            score += self.weights.get("setuid_bit", 30)
            indicators.append("Setuid/Setgid bit set")

        # [FIX-4] World-writable in sensitive path
        # Use plain endswith() — negative index is never needed on a non-empty string
        if permissions.endswith("w"):
            path = entry.get("path", "")
            sensitive = {"/bin", "/sbin", "/usr/bin", "/etc"}
            if any(_norm(path).startswith(_norm(s)) for s in sensitive):
                score += self.weights.get("unusual_permissions", 20)
                indicators.append("World-writable file in sensitive path")

        return score, indicators

    # ── entropy ───────────────────────────────────────────────────────────────

    def _shannon_entropy(self, file_path: str, sample_size: int = 8192) -> Optional[float]:
        """
        [FIX-2] Entropy errors are logged at WARNING level, not silently ignored.
        Returns None on any error.
        """
        try:
            with open(file_path, "rb") as f:
                data = f.read(sample_size)
            if not data:
                return 0.0
            freq = [0] * 256
            for byte in data:
                freq[byte] += 1
            length = len(data)
            entropy = 0.0
            for count in freq:
                if count > 0:
                    p = count / length
                    entropy -= p * math.log2(p)
            return entropy
        except FileNotFoundError:
            log.debug("Cannot read file for entropy (not found): %s", file_path)
            return None
        except PermissionError as exc:
            log.debug("Cannot read file for entropy (permission denied): %s — %s", file_path, exc)
            return None
        except OSError as exc:
            log.warning("Cannot read file for entropy: %s — %s", file_path, exc)
            return None
        except Exception as exc:
            log.error("Unexpected entropy error for %s: %s", file_path, exc)
            return None

    def check_entropy(self, file_path: str) -> Tuple[int, List[str], Optional[float]]:
        """
        [FIX-8] Reads from the unified entropy flag.
        [FIX-9] Returns entropy=0 value when file is unreadable or truly zero.
        """
        if not self.cfg.entropy_enabled:
            return 0, [], None

        entropy = self._shannon_entropy(file_path)
        if entropy is None:
            return 0, [], None          # error already logged

        score:      int       = 0
        indicators: List[str] = []
        thresholds = self.cfg.config.get("entropy_thresholds", {})
        high_thr      = float(thresholds.get("high",      7.0))
        very_high_thr = float(thresholds.get("very_high", 7.5))

        if entropy >= very_high_thr:
            score += self.weights.get("very_high_entropy", 40)
            indicators.append(f"Very high entropy ({entropy:.2f}) – likely packed/encrypted")
        elif entropy >= high_thr:
            score += self.weights.get("high_entropy", 30)
            indicators.append(f"High entropy ({entropy:.2f}) – possibly packed")

        return score, indicators, entropy

    # ── digital signatures ────────────────────────────────────────────────────

    def _check_signature_windows(self, file_path: str) -> Tuple[str, Optional[str]]:
        """
        [FIX-P1-1] Uses a ThreadPoolExecutor with a hard wall-clock timeout so
        that a hung PowerShell process never blocks the main analysis thread.
        subprocess.run(timeout=) can freeze on Windows because the stdout reader
        thread itself blocks; a Future timeout abandons the thread cleanly.
        """
        def _run() -> Tuple[str, Optional[str]]:
            cmd = [
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                f'(Get-AuthenticodeSignature -FilePath "{file_path}").Status',
            ]
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=6
                )
                stdout = result.stdout.strip()
                if stdout == "Valid":      return "valid",    None
                if stdout == "NotSigned": return "not_signed", None
                if stdout:                return "invalid",  stdout
                return "unknown", "No output from Get-AuthenticodeSignature"
            except subprocess.TimeoutExpired:
                return "unknown", "timeout"
            except FileNotFoundError:
                return "unknown", "powershell not found"
            except Exception as exc:
                return "unknown", str(exc)

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(_run)
                return future.result(timeout=8)   # hard wall-clock timeout
        except FutureTimeoutError:
            log.debug("[SIG] Hard timeout hit for: %s", file_path)
            return "unknown", "hard timeout"
        except Exception as exc:
            log.debug("[SIG] Unexpected error for %s: %s", file_path, exc)
            return "unknown", str(exc)

    def _check_signature_linux(self, file_path: str) -> Tuple[str, Optional[str]]:
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
            if magic != b"\x7fELF":
                return "not_applicable", None
            cmd = ["file", file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                out = result.stdout.lower()
                if "stripped" in out:
                    return "stripped", None
                return "not_stripped", None
        except Exception as exc:
            log.debug("Linux signature check error for %s: %s", file_path, exc)
        return "unknown", None

    def check_digital_signature(
        self, file_path: str, path_obj: Path
    ) -> Tuple[int, List[str]]:
        """
        [FIX-10] Cached – each path checked at most once.
        [FIX-3]  System-path pre-skip avoids expensive PowerShell calls for
                 trusted OS binaries (significant speed-up on large datasets).
        """
        score, indicators = 0, []

        if not self.cfg.signature_enabled:
            return score, indicators

        dangerous_exts = self.os_cfg.get("dangerous_extensions", [])
        if path_obj.suffix.lower() not in dangerous_exts:
            return score, indicators

        # [FIX-3] Fast pre-skip for files already in trusted system paths —
        # no subprocess needed; we already know they are legitimate.
        sys_paths = [_norm(p) for p in self.os_cfg.get("system_paths", [])]
        if any(_norm(file_path).startswith(sp) for sp in sys_paths):
            log.debug("[SIG-SKIP] system path: %s", file_path)
            return score, indicators

        # Cache lookup
        cache_key = _norm(file_path)
        if cache_key not in self._sig_cache:
            if self.is_linux:
                self._sig_cache[cache_key] = self._check_signature_linux(file_path)
            else:
                self._sig_cache[cache_key] = self._check_signature_windows(file_path)

        sig_status, details = self._sig_cache[cache_key]

        if sig_status == "not_signed":
            score += self.weights.get("no_signature", 25)
            indicators.append("No digital signature")
        elif sig_status == "invalid":
            score += self.weights.get("invalid_signature", 35)
            indicators.append(f"Invalid signature: {details}")
        elif sig_status == "valid":
            # [FIX-5] Deduct bonus but guarantee score >= 0 at caller
            score -= self.weights.get("valid_signature_bonus", 10)

        return score, indicators

    # ── main per-file analysis ────────────────────────────────────────────────

    def analyze_file(
        self, entry: Dict[str, Any], hash_map: Dict[str, List[str]]
    ) -> Optional[Dict[str, Any]]:
        """
        Returns a result dict (with entropy embedded) if suspicious, else None.
        [FIX-1]  Entropy is computed ONCE here and returned in the result dict
                 so run_analysis can reuse it without a second _shannon_entropy call.
        [FIX-11] Debug-logs whitelisted files so operators see what was skipped.
        """
        path       = entry.get("path", "")
        file_hash  = entry.get("hash", "")
        risk_score = int(entry.get("risk_score", 0))
        reasons    = entry.get("reasons", [])

        if not path:
            log.debug("Skipping entry with no path.")
            return None

        path_obj  = Path(path)
        filename  = path_obj.name

        # Whitelist check
        if self.is_whitelisted(path):
            log.debug("[SKIP-whitelist] %s", path)
            return None

        score:      int       = 0
        indicators: List[str] = []
        entropy_val: Optional[float] = None

        # ── risk score from scanner ────────────────────────────────────────
        if risk_score >= 70:
            score += self.weights.get("high_risk_score", 20)
            indicators.append(f"High risk score from scanner: {risk_score}")

        # ── dangerous extension ────────────────────────────────────────────
        dangerous_exts = self.os_cfg.get("dangerous_extensions", [])
        if path_obj.suffix.lower() in dangerous_exts:
            score += self.weights.get("executable_file", 10)
            indicators.append(f"Executable type: {path_obj.suffix}")

        # ── masquerading ───────────────────────────────────────────────────
        s, ind = self.check_masquerading(filename, path)
        score += s; indicators.extend(ind)

        # ── double extension ───────────────────────────────────────────────
        s, ind = self.check_double_extension(filename)
        score += s; indicators.extend(ind)

        # ── suspicious location (Linux) ───────────────────────────────────
        s, ind = self.check_suspicious_location(path)
        score += s; indicators.extend(ind)

        # ── hidden file (Linux) ────────────────────────────────────────────
        s, ind = self.check_hidden_file(filename)
        score += s; indicators.extend(ind)

        # ── permissions (Linux) ────────────────────────────────────────────
        s, ind = self.check_permissions(entry)
        score += s; indicators.extend(ind)

        # ── entropy (computed ONCE) ────────────────────────────────────────
        # [FIX-1] check_entropy() returns the raw value so run_analysis can
        # store it without calling _shannon_entropy() a second time.
        s, ind, entropy_val = self.check_entropy(path)
        score += s; indicators.extend(ind)

        # ── digital signature ──────────────────────────────────────────────
        s, ind = self.check_digital_signature(path, path_obj)
        score += s; indicators.extend(ind)

        # ── recently modified + executable ────────────────────────────────
        if "Recently created/modified" in reasons:
            if path_obj.suffix.lower() in dangerous_exts:
                score += self.weights.get("recent_executable", 12)
                indicators.append("Recently created/modified executable")

        # Clamp score to non-negative
        score = max(0, score)

        # Hash tracking (correlation phase)
        if file_hash and file_hash not in ("", "N/A", "null"):
            hash_map[file_hash].append(path)

        # Timestamps
        created_time = modified_time = None
        try:
            stat = os.stat(path)
            modified_time = datetime.fromtimestamp(stat.st_mtime).isoformat()
            created_time  = datetime.fromtimestamp(stat.st_ctime).isoformat()
        except OSError:
            pass

        # Apply minimum confidence filter
        min_confidence = int(self.cfg.config.get("min_confidence_score", 40))
        if score < min_confidence:
            log.debug("[SKIP-score] %s (score=%d < min=%d)", path, score, min_confidence)
            return None

        # [FIX-8] MITRE ATT&CK tagging
        mitre_tags = _tag_mitre(indicators)

        # [FIX-9] Human-readable correlation summary with PID
        proc = entry.get("process_name")
        pid  = entry.get("process_pid")
        corr_summary = None
        if proc:
            corr_summary = (
                f"{proc} (PID {pid}) executed this file" if pid
                else f"{proc} executed this file"
            )

        return {
            "path":               path,
            "hash":               file_hash,
            "correlation_score":  score,
            "risk_explanation":   indicators,
            "raw_risk_score":     risk_score,
            "entropy":            entropy_val,
            "created_time":       created_time,
            "modified_time":      modified_time,
            # [FIX-3] Use timezone-aware UTC (no deprecation warning)
            "analysis_time":      datetime.now(timezone.utc).isoformat(),
            "mitre_attack":       mitre_tags,     # [FIX-8]
            "correlation_summary": corr_summary,  # [FIX-9]
        }


# ──────────────────────────────────────────────────────────────────────────────
#  CorrelationEngine
# ──────────────────────────────────────────────────────────────────────────────

class CorrelationEngine:
    """Cross-file hash correlation to detect reuse of the same binary."""

    def __init__(self, cfg: ConfigManager) -> None:
        self.cfg     = cfg
        self.weights = cfg.config.get("scoring_weights", {})

    def correlate(
        self,
        suspicious_files: List[Dict[str, Any]],
        hash_map: Dict[str, List[str]],
    ) -> List[Dict[str, Any]]:
        """
        [FIX-4] Skips empty hashes.
        Adds hash_correlation score for files sharing the same hash under
        different names.
        """
        if not self.cfg.correlation_enabled:
            return suspicious_files

        bonus = self.weights.get("hash_correlation", 15)

        for h, paths in hash_map.items():
            if not h or h in ("N/A", "null"):          # [FIX-4]
                continue
            if len(paths) > 2:
                names = {Path(p).name.lower() for p in paths}
                if len(names) > 1:
                    for sf in suspicious_files:
                        if sf.get("hash") == h:
                            sf["correlation_score"] = max(
                                0, sf["correlation_score"] + bonus
                            )
                            sf["risk_explanation"].append(
                                f"Hash reused across {len(names)} different filenames"
                            )
        return suspicious_files


# ──────────────────────────────────────────────────────────────────────────────
#  NetworkContextCorrelator
# ──────────────────────────────────────────────────────────────────────────────

# High-risk country codes (ISO-3166 alpha-2)
_HIGH_RISK_COUNTRIES: set = {"RU", "CN", "KP", "IR", "SY", "BY", "IQ", "AF"}

# Ports that indicate suspicious outbound activity
_SUSPICIOUS_PORTS: set = {
    4444, 4899, 5555, 6666, 6667, 7777, 8888,
    9001, 9050, 9051, 12345, 27374, 31337, 1080,
}


class NetworkContextCorrelator:
    """
    Links file/hash findings with network connection data collected by
    network_connection.py / process_monitor.py.

    Input:  network_json path (external_connection.json or equivalent)
    Effect: raises correlation_score on suspicious_files whose process_name
            or executable_path matches an active network connection that
            itself has suspicious attributes (external IP, risky country,
            suspicious port, high outbound bytes).

    This is the "missing layer" that ties file analysis to network activity.
    """

    SCORE_EXTERNAL_IP      = 15   # file's process has external connections
    SCORE_SUSPICIOUS_PORT  = 20   # connection on a known-bad port
    SCORE_HIGH_RISK_COUNTRY = 25  # destination in a high-risk country
    SCORE_HIGH_OUTBOUND    = 20   # >10 MB outbound from the process
    SCORE_UNKNOWN_PROCESS  = 10   # process name not in a known-safe list

    _KNOWN_SAFE_PROCESSES = {
        "svchost.exe", "explorer.exe", "lsass.exe", "chrome.exe",
        "firefox.exe", "msedge.exe", "outlook.exe", "teams.exe",
        "onedrive.exe", "winlogon.exe", "csrss.exe", "smss.exe",
    }

    def __init__(self, network_json_path: Optional[str] = None) -> None:
        self._connections: List[Dict[str, Any]] = []
        if network_json_path:
            self._load(network_json_path)

    def _load(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            # Support both: direct list  OR  {"connections": [...]}
            if isinstance(raw, list):
                self._connections = raw
            elif isinstance(raw, dict):
                # Try common wrapper keys
                for key in ("connections", "external", "all_connections"):
                    if isinstance(raw.get(key), list):
                        self._connections = raw[key]
                        break
            log.info("[NetCtx] Loaded %d connections from %s",
                     len(self._connections), path)
        except Exception as exc:
            log.warning("[NetCtx] Could not load network JSON (%s): %s", path, exc)

    # ── internal helpers ──────────────────────────────────────────────────────

    def _build_process_index(self) -> Dict[str, List[Dict]]:
        """
        Build {process_name_lower: [conn, ...]} for O(1) lookup.
        Also indexes by executable basename.
        """
        index: Dict[str, List[Dict]] = defaultdict(list)
        for conn in self._connections:
            proc = str(conn.get("process_name") or "").lower()
            exe  = Path(str(conn.get("executable") or
                            conn.get("executable_path") or "")).name.lower()
            if proc:
                index[proc].append(conn)
            if exe and exe != proc:
                index[exe].append(conn)
        return dict(index)

    @staticmethod
    def _score_connection(conn: Dict[str, Any]) -> Tuple[int, List[str]]:
        """
        Score a single connection record and return (delta_score, reasons).
        """
        score: int = 0
        reasons: List[str] = []

        remote_ip   = str(conn.get("remote_ip") or "")
        remote_port = int(conn.get("remote_port") or 0)
        country     = str(conn.get("country") or "").upper()
        bytes_out   = int(conn.get("bytes_sent") or
                          conn.get("bytes_out") or 0)
        conn_type   = str(conn.get("connection_type") or
                          conn.get("ip_external") or "").lower()

        # External IP
        is_external = (
            conn_type in ("external", "public", "true")
            or (remote_ip and not remote_ip.startswith(("127.", "10.", "192.168.", "172.", "::")))
        )
        if is_external and remote_ip not in ("", "N/A"):
            score += NetworkContextCorrelator.SCORE_EXTERNAL_IP
            reasons.append(f"External connection → {remote_ip}")

        # Suspicious port
        if remote_port in _SUSPICIOUS_PORTS:
            score += NetworkContextCorrelator.SCORE_SUSPICIOUS_PORT
            reasons.append(f"Suspicious port {remote_port}")

        # High-risk country
        if country in _HIGH_RISK_COUNTRIES:
            score += NetworkContextCorrelator.SCORE_HIGH_RISK_COUNTRY
            reasons.append(f"High-risk country: {country}")

        # High outbound bytes (>10 MB)
        if bytes_out > 10 * 1024 * 1024:
            score += NetworkContextCorrelator.SCORE_HIGH_OUTBOUND
            reasons.append(f"High outbound traffic: {bytes_out // (1024*1024)} MB")

        return score, reasons

    # ── public interface ──────────────────────────────────────────────────────

    def enrich(self, suspicious_files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        For each suspicious file, look up its process in the connection index
        and add network-derived score + context.
        Returns the (mutated) list.
        """
        if not self._connections:
            return suspicious_files

        proc_index = self._build_process_index()

        for sf in suspicious_files:
            # Determine process names to look up
            proc_name = Path(sf.get("path", "")).name.lower()
            candidates = {proc_name}

            # Also check if the JSON entry carried a process_name field
            if sf.get("process_name"):
                candidates.add(str(sf["process_name"]).lower())

            net_score: int = 0
            net_reasons: List[str] = []
            matched_conns: List[Dict] = []

            for cand in candidates:
                matched_conns.extend(proc_index.get(cand, []))

            # De-duplicate connections by remote_ip:port
            seen = set()
            for conn in matched_conns:
                key = (conn.get("remote_ip"), conn.get("remote_port"))
                if key in seen:
                    continue
                seen.add(key)
                ds, dr = self._score_connection(conn)
                net_score  += ds
                net_reasons.extend(dr)

            # Unknown process bonus
            if proc_name and proc_name not in self._KNOWN_SAFE_PROCESSES and matched_conns:
                net_score += self.SCORE_UNKNOWN_PROCESS
                net_reasons.append(f"Unknown process with network activity: {proc_name}")

            if net_score > 0:
                sf["correlation_score"] = max(0, sf["correlation_score"] + net_score)
                sf["risk_explanation"].extend(net_reasons)
                sf["network_connections"] = [
                    {
                        "remote_ip":   c.get("remote_ip"),
                        "remote_port": c.get("remote_port"),
                        "country":     c.get("country"),
                        "process":     c.get("process_name"),
                        "bytes_sent":  c.get("bytes_sent") or c.get("bytes_out"),
                    }
                    for c in matched_conns[:10]   # cap at 10 for report size
                ]

        return suspicious_files


# ──────────────────────────────────────────────────────────────────────────────
#  ReportGenerator
# ──────────────────────────────────────────────────────────────────────────────

class ReportGenerator:
    """Produces structured, SOC-friendly JSON reports."""

    def __init__(self, cfg: ConfigManager) -> None:
        self.cfg = cfg

    @staticmethod
    def _classify(files: List[Dict]) -> Tuple[list, list, list]:
        critical = [f for f in files if f["correlation_score"] >= 80]
        high     = [f for f in files if 60 <= f["correlation_score"] < 80]
        medium   = [f for f in files if f["correlation_score"] < 60]
        return critical, high, medium

    def write_analysis(
        self,
        suspicious_files: List[Dict[str, Any]],
        total_files: int,
        output_file: str = "analysis_results.json",
    ) -> str:
        suspicious_files.sort(key=lambda x: x["correlation_score"], reverse=True)
        critical, high, medium = self._classify(suspicious_files)

        report = {
            "report_id":  str(uuid.uuid4()),
            "generated":  datetime.utcnow().isoformat() + "Z",
            "metadata": {
                "operating_system":   platform.system(),
                "platform_version":   platform.version(),
                "total_scanned":      total_files,
                "total_threats":      len(suspicious_files),
                "critical_threats":   len(critical),
                "high_threats":       len(high),
                "medium_threats":     len(medium),
                "correlation_threshold": self.cfg.config.get("correlation_threshold"),
            },
            "threats_by_severity": {
                "critical": critical,
                "high":     high,
                "medium":   medium,
            },
            "all_threats": suspicious_files,
        }

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=False)

        log.info("Analysis report → %s  (%d threats)", output_file, len(suspicious_files))
        log.info("  Critical: %d | High: %d | Medium: %d", len(critical), len(high), len(medium))
        return output_file

    def write_entropy(
        self,
        entropy_results: List[Dict[str, Any]],
        total_files: int,
        output_file: str = "entropy_results.json",
    ) -> str:
        thresholds   = self.cfg.config.get("entropy_thresholds", {})
        high_thr     = float(thresholds.get("high",      7.0))
        very_high_thr = float(thresholds.get("very_high", 7.5))

        distribution = {"low": 0, "normal": 0, "high": 0, "very_high": 0}
        enriched: List[Dict] = []

        for item in entropy_results:
            e = float(item.get("entropy") or 0.0)
            if e >= very_high_thr:
                level = "very_high"
            elif e >= high_thr:
                level = "high"
            elif e >= 5.0:
                level = "normal"
            else:
                level = "low"
            distribution[level] += 1
            enriched.append({**item, "entropy_level": level})

        enriched.sort(key=lambda x: x.get("entropy") or 0.0, reverse=True)

        report = {
            "report_id":  str(uuid.uuid4()),
            "generated":  datetime.utcnow().isoformat() + "Z",
            "metadata": {
                "operating_system":         platform.system(),
                "total_files_with_entropy": len(entropy_results),
                "total_scanned":            total_files,
                "entropy_thresholds":       thresholds,
                "entropy_distribution":     distribution,
                # [FIX-15] English descriptions only
                "entropy_level_description": {
                    "low":       "< 5.0  (typical plain text or data files)",
                    "normal":    "5.0 – {:.1f}  (compiled binaries / libraries)".format(high_thr),
                    "high":      f">= {high_thr}  (possibly compressed/packed)",
                    "very_high": f">= {very_high_thr}  (likely packed or encrypted)",
                },
            },
            "files": enriched,
        }

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=False)

        log.info("Entropy report → %s  (%d files)", output_file, len(entropy_results))
        return output_file


# ──────────────────────────────────────────────────────────────────────────────
#  Input validation
# ──────────────────────────────────────────────────────────────────────────────

def load_and_validate(filepath: str) -> Optional[Dict[str, Any]]:
    """
    [FIX-13] Validates that the JSON file exists, is parseable, and contains
    the expected top-level 'results' list.
    """
    if not os.path.exists(filepath):
        log.error("Scan file not found: %s", filepath)
        return None
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        log.error("JSON parse error in %s: %s", filepath, exc)
        return None
    except OSError as exc:
        log.error("Cannot read %s: %s", filepath, exc)
        return None

    if not isinstance(data, dict):
        log.error("Expected a JSON object at the top level of %s", filepath)
        return None
    if "results" not in data:
        log.warning("'results' key missing in %s – analysis may be empty.", filepath)
        data["results"] = []
    if not isinstance(data["results"], list):
        log.error("'results' must be a list in %s", filepath)
        return None

    return data


# ──────────────────────────────────────────────────────────────────────────────
#  Analysis pipeline
# ──────────────────────────────────────────────────────────────────────────────

def run_analysis(
    data: Dict[str, Any],
    cfg: ConfigManager,
    network_json_path: Optional[str] = None,
) -> Tuple[List[Dict], List[Dict]]:
    """
    Runs per-file analysis + hash correlation + optional network enrichment.
    Returns (suspicious_files, entropy_results).

    [FIX-1]  Entropy is read from the result dict already computed by
             analyze_file() — no second _shannon_entropy() call.
    [FIX-2]  Hash correlation runs BEFORE the threshold filter so that
             correlation bonuses can push borderline files over the bar.
    """
    results    = data.get("results", [])
    analyzer   = FileAnalyzer(cfg)
    correlator = CorrelationEngine(cfg)
    net_corr   = NetworkContextCorrelator(network_json_path)

    suspicious: List[Dict] = []
    entropy_results: List[Dict] = []
    hash_map: Dict[str, List[str]] = defaultdict(list)

    log.info("Analysing %d files on %s ...", len(results), platform.system())

    for entry in results:
        result = analyzer.analyze_file(entry, hash_map)
        if result is not None:
            suspicious.append(result)

            # [FIX-1] Reuse the entropy already stored in the result dict
            #         instead of calling _shannon_entropy() again.
            if cfg.entropy_enabled and result["entropy"] is not None:
                entropy_results.append({
                    "path":    result["path"],
                    "hash":    result["hash"],
                    "entropy": result["entropy"],
                })
        else:
            # File was filtered out by min_confidence / whitelist,
            # but we still want its entropy in the entropy report.
            if cfg.entropy_enabled:
                path = entry.get("path", "")
                if path:
                    entropy_val = analyzer._shannon_entropy(path)
                    if entropy_val is not None:
                        entropy_results.append({
                            "path":    path,
                            "hash":    entry.get("hash", ""),
                            "entropy": entropy_val,
                        })

    # [FIX-2] Run hash correlation BEFORE threshold filter so correlation
    # bonuses can rescue borderline files.
    suspicious = correlator.correlate(suspicious, hash_map)

    # Network context enrichment (adds score for process→connection links)
    suspicious = net_corr.enrich(suspicious)

    # Apply threshold filter LAST (after all scoring is complete)
    threshold = int(cfg.config.get("correlation_threshold", 60))
    suspicious = [f for f in suspicious if f["correlation_score"] >= threshold]

    return suspicious, entropy_results


# ──────────────────────────────────────────────────────────────────────────────
#  CLI entry point
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(
        description="AEGIS Hash Analyzer — Production-Level Malware Analysis Engine"
    )
    # Default path for scan results
    workspace_root = Path(__file__).parents[2]
    default_scan_json = workspace_root / "Digital Evidence" / "File Hashes" / "scan_results.json"
    
    # Fallback to local file if workspace root isn't reachable or file doesn't exist
    if not default_scan_json.exists():
        default_scan_json = Path("scan_results.json")

    parser.add_argument(
        "--json", type=str, default=str(default_scan_json),
        help=f"Path to input scan results JSON (default: {default_scan_json})",
    )
    # Default paths for reports (next to script)
    script_dir = Path(__file__).parent
    default_output = script_dir / "analysis_results.json"
    default_entropy = script_dir / "entropy_results.json"

    parser.add_argument(
        "--output", type=str, default=str(default_output),
        help=f"Path for analysis output JSON (default: {default_output})",
    )
    parser.add_argument(
        "--entropy-output", type=str, default=str(default_entropy),
        help=f"Path for entropy output JSON (default: {default_entropy})",
    )
    default_config_path = script_dir / "analyzer_config.json"

    parser.add_argument(
        "--config", type=str, default=str(default_config_path),
        help=f"Path to config JSON (default: {default_config_path})",
    )
    # Default path for network connections
    default_net_json = workspace_root / "Digital Evidence" / "Network Connections" / "external_connection.json"
    if not default_net_json.exists():
        default_net_json = None

    parser.add_argument(
        "--network", type=str, default=str(default_net_json) if default_net_json else None,
        help=f"Optional path to external_connection.json for network context enrichment (default: {default_net_json})",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable debug logging (shows whitelisted/skipped files)",
    )
    args = parser.parse_args()

    # Configure logging level
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    log.info("=" * 60)
    log.info("AEGIS Hash Analyzer")
    log.info("=" * 60)

    # Load config
    cfg = ConfigManager(config_file=args.config)
    if args.debug:
        cfg.config["debug_mode"] = True
    cfg.save()

    # Load & validate data
    data = load_and_validate(args.json)
    if data is None:
        raise SystemExit(1)

    # Run analysis (with optional network context)
    suspicious, entropy_results = run_analysis(data, cfg, network_json_path=args.network)

    # Generate reports
    report_gen  = ReportGenerator(cfg)
    total_files = int(data.get("scan_metadata", {}).get("files_found", len(data.get("results", []))))

    report_gen.write_analysis(suspicious, total_files, output_file=args.output)
    report_gen.write_entropy(entropy_results, total_files, output_file=args.entropy_output)

    log.info("Analysis complete.")


if __name__ == "__main__":
    main()

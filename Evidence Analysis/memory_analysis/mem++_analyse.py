import os
import re
import struct
import platform
import subprocess  # nosec B404
import hashlib
import json
from datetime import datetime
import argparse
import sys

REPORT = []
INDICATORS = []
TOTAL_RISK_SCORE = 0


def add_indicator(desc, score=10):
    global TOTAL_RISK_SCORE
    INDICATORS.append({"indicator": desc, "score": score})
    TOTAL_RISK_SCORE += score


def log(message):
    """Log message to console and report list."""
    print(message)
    REPORT.append(message)


def save_json(path, data):
    """Save dictionary data as JSON file."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)


def sha256_file(path):
    """Calculate SHA-256 hash of a file (chunked for large files)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(16 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# Volatility3 path resolution
# ─────────────────────────────────────────────────────────────────────────────

def _find_local_vol3(explicit_path: str = None) -> str | None:
    """
    Locate the volatility3-develop directory.
    Priority:
      1. Explicit --vol-path argument
      2. volatility3-develop/ next to this script
      3. Any volatility3* folder next to this script
    Returns the path string or None.
    """
    # 1. Explicit argument
    if explicit_path:
        if os.path.isdir(explicit_path):
            return os.path.abspath(explicit_path)
        log(f"[!] --vol-path '{explicit_path}' not found – will try auto-detect.")

    # 2. volatility3-develop next to this script
    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.join(script_dir, "volatility3-develop")
    if os.path.isdir(candidate):
        return candidate

    # 3. Any volatility3* folder next to this script
    for entry in os.listdir(script_dir):
        if entry.lower().startswith("volatility3") and os.path.isdir(os.path.join(script_dir, entry)):
            return os.path.join(script_dir, entry)

    return None


# ─────────────────────────────────────────────────────────────────────────────
# Lightweight string extraction (no Volatility3 required)
# ─────────────────────────────────────────────────────────────────────────────

# Patterns to search for inside raw memory
_RE_IP    = re.compile(rb"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
_RE_URL   = re.compile(rb"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")
_RE_EMAIL = re.compile(rb"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,6}")
_RE_PRINTABLE = re.compile(rb"[ -~]{6,}")   # runs of printable ASCII >= 6 chars

SUSPICIOUS_STRINGS = [
    b"mimikatz", b"meterpreter", b"cobalt strike", b"cobaltstrike",
    b"metasploit", b"powershell -enc", b"powershell -e ",
    b"invoke-expression", b"iex(", b"downloadstring",
    b"cmd.exe /c", b"/dev/tcp/", b"nc -e", b"ncat",
    b"base64,", b"frombase64string",
    b"sekurlsa", b"lsass", b"hashdump",
    b"reverse_tcp", b"reverse_http",
]

# Private IP ranges to exclude from "remote IP" reporting
_PRIVATE_PREFIXES = (
    b"10.", b"172.", b"192.168.", b"127.", b"169.254.", b"::1",
)


def _is_private_ip(ip_bytes: bytes) -> bool:
    return any(ip_bytes.startswith(p) for p in _PRIVATE_PREFIXES)


def extract_strings_from_dump(mem_file: str, max_bytes: int = 256 * 1024 * 1024):
    """
    Read up to `max_bytes` of the raw dump and extract:
      - IPs (non-private)
      - URLs
      - E-mail addresses
      - Known malicious keyword hits
    Returns a dict summarising findings.
    """
    log(f"[*] Starting lightweight strings extraction (first {max_bytes // 1024 // 1024} MB)…")

    ips_found:     set = set()
    urls_found:    set = set()
    emails_found:  set = set()
    hits:          list = []

    file_size = os.path.getsize(mem_file)
    total_to_read = min(file_size, max_bytes)
    chunk_size = 16 * 1024 * 1024  # 16 MB chunks
    overlap_size = 4096

    bytes_read = 0
    with open(mem_file, "rb") as f:
        prev_chunk = b""
        while bytes_read < total_to_read:
            to_read = min(chunk_size, total_to_read - bytes_read)
            chunk = f.read(to_read)
            if not chunk:
                break
                
            data = prev_chunk + chunk

            # IPs
            for m in _RE_IP.finditer(data):
                ip = m.group()
                if not _is_private_ip(ip):
                    try:
                        parts = [int(x) for x in ip.split(b".")]
                        if all(0 <= p <= 255 for p in parts):
                            ips_found.add(ip.decode("ascii", errors="replace"))
                    except Exception:
                        pass

            # URLs
            for m in _RE_URL.finditer(data):
                urls_found.add(m.group().decode("ascii", errors="replace"))

            # Emails
            for m in _RE_EMAIL.finditer(data):
                emails_found.add(m.group().decode("ascii", errors="replace"))

            # Suspicious keyword scan
            data_lower = data.lower()
            for kw in SUSPICIOUS_STRINGS:
                # ASCII
                if kw in data_lower:
                    kw_str = kw.decode("ascii", errors="replace")
                    hit_str = kw_str + " (ASCII)"
                    if hit_str not in hits:
                        hits.append(hit_str)
                        add_indicator(f"Suspicious string in memory: '{kw_str}'", score=15)
                # UTF-16LE
                kw_utf16 = kw.decode("ascii", errors="replace").encode("utf-16le")
                if kw_utf16 in data_lower:
                    kw_str = kw.decode("ascii", errors="replace")
                    hit_str = kw_str + " (UTF-16LE)"
                    if hit_str not in hits:
                        hits.append(hit_str)
                        add_indicator(f"Suspicious UTF-16LE string: '{kw_str}'", score=15)

            prev_chunk = chunk[-overlap_size:] if len(chunk) > overlap_size else chunk
            bytes_read += to_read

    log(f"[*] Extracted {len(ips_found)} remote IPs, {len(urls_found)} URLs, "
        f"{len(emails_found)} emails, {len(hits)} suspicious keyword hits.")

    return {
        "bytes_scanned": bytes_read,
        "file_size_bytes": file_size,
        "remote_ips": sorted(ips_found)[:200],   # cap to 200 for readability
        "urls": sorted(urls_found)[:100],
        "emails": sorted(emails_found)[:50],
        "suspicious_keyword_hits": hits,
    }


def analyse_metadata(mem_file: str) -> dict:
    """Collect basic OS and dump metadata."""
    stat = os.stat(mem_file)
    return {
        "file_path": mem_file,
        "file_size_bytes": stat.st_size,
        "file_size_gb": round(stat.st_size / (1024 ** 3), 3),
        "last_modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "analysis_host_os": platform.system(),
        "analysis_host_version": platform.version(),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Volatility3 analysis – uses LOCAL volatility3-develop folder
# ─────────────────────────────────────────────────────────────────────────────

def _get_vol_env(vol3_path: str):
    """
    Returns env dict with:
      - VOLATILITY_CACHE pointing to a local volcache/ dir (avoids Windows Store issues)
      - PYTHONPATH prepended with the local vol3 folder so 'import volatility3' resolves
    """
    env = os.environ.copy()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    cache_dir = os.path.join(script_dir, "volcache")
    os.makedirs(cache_dir, exist_ok=True)
    env["VOLATILITY_CACHE"] = cache_dir

    # Inject local vol3 folder at the start of PYTHONPATH
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = vol3_path + os.pathsep + existing_pp if existing_pp else vol3_path

    return env


def _build_vol_cmd(vol3_path: str, mem_file: str, *plugin_args) -> list:
    """
    Build the command list to invoke volatility3 using the local vol.py launcher
    or falling back to the Python -m style import.
    """
    vol_py = os.path.join(vol3_path, "vol.py")
    if os.path.isfile(vol_py):
        # Use local vol.py launcher directly, specify JSON renderer
        cmd = [sys.executable, vol_py, "-f", mem_file, "-r", "json"] + list(plugin_args)
    else:
        # Fallback: run as module through sys.executable with injected path, specify JSON renderer
        cmd = [
            sys.executable, "-c",
            "import sys; from volatility3 import cli; sys.argv[0]='vol'; sys.exit(cli.main())",
            "-f", mem_file, "-r", "json"
        ] + list(plugin_args)
    return cmd


def _vol3_available(vol3_path: str) -> bool:
    """Check if the local volatility3 can be invoked successfully."""
    if not vol3_path:
        return False
    try:
        cmd = _build_vol_cmd(vol3_path, "/dev/null", "--help")
        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=20,
            encoding="utf-8", errors="replace",
            env=_get_vol_env(vol3_path)
        )  # nosec B603
        # vol3 --help returns 0 or 2, but prints usage; either is fine
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        return "volatility" in (stdout + stderr).lower() or result.returncode in (0, 2)
    except Exception:
        return False


def _run_vol3_plugin(mem_file: str, plugin: str, vol3_path: str, timeout: int = 300) -> dict:
    """Run a single Volatility3 plugin and return structured output."""
    log(f"[vol3] Running plugin: {plugin}")
    try:
        cmd = _build_vol_cmd(vol3_path, mem_file, plugin)
        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            env=_get_vol_env(vol3_path)
        )  # nosec B603
        
        # Parse JSON output from Volatility if available
        parsed_json = []
        out_text = result.stdout or ""
        if out_text.strip().startswith("[") or out_text.strip().startswith("{"):
            try:
                parsed_json = json.loads(out_text)
            except json.JSONDecodeError:
                pass

        return {"plugin": plugin, "output": out_text, "json": parsed_json, "error": result.stderr or "", "returncode": result.returncode}
    except subprocess.TimeoutExpired:
        log(f"[vol3] Plugin {plugin} timed out after {timeout}s – skipped.")
        return {"plugin": plugin, "output": "", "json": [], "error": "timeout", "returncode": -1}
    except Exception as exc:
        return {"plugin": plugin, "output": "", "json": [], "error": str(exc), "returncode": -1}


def detect_target_os(mem_file: str, vol3_path: str) -> str:
    """Tries to detect target memory OS using Volatility3 info plugins."""
    log("[*] Attempting to auto-detect Target OS via Volatility3...")
    for os_guess in ["windows", "linux", "mac"]:
        plugin = f"{os_guess}.info"
        try:
            cmd = _build_vol_cmd(vol3_path, mem_file, plugin)
            result = subprocess.run(
                cmd,
                capture_output=True, text=True, timeout=120,
                encoding="utf-8", errors="replace",
                env=_get_vol_env(vol3_path)
            )  # nosec B603
            combined = (result.stdout or "") + (result.stderr or "")
            if result.returncode == 0 and any(
                kw in combined for kw in ("Memory", "Layer", "Kernel Base", "NtMajorVersion", "Kernel")
            ):
                log(f"[+] Detected target OS as '{os_guess}' using {plugin}")
                return os_guess
        except Exception:
            pass
    log("[-] Could not automatically detect OS, falling back to 'windows'")
    return "windows"


def analyse_with_volatility3(mem_file: str, vol3_path: str) -> dict:
    """Run key Volatility3 plugins using the local vol3 install."""
    log(f"[vol3] Using Volatility3 from: {vol3_path}")

    profile = detect_target_os(mem_file, vol3_path)

    plugins = [
        f"{profile}.info",
        f"{profile}.pslist",
        f"{profile}.psscan",
        f"{profile}.malfind",
        f"{profile}.dlllist",
    ]

    if profile == "windows":
        plugins.extend([
            "windows.netscan",
            "windows.cmdline",
            "windows.handles",
            "windows.registry.userassist",
            "windows.svcscan",
            "windows.sessions",
        ])
    elif profile == "linux":
        plugins.extend([
            "linux.netstat",
            "linux.bash",
            "linux.lsof",
        ])
    elif profile == "mac":
        plugins.extend([
            "mac.netstat",
            "mac.bash",
        ])

    results = {}
    for plugin in plugins:
        r = _run_vol3_plugin(mem_file, plugin, vol3_path, timeout=400)
        results[plugin] = r

        # Quick indicator checks on output
        parsed_data = r.get("json", [])
        if not isinstance(parsed_data, list):
            parsed_data = [parsed_data] if parsed_data else []

        out = r.get("output") or ""
        out_lower = out.lower()

        if "pslist" in plugin or "psscan" in plugin:
            # Look for cmd.exe under explorer.exe using JSON structure if available
            parent_map = {}
            for row in parsed_data:
                if isinstance(row, dict):
                    pid = row.get("PID") or row.get("Process ID")
                    ppid = row.get("PPID") or row.get("Parent Process ID")
                    name = str(row.get("ImageFileName") or row.get("Name") or "").lower()
                    if pid is not None and ppid is not None:
                        parent_map[pid] = {"ppid": ppid, "name": name}
            
            sus_found = False
            for pid, info in parent_map.items():
                if "cmd.exe" in info["name"]:
                    ppid = info["ppid"]
                    if ppid in parent_map and "explorer.exe" in parent_map[ppid]["name"]:
                        sus_found = True
                        break
            if sus_found:
                add_indicator("Suspicious parent-child process pattern (cmd.exe under explorer.exe).", score=20)
            elif not parsed_data and "cmd.exe" in out_lower and "explorer.exe" in out_lower:
                add_indicator("Suspicious parent-child process pattern (cmd.exe under explorer.exe) [text].", score=20)

            # Detect hidden processes (psscan but not pslist)
            if "psscan" in plugin and "pslist" in [p for p in results]:
                psscan_pids = set()
                pslist_pids = set()
                for row in parsed_data:
                    if isinstance(row, dict):
                        pid = row.get("PID") or row.get("Process ID")
                        if pid is not None: psscan_pids.add(pid)
                
                pslist_parsed = results["pslist"].get("json", [])
                if isinstance(pslist_parsed, dict): pslist_parsed = [pslist_parsed]
                for row in pslist_parsed:
                    if isinstance(row, dict):
                        pid = row.get("PID") or row.get("Process ID")
                        if pid is not None: pslist_pids.add(pid)
                
                if psscan_pids and pslist_pids and (psscan_pids - pslist_pids):
                    add_indicator("Hidden process detected via psscan vs pslist JSON comparison.", score=15)
                elif not parsed_data and plugin in results:
                    add_indicator("Hidden process detected via psscan vs pslist comparison [text].", score=15)

        if "malfind" in plugin:
            mal_found = False
            for row in parsed_data:
                if isinstance(row, dict):
                    prot = str(row.get("Protection", "")).upper()
                    if "PAGE_EXECUTE_READWRITE" in prot:
                        mal_found = True
                        break
            if mal_found:
                add_indicator("Executable unbacked memory region detected (PAGE_EXECUTE_READWRITE) - possible code injection.", score=50)
            elif not parsed_data and "PAGE_EXECUTE_READWRITE" in out:
                add_indicator("Executable unbacked memory region detected (PAGE_EXECUTE_READWRITE) [text].", score=50)

        if "dlllist" in plugin:
            dll_sus = False
            for row in parsed_data:
                if isinstance(row, dict):
                    path = str(row.get("Path", "")).lower()
                    for sus_path in ("\\temp\\", "appdata\\local\\", "users\\public\\"):
                        if sus_path in path:
                            add_indicator(f"DLL loaded from suspicious directory: {sus_path}", score=30)
                            dll_sus = True
                            break
                if dll_sus: break
            if not dll_sus and not parsed_data:
                for sus_path in ("\\temp\\", "appdata\\local\\", "users\\public\\"):
                    if sus_path in out_lower:
                        add_indicator(f"DLL loaded from suspicious directory [text]: {sus_path}", score=30)
                        break

        if "cmdline" in plugin:
            cmd_sus = False
            for row in parsed_data:
                if isinstance(row, dict):
                    args = str(row.get("Args", "")).lower()
                    for kw in ["powershell -enc", "powershell -e ", "cobalt", "mimikatz"]:
                        if kw in args:
                            add_indicator(f"Suspicious command line argument: {kw}", score=40)
                            cmd_sus = True
                            break
                if cmd_sus: break
            if not cmd_sus and not parsed_data:
                for kw in ["powershell -enc", "powershell -e ", "cobalt", "mimikatz"]:
                    if kw in out_lower:
                        add_indicator(f"Suspicious command line argument [text]: {kw}", score=40)
                        break

        if "netscan" in plugin or "netstat" in plugin:
            net_sus = False
            suspicious_ports = ["4444", "1337", "31337", "8080", "9999"]
            for row in parsed_data:
                if isinstance(row, dict):
                    state = str(row.get("State", "")).lower()
                    port = str(row.get("ForeignPort") or row.get("Foreign Port") or "")
                    if "listen" in state or "established" in state:
                        if port in suspicious_ports:
                            add_indicator(f"Suspicious network port found in memory: {port}", score=25)
                            net_sus = True
                            break
                if net_sus: break
            if not net_sus and not parsed_data:
                if "listen" in out_lower or "established" in out_lower:
                    for port in suspicious_ports:
                        if port in out:
                            add_indicator(f"Suspicious network port found in memory [text]: {port}", score=25)
                            break

        if "svcscan" in plugin:
            svc_sus = False
            for row in parsed_data:
                if isinstance(row, dict):
                    name = str(row.get("Name", "")).lower()
                    disp = str(row.get("Display", "")).lower()
                    combined = name + " " + disp
                    for sus_svc in ["remcos", "njrat", "darkcomet", "quasar"]:
                        if sus_svc in combined:
                            add_indicator(f"Known RAT service detected in memory: {sus_svc}", score=60)
                            svc_sus = True
                            break
                if svc_sus: break
            if not svc_sus and not parsed_data:
                for sus_svc in ["remcos", "njrat", "darkcomet", "quasar"]:
                    if sus_svc in out_lower:
                        add_indicator(f"Known RAT service detected in memory [text]: {sus_svc}", score=60)
                        break

    results["_detected_os"] = profile
    results["_vol3_path_used"] = vol3_path
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="AEGIS Memory Dump Analyser")
    parser.add_argument("-f", "--file", required=True, help="Path to memory dump file (.raw/.lime/.bin)")
    parser.add_argument("--no-vol3", action="store_true", help="Skip Volatility3 even if available")
    parser.add_argument("--vol-path", default=None,
                        help="Path to local volatility3 folder (e.g. volatility3-develop/). "
                             "Auto-detected if not specified.")
    parser.add_argument("--scan-mb", type=int, default=256,
                        help="How many MB of the dump to scan for strings (default: 256)")
    args = parser.parse_args()

    start_time = datetime.now()
    log("=== AEGIS Memory Analysis ===")
    log(f"Start Time: {start_time}")

    mem_file = args.file
    if not os.path.exists(mem_file):
        log(f"[ERROR] Memory dump not found: {mem_file}")
        sys.exit(1)

    # Output goes next to this script (mem_report/ subfolder)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_dir = os.path.join(script_dir, "mem_report")
    os.makedirs(output_dir, exist_ok=True)

    # ── 1. Metadata
    log("[*] Collecting dump metadata…")
    metadata = analyse_metadata(mem_file)
    save_json(os.path.join(output_dir, "metadata.json"), metadata)

    # ── 2. SHA-256 integrity hash
    log("[*] Hashing memory dump (this may take a moment for large files)…")
    dump_hash = sha256_file(mem_file)
    log(f"[*] SHA-256: {dump_hash}")
    integrity = {"file": mem_file, "sha256": dump_hash}
    save_json(os.path.join(output_dir, "integrity.json"), integrity)

    # ── 3. Lightweight string extraction
    strings_result = extract_strings_from_dump(mem_file, max_bytes=args.scan_mb * 1024 * 1024)
    save_json(os.path.join(output_dir, "strings_analysis.json"), strings_result)

    # ── 4. Optional Volatility3 (local)
    vol3_results = {}
    if not args.no_vol3:
        vol3_path = _find_local_vol3(args.vol_path)
        if vol3_path:
            log(f"[*] Found local Volatility3 at: {vol3_path}")
            if _vol3_available(vol3_path):
                log("[*] Volatility3 verified – running deep analysis plugins…")
                vol3_results = analyse_with_volatility3(mem_file, vol3_path)
                save_json(os.path.join(output_dir, "volatility3_results.json"), vol3_results)
            else:
                log(f"[!] Volatility3 found at '{vol3_path}' but failed to execute. Skipping deep analysis.")
                log("    Make sure Python dependencies are installed: pip install pefile capstone yara-python")
        else:
            log("[!] Local Volatility3 folder not found. Skipping deep analysis.")
            log("    You can specify it with: --vol-path <path-to-volatility3-develop>")
    else:
        log("[*] Volatility3 skipped (--no-vol3 flag set).")

    # ── 5. Indicators summary
    # Deduplicate indicators keeping highest score
    unique_indicators = {}
    for ind in INDICATORS:
        desc = ind["indicator"]
        if desc not in unique_indicators or ind["score"] > unique_indicators[desc]["score"]:
            unique_indicators[desc] = ind

    final_indicators = list(unique_indicators.values())
    risk_level = (
        "CRITICAL" if TOTAL_RISK_SCORE >= 100 else
        "HIGH"     if TOTAL_RISK_SCORE >= 50  else
        "MEDIUM"   if TOTAL_RISK_SCORE >= 20  else
        "LOW"
    )
    indicators_data = {
        "indicators": final_indicators,
        "total_risk_score": TOTAL_RISK_SCORE,
        "risk_level": risk_level,
        "volatility3_used": bool(vol3_results),
        "target_os_detected": vol3_results.get("_detected_os", "unknown"),
        "vol3_path_used": vol3_results.get("_vol3_path_used", "N/A"),
    }
    save_json(os.path.join(output_dir, "indicators.json"), indicators_data)

    if final_indicators:
        log(f"\n[!] {len(final_indicators)} indicator(s) found. Total Risk Score: {TOTAL_RISK_SCORE} ({risk_level})")
        for ind in final_indicators:
            log(f"    - [{ind['score']} pts] {ind['indicator']}")
    else:
        log("[*] No suspicious indicators found in scan.")

    # ── 6. Summary JSON (consumed by aegis_cli.py Phase 4)
    summary = {
        "risk_level": risk_level,
        "total_risk_score": TOTAL_RISK_SCORE,
        "indicators_count": len(final_indicators),
        "critical_indicators": [i for i in final_indicators if i["score"] >= 50],
        "high_indicators":     [i for i in final_indicators if 25 <= i["score"] < 50],
        "volatility3_used": bool(vol3_results),
        "target_os_detected": vol3_results.get("_detected_os", "unknown"),
        "strings_summary": {
            "remote_ips_found": len(strings_result.get("remote_ips", [])),
            "urls_found":       len(strings_result.get("urls", [])),
            "suspicious_keywords": len(strings_result.get("suspicious_keyword_hits", [])),
        }
    }
    save_json(os.path.join(output_dir, "mem_analysis_summary.json"), summary)

    # ── 7. Execution report
    end_time = datetime.now()
    log(f"End Time: {end_time}")
    log(f"Duration: {end_time - start_time}")

    save_json(os.path.join(output_dir, "execution_report.json"), {
        "start_time": start_time.isoformat(),
        "end_time": end_time.isoformat(),
        "duration_seconds": (end_time - start_time).total_seconds(),
        "memory_file": mem_file,
        "volatility3_used": bool(vol3_results),
        "target_os": vol3_results.get("_detected_os", "unknown"),
        "indicators_count": len(final_indicators),
        "total_risk_score": TOTAL_RISK_SCORE,
        "risk_level": risk_level,
        "log": REPORT,
    })

    log(f"\n[+] Memory analysis complete. Reports saved to: {output_dir}")


if __name__ == "__main__":
    main()

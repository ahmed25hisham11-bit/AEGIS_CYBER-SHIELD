import json
import re
import argparse
import os
from difflib import SequenceMatcher
from collections import Counter

class ConfigManager:
    def __init__(self, path):
        if not os.path.exists(path):
            print(f"[-] Warning: Config file '{path}' not found. Using default empty config.")
            self.config = {}
        else:
            with open(path, 'r', encoding='utf-8') as f:
                self.config = json.load(f)

    def get(self, key, default=None):
        return self.config.get(key, default)

class ProcessAnalyzer:
    # All key aliases for different process dump formats
    PID_KEYS  = ['process_id', 'pid', 'ProcessId', 'PID']
    PPID_KEYS = ['parent_process_id', 'ppid', 'ParentProcessId', 'PPID']
    NAME_KEYS = ['process_name', 'Name', 'Image']
    PATH_KEYS = ['executable_path', 'image_path', 'Path', 'ExecutablePath']
    CMD_KEYS  = ['command_line', 'CommandLine']

    @staticmethod
    def _get_val(proc, keys, default=None):
        """Return first non-None value matching any key."""
        for k in keys:
            if k in proc and proc[k] is not None:
                return proc[k]
        return default

    @staticmethod
    def _get_lower_str(proc, keys, default=''):
        val = ProcessAnalyzer._get_val(proc, keys)
        return str(val).lower() if val is not None else default

    def __init__(self, process_data, config):
        self.processes = process_data
        self.config = config
        self.process_map = {}
        for p in self.processes:
            pid_val = self._get_val(p, self.PID_KEYS)
            if pid_val is not None:
                self.process_map[pid_val] = p
        self.results = {
            "suspicious_processes": [],
            "analysis_summary": {
                "total_processes": len(self.processes),
                "suspicious_count": 0
            }
        }
        # Calculate process execution frequencies
        self.process_name_counts = Counter()
        for proc in self.processes:
            name = self._get_lower_str(proc, self.NAME_KEYS)
            if name:
                self.process_name_counts[name] += 1

    def _get_severity(self, score):
        if score >= 80:
            return "Critical"
        elif score >= 50:
            return "High"
        elif score >= 30:
            return "Medium"
        return "Low"

    def _check_masquerading(self, name, critical_processes):
        for crit in critical_processes:
            if name != crit and len(name) > 4:
                # Compare without extension
                n1 = name.replace('.exe', '')
                n2 = crit.replace('.exe', '')
                ratio = SequenceMatcher(None, n1, n2).ratio()
                if 0.8 < ratio < 1.0: # high similarity but not identical
                    return crit
        return None

    def _get_grandparent(self, ppid):
        parent_proc = self.process_map.get(ppid, {})
        gpid = self._get_val(parent_proc, self.PPID_KEYS)
        if gpid is not None:
            gproc = self.process_map.get(gpid, {})
            return self._get_lower_str(gproc, self.NAME_KEYS)
        return ''

    def _is_whitelisted(self, name, cmdline):
        whitelisted = self.config.get("whitelisted_processes", [])
        if name in whitelisted:
            return True
        electron_sigs = self.config.get("electron_signatures", [])
        if any(sig in cmdline for sig in electron_sigs):
            return True
        return False

    def _is_trusted_path(self, path):
        trusted = self.config.get("trusted_paths", [])
        return any(path.startswith(tp) for tp in trusted)

    def analyze(self):
        # Load constraints from config
        suspicious_paths = self.config.get("suspicious_paths", ["temp", "appdata"])
        long_cmd_threshold = self.config.get("long_cmd_threshold", 500)
        office_apps = self.config.get("office_apps", [])
        shells = self.config.get("shells", [])
        powershell_patterns = self.config.get("powershell_patterns", {})
        expected_parents = self.config.get("expected_parents", {})
        lolbins = self.config.get("lolbins", [])
        network_indicators_list = self.config.get("network_indicators", [])
        critical_processes = self.config.get("critical_processes", ["svchost.exe", "lsass.exe"])
        freq_threshold = self.config.get("frequency_threshold", 50)
        risk_scores = self.config.get("risk_scores", {})
        benign_processes = self.config.get("benign_processes", [])
        min_score = self.config.get("min_suspicious_score", 40)
        frequency_score = risk_scores.get("high_frequency", 20)

        for proc in self.processes:
            pid  = self._get_val(proc, self.PID_KEYS)
            ppid = self._get_val(proc, self.PPID_KEYS)
            
            name    = self._get_lower_str(proc, self.NAME_KEYS)
            path    = self._get_lower_str(proc, self.PATH_KEYS)
            cmdline = self._get_lower_str(proc, self.CMD_KEYS)
            
            # Application of Filter rules
            if self._is_whitelisted(name, cmdline):
                continue
                
            in_trusted_path = self._is_trusted_path(path)

            parent_proc = self.process_map.get(ppid, {})
            parent_name = self._get_lower_str(parent_proc, self.NAME_KEYS)
            
            reasons = []
            techniques = []
            score = 0
            attack_stage = "Execution" # default broad stage

            static_indicators = []
            behavioral_indicators = []
            network_indicators = []

            # ========================
            # 1. Static Indicators Layer
            # ========================
            appdata_allowlist = self.config.get("appdata_allowlist", [])
            for sp in suspicious_paths:
                if sp in path and name not in appdata_allowlist:
                    if not in_trusted_path:
                        static_indicators.append(f"Suspicious path: {sp}")
                        techniques.append("T1059 - Execution from Suspicious Directory")
                        score += risk_scores.get("suspicious_path", 30)
                    break

            if len(cmdline) > long_cmd_threshold:
                static_indicators.append(f"Long CMD (>{long_cmd_threshold} chars)")
                techniques.append("T1059 - Obfuscated/Long Command Line")
                score += risk_scores.get("long_cmd", 20)

            if 'powershell' in name or 'pwsh' in name or 'powershell' in cmdline:
                if any(p in cmdline for p in powershell_patterns.get("encoded", [])):
                    static_indicators.append("PowerShell encoded")
                    techniques.append("T1059.001 - PowerShell (Obfuscated/Encoded)")
                    score += risk_scores.get("encoded_ps", 40)
                    attack_stage = "Defense Evasion"
                if any(p in cmdline for p in powershell_patterns.get("hidden", [])):
                    static_indicators.append("PowerShell hidden")
                    techniques.append("T1059.001 - PowerShell (Hidden Window)")
                    score += risk_scores.get("hidden_ps", 30)
                    attack_stage = "Defense Evasion"
                if any(p in cmdline for p in powershell_patterns.get("bypass", [])):
                    static_indicators.append("PowerShell bypass")
                    techniques.append("T1059.001 - PowerShell (Bypass)")
                    score += risk_scores.get("bypass_ps", 30)
                    attack_stage = "Defense Evasion"
                if any(p in cmdline for p in powershell_patterns.get("download", [])):
                    static_indicators.append("PowerShell download")
                    techniques.append("T1105 - Ingress Tool Transfer")
                    score += risk_scores.get("download_ps", 40)

            if 'bash' in name or 'sh' in name or 'cmd' in name:
                if re.search(r'bash\s+-i', cmdline) or re.search(r'sh\s+-i', cmdline):
                    static_indicators.append("Interactive shell invocation")
                    techniques.append("T1059.004 - Unix Shell")
                    score += risk_scores.get("unix_shell", 40)
                if '/dev/tcp/' in cmdline or '/dev/udp/' in cmdline:
                    network_indicators.append("Direct network connection from shell")
                    techniques.append("T1059.004 - Unix Shell (Network connection)")
                    score += risk_scores.get("unix_shell", 40)
                    attack_stage = "Command and Control"

            # ========================
            # 2. Behavioral Indicators Layer
            # ========================
            expected = expected_parents.get(name)
            if expected and parent_name not in expected and parent_name != '':
                behavioral_indicators.append(f"Abnormal parent: {parent_name} -> {name}")
                techniques.append("T1055 - Process Injection / Masquerading")
                score += risk_scores.get("abnormal_parent", 50)
                attack_stage = "Privilege Escalation / Defense Evasion"

            if name in shells and parent_name in office_apps:
                behavioral_indicators.append(f"Office app spawned shell: {parent_name} -> {name}")
                techniques.append("T1566.001 - Spearphishing Attachment (Macro Execution)")
                score += risk_scores.get("office_shell", 50)
                attack_stage = "Initial Access / Execution"

                grandparent_name = self._get_grandparent(ppid)
                if grandparent_name in ['explorer.exe', 'cmd.exe', 'powershell.exe']:
                    behavioral_indicators.append(f"Macro Chain: {grandparent_name} -> {parent_name} -> {name}")
                    techniques.append("T1059 - Scripting Interpreter")
                    score += risk_scores.get("macro_chain", 60)

            for lolbin in lolbins:
                if lolbin in name:
                    # Look for risky arguments for LOLbins to reduce false positives
                    if any(arg in cmdline for arg in ["http", "-enc", "download", "bypass", "-w hidden", "jscript", "vbscript"]):
                        behavioral_indicators.append(f"LOLBin Execution with risky args: {name}")
                        techniques.append("T1218 - System Binary Proxy Execution")
                        score += risk_scores.get("lolbin", 40)
                        attack_stage = "Defense Evasion"
                        break

            masqueraded_as = self._check_masquerading(name, critical_processes)
            if masqueraded_as:
                behavioral_indicators.append(f"Masquerading: {name} as {masqueraded_as}")
                techniques.append("T1036.003 - Masquerading")
                score += risk_scores.get("masquerading", 60)
                attack_stage = "Defense Evasion"

            if name not in benign_processes and self.process_name_counts[name] > freq_threshold:
                if not in_trusted_path:
                    behavioral_indicators.append(f"High execution frequency ({self.process_name_counts[name]} times)")
                    techniques.append("T1059 - High Frequency Execution")
                    score += frequency_score

            # ========================
            # 3. Network Indicators Layer
            # ========================
            for net_ind in network_indicators_list:
                if net_ind in cmdline:
                    network_indicators.append(f"Network indicator: {net_ind}")
                    techniques.append("T1105 - Ingress Tool Transfer")
                    score += risk_scores.get("network_indicator", 30)
                    if attack_stage == "Execution":
                        attack_stage = "Command and Control"
                    break

            # ========================
            # 4. Correlation Engine Layer
            # ========================
            # Reassess the unified score based on combined patterns
            verdict = "Low Risk"
            risk_multiplier = 1.0

            if len(static_indicators) > 0 and len(network_indicators) > 0:
                behavioral_indicators.append("[Correlation] Static + Network pattern identified")
                risk_multiplier += 0.5
                verdict = "Suspicious Network Activity"

            if len(behavioral_indicators) > 0 and len(network_indicators) > 0:
                behavioral_indicators.append("[Correlation] Behavioral Anomaly + Network pattern identified")
                risk_multiplier += 0.8
                verdict = "Malicious Payload Delivery"

            if 'powershell' in name and len(static_indicators) > 0 and len(behavioral_indicators) > 0:
                behavioral_indicators.append("[Correlation] LOLBin + Obfuscation/Download identified")
                risk_multiplier += 1.0
                verdict = "REAL ATTACK"

            if in_trusted_path and risk_multiplier <= 1.5:
                # If it's in a trusted path and not highly correlated, drop score significantly
                score = score * 0.2
            else:
                score = int(score * risk_multiplier)

            total_indicators = static_indicators + behavioral_indicators + network_indicators
            
            if len(total_indicators) == 0:
                continue

            # Gate: skip anything below min_suspicious_score
            if score < min_score:
                continue

            reasons = total_indicators
            if verdict != "Low Risk":
                reasons.insert(0, f"Verdict: {verdict}")

            severity = self._get_severity(score)
            
            # Final Gate: skip Low severity results entirely unless explicitly correlated
            if severity == "Low" and verdict == "Low Risk":
                continue

            self.results["suspicious_processes"].append({
                "process_name": name,
                "process_id": pid,
                "parent_process_id": ppid,
                "parent_process_name": parent_name,
                "image_path": path,
                "command_line": cmdline,
                "risk_score": min(score, 100), # Cap score at 100 for visualization
                "severity": severity,
                "attack_stage": attack_stage,
                "layer_breakdown": {
                    "static": static_indicators,
                    "behavioral": behavioral_indicators,
                    "network": network_indicators,
                    "correlation_verdict": verdict
                },
                "techniques": list(set(techniques)),
                "reasons": reasons
            })

        # Sort by risk score descending
        self.results["suspicious_processes"] = sorted(
            self.results["suspicious_processes"], 
            key=lambda x: x["risk_score"], 
            reverse=True
        )
        self.results["analysis_summary"]["suspicious_count"] = len(self.results["suspicious_processes"])
        return self.results

def main():
    parser = argparse.ArgumentParser(description="Analyze Process JSON dump for suspicious activities using dynamic config.")
    parser.add_argument("-i", "--input", help="Path to input process JSON file.")
    parser.add_argument("-c", "--config", default="config.json", help="Path to configuration file (default: config.json).")
    parser.add_argument("-o", "--output", default="analysis_results.json", help="Path to output results JSON file (default: analysis_results.json).")
    args = parser.parse_args()

    input_file = args.input
    if not input_file:
        input_file = input("Please enter the path to the input process JSON file: ").strip()

    if not input_file or not os.path.exists(input_file):
        print(f"[-] Error: Input file '{input_file}' not found.")
        return

    config_manager = ConfigManager(args.config)

    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        if isinstance(data, dict):
            for key, val in data.items():
                if isinstance(val, list):
                    process_data = val
                    break
            else:
                process_data = [data]
        elif isinstance(data, list):
            process_data = data
        else:
            print("[-] Error: Unsupported JSON structure. Expected a list of processes.")
            return

        print(f"[*] Loaded {len(process_data)} processes from {input_file}")
        print(f"[*] Loaded Config from {args.config}")
        
        analyzer = ProcessAnalyzer(process_data, config_manager)
        results = analyzer.analyze()

        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=4, ensure_ascii=False)
            
        print(f"[+] Analysis complete. Found {results['analysis_summary']['suspicious_count']} suspicious processes.")
        print(f"[+] Results saved to {args.output}")

    except Exception as e:
        print(f"[-] An error occurred: {e}")

if __name__ == "__main__":
    main()

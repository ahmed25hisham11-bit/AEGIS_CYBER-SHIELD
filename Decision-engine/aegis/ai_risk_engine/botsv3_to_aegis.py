import gzip
import json
import logging
import os
import re
from pathlib import Path
from typing import Dict, List, Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger("botsv3_parser")

# BOTSv3 Known Malicious Indictors for Labeling
MALICIOUS_IPS = {
    "13.125.33.130", "13.125.33.129", "18.29.33.1", "100.22.44.5", "104.238.169.117",
    "208.64.252.179", "18.236.46.223", "208.64.252.175"
}

MALICIOUS_PROCESSES = {
    "powershell.exe", "cmd.exe", "wmic.exe", "mimikatz.exe", "nc.exe", "vssadmin.exe", "procdump.exe"
}


def get_mitre_mapping(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Threat Intelligence Driven Labeling using MITRE ATT&CK Mapping
    Returns the mapped label and the MITRE technique detected.
    0: Normal
    1: Suspicious
    2: Critical (Malicious)
    """
    src_ip = str(event.get("src_ip", ""))
    dest_ip = str(event.get("dest_ip", ""))
    
    # Check all potential process name fields
    process = str(event.get("process", event.get("Image", event.get("app", "")))).lower()
    command = str(event.get("CommandLine", event.get("_raw", ""))).lower()
    
    action = str(event.get("action", "")).lower()
    port = str(event.get("dest_port", ""))
    
    # T1059: Command and Scripting Interpreter
    if "powershell" in process or "powershell" in command or "cmd.exe" in process or "cmd.exe" in command:
        if "encodedcommand" in command or "bypass" in command or "hidden" in command or "-enc" in command:
            return {"label": 2, "technique": "T1059.001", "risk": "Critical"}
        return {"label": 1, "technique": "T1059", "risk": "Suspicious"}
        
    # T1046: Network Service Scanning (Unusual Ports)
    # BOTSv3 scanning behavior via high unknown ports or standard attack ports
    unusual_ports = {"4444", "3389", "5900", "22", "23", "135", "139", "445"}
    if port in unusual_ports and dest_ip in {"172.16.0.178", "13.125.33.130"}:
        return {"label": 1, "technique": "T1046", "risk": "Suspicious"}
        
    # T1003: OS Credential Dumping
    if "mimikatz" in process or "procdump" in command or "vssadmin" in command:
        return {"label": 2, "technique": "T1003", "risk": "Critical"}
        
    # Known APT3 IP fallback mapping (T1071: Standard Application Layer Protocol / C2)
    if src_ip in MALICIOUS_IPS or dest_ip in MALICIOUS_IPS:
        return {"label": 2, "technique": "T1071", "risk": "Critical"}

    if action in {"blocked", "dropped", "failure", "teardown"}:
        return {"label": 1, "technique": "T1040", "risk": "Suspicious"} # Network sniffing/blocking indicator
        
    return {"label": 0, "technique": "None", "risk": "Normal"}


def calculate_entropy(payload: str) -> float:
    import math
    from collections import Counter
    if not payload:
        return 0.0
    p, lns = Counter(payload), float(len(payload))
    return -sum(count/lns * math.log2(count/lns) for count in p.values())


def map_to_aegis_schema(event: Dict[str, Any], mitigation_info: Dict[str, Any]) -> Dict[str, Any]:
    """
    Maps Splunk schema to AEGIS Risk Engine schema with enhanced Behavioral Features.
    """
    def clean_val(v):
        if not v: return "unknown"
        v = str(v)
        # Remove XML tags like <Data>...</Data>
        v = re.sub(r'<[^>]+>', ' ', v).strip()
        # Remove common Splunk artifact junk (everything after first closing tag or similar)
        v = v.split('</')[0].split('<')[0].strip()
        return v[:255] # Cap length

    process_name = clean_val(event.get("process", event.get("app", event.get("Image", "unknown"))))
    operation = clean_val(event.get("action", event.get("EventCodeDescription", "network_traffic")))
    event_id = str(event.get("EventCode", event.get("protoid", "0")))
    
    file_size = event.get("bytes", event.get("bytes_in", 0))
    if isinstance(file_size, str) and file_size.isdigit():
        file_size = int(file_size)
    elif not isinstance(file_size, (int, float)):
        file_size = 0
        
    network_port = event.get("dest_port", 0)
    if isinstance(network_port, str) and network_port.isdigit():
        network_port = int(network_port)
    elif not isinstance(network_port, (int, float)):
        network_port = 0
        
    # Enhanced Behavioral Features
    payload = str(event.get("CommandLine", event.get("dest_content", "")))
    entropy = calculate_entropy(payload)
    
    # parent child depth mock feature
    process_tree_depth = 1
    if "parent" in event or "ParentImage" in event:
        process_tree_depth = 2

    # Behavior Flags (Numeric)
    is_suspicious_ip = 1.0 if (event.get("src_ip") in MALICIOUS_IPS or event.get("dest_ip") in MALICIOUS_IPS) else 0.0
    is_cmd_shell = 1.0 if any(s in process_name.lower() for s in ["cmd.exe", "powershell.exe", "wmic.exe"]) else 0.0
    mitre_risk_score = float(mitigation_info["label"]) # 0, 1, or 2

    return {
        # Categorical
        "event_id": event_id,
        "process_name": process_name,
        "operation": operation,
        "access_level": clean_val(event.get("User", event.get("user", "standard"))),
        "file_type": event.get("protocol", "unknown"),
        "registry_hive": mitigation_info["technique"],
        
        # Numeric (The AE reconstructs THESE)
        "frequency_count": 1.0, 
        "process_parent_id": float(process_tree_depth),
        "network_port": float(network_port),
        "file_size": float(file_size),
        "time_delta": entropy, # payload entropy
        "is_suspicious_ip": is_suspicious_ip,
        "is_cmd_shell": is_cmd_shell,
        "mitre_risk": mitre_risk_score,
        
        # Label (Target for split)
        "label": mitigation_info["label"]
    }


def parse_event_text(text: str) -> Dict[str, Any]:
    """
    Fallback parser for raw text logs (e.g. WinEventLog, Network logs).
    Uses regex to pull common forensic fields.
    """
    fields = {}
    
    # WinEventLog Extraction
    ec_match = re.search(r'EventCode=(\d+)', text)
    if ec_match:
        fields["EventCode"] = ec_match.group(1)
        
    img_match = re.search(r'Image:?\s*([^\s\r\n]+)', text, re.I)
    if img_match:
        fields["Image"] = img_match.group(1)
        
    cmd_match = re.search(r'CommandLine:?\s*(.*)', text, re.I)
    if cmd_match:
        fields["CommandLine"] = cmd_match.group(1).strip()
        
    usr_match = re.search(r'User:?\s*([^\s\r\n]+)', text, re.I)
    if usr_match:
        fields["User"] = usr_match.group(1)

    # Network / CSV Extraction (Generic)
    ip_regex = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    ips = re.findall(ip_regex, text)
    if ips:
        fields["src_ip"] = ips[0]
        if len(ips) > 1:
            fields["dest_ip"] = ips[1]
            
    port_match = re.search(r'dest_port:?\s*(\d+)', text, re.I)
    if port_match:
        fields["dest_port"] = port_match.group(1)

    # AWS / JSON-like Extraction
    action_match = re.search(r'"action":\s*"([^"]+)"', text)
    if action_match:
        fields["action"] = action_match.group(1)

    return fields


def parse_bots_buckets(bucket_dir: str, limit_events: int = 100000) -> List[Dict[str, Any]]:
    """
    Reads journal.gz files with a biased sampling strategy to find all anomalies.
    """
    json_regex = re.compile(rb'(\{.*?\})')
    anomalies = []
    normal_pool = []
    
    db_paths = list(Path(bucket_dir).rglob("journal.gz"))
    logger.info(f"Scanning {len(db_paths)} journals for ALL anomalies...")
    
    for gz_path in db_paths:
        try:
            with gzip.open(gz_path, "rb") as f:
                while True:
                    chunk = f.read(512 * 1024) # 512KB chunks
                    if not chunk: break
                    
                    # Process segments
                    text_segments = chunk.decode('utf-8', errors='ignore').split('\n')
                    for segment in text_segments:
                        if len(segment) < 60: continue
                        
                        # Extract event
                        event_dict = {}
                        if '{' in segment and '}' in segment:
                            try:
                                # Try to find JSON block in segment
                                start = segment.find('{')
                                end = segment.rfind('}') + 1
                                event_dict = json.loads(segment[start:end])
                            except: pass
                        
                        if not event_dict:
                            event_dict = parse_event_text(segment)
                            
                        if not event_dict: continue
                        
                        # Label and Store
                        label_info = get_mitre_mapping(event_dict)
                        aegis_art = map_to_aegis_schema(event_dict, label_info)
                        
                        if aegis_art["label"] > 0:
                            anomalies.append(aegis_art)
                        elif len(normal_pool) < limit_events:
                            # Simple reservoir sampling would be better but this works for now
                            if len(normal_pool) < limit_events or random.random() < 0.1:
                                normal_pool.append(aegis_art)
                                
                    if len(anomalies) > 5000: # Found enough malicious data
                        break
        except Exception as e:
            logger.error(f"Error parsing {gz_path}: {e}")
            
    # Combine and downsample normal to match anomalies or the limit
    logger.info(f"Found {len(anomalies)} anomalies and {len(normal_pool)} normal events.")
    
    # Keep up to limit_events total, ensuring anomalies are included
    if len(anomalies) > limit_events:
        return anomalies[:limit_events]
    
    # Take all anomalies and fill the rest with normal traffic
    final_count = min(limit_events, len(anomalies) + len(normal_pool))
    num_normal = final_count - len(anomalies)
    
    import random
    selected_normal = random.sample(normal_pool, min(len(normal_pool), num_normal))
    
    return anomalies + selected_normal


if __name__ == "__main__":
    base_dir = r"d:\Ahmed\universty_final level\graduation project\ahmed\AEGIS\AEGIS\AEGIS final"
    bots_dir = os.path.join(base_dir, "botsv3_data_set", "botsv3_data_set", "var", "lib", "splunk", "botsv3", "db")
    
    output_file = os.path.join(base_dir, "Decision-engine", "aegis", "ai_risk_engine", "botsv3_training_data.json")
    
    logger.info(f"Starting extraction from {bots_dir}")
    artifacts = parse_bots_buckets(bots_dir, limit_events=100000)
    
    logger.info(f"Extracted {len(artifacts)} valid events.")
    
    # Save the artifacts to json
    with open(output_file, "w") as f:
        json.dump(artifacts, f, indent=2)
        
    logger.info(f"Successfully saved AEGIS-formatted training data to: {output_file}")
    
    # Count distributions
    labels = [a["label"] for a in artifacts]
    dist = {0: labels.count(0), 1: labels.count(1), 2: labels.count(2)}
    logger.info(f"Label distribution: Normal(0): {dist[0]}, Suspicious(1): {dist[1]}, Critical(2): {dist[2]}")

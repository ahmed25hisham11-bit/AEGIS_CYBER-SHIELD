import sys
import json
import time
import logging
from pathlib import Path
from datetime import datetime

# Initialize explicit logging for explainability
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(message)s")
logger = logging.getLogger("connector_decision")

# Setup Paths
ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "Decision-engine" / "cache"
DECISION_FILE = CACHE_DIR / "fusion_report.json"
DECISION_OUTPUT = CACHE_DIR / "decision_engine_report.json"

# Adjust Python path to allow aegis module import
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Add Decision-engine to path so we can import 'aegis'
decision_engine_path = str(ROOT / "Decision-engine")
if decision_engine_path not in sys.path:
    sys.path.insert(0, decision_engine_path)

from aegis.response_engine import ResponseEngine
from aegis.anomaly_detector import AnomalyDetector
decision_engine_root_in_path = True


class C:
    """ANSI color codes for CLI styling."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"


def prompt_user_approval(
    decision: dict, 
    idx: str,
    response_engine: ResponseEngine, 
    anomaly_detector: AnomalyDetector
) -> list:
    """
    Present the decision and prompt for interactive approval.
    Executes actual action utilizing ResponseEngine.
    """
    score = decision.get("risk_score", 0)
    level = decision.get("threat_level", "UNKNOWN")
    evt = decision.get("event_summary", {})
    host = evt.get("host", "unknown")
    event_type = evt.get("event_type", "unknown")
    user = evt.get("user", "unknown")
    process = evt.get("process", "unknown")
    source_ip = evt.get("source_ip", "unknown")
    confidence = decision.get("confidence", 0.5)
    techniques = decision.get("all_techniques", [])
    
    session_id = evt.get("attack_session_id", "Isolated Event")
    events_in_session = evt.get("events_in_session", 1)
    kill_chain = evt.get("kill_chain", event_type.replace("_", " ").title())

    # Define color scheme based on threat level
    if level == "CRITICAL":
        cc = C.RED
    elif level == "HIGH":
        cc = C.YELLOW
    else:
        cc = C.CYAN

    print(f"\n{C.BOLD}─────────────────────────────────────────────────────────────────{C.RESET}")
    print(f"{cc}⚠ DECISION REQUIRED [{idx}] ⚠{C.RESET}")
    print(f"  {C.BOLD}Session ID:{C.RESET}   {C.MAGENTA}{session_id}{C.RESET} ({events_in_session} events)")
    print(f"  {C.BOLD}Host Asset:{C.RESET}   {host}")
    print(f"  {C.BOLD}User Attrib:{C.RESET}  {user}")
    print(f"  {C.BOLD}Source IP:{C.RESET}    {source_ip}")
    
    print(f"  {C.BOLD}Kill-Chain:{C.RESET}   {C.YELLOW}{kill_chain}{C.RESET}")

    print(f"  {C.BOLD}Threat Conf:{C.RESET}  {(confidence * 100):.1f}%")
    print(f"  {C.BOLD}Risk Score:{C.RESET}   {score}/100")
    print(f"  {C.BOLD}Severity:{C.RESET}     {cc}{level}{C.RESET}")

    actions = decision.get("actions", {})
    auto_acts = actions.get("auto", [])
    man_acts = actions.get("manual", [])

    all_acts = auto_acts + man_acts

    if not all_acts:
        print(f"\n  {C.GREEN}✔ No action required.{C.RESET}")
        print(f"{C.BOLD}─────────────────────────────────────────────────────────────────{C.RESET}")
        return []

    print(f"\n  {C.BOLD}Recommended Action(s):{C.RESET}")
    for act in all_acts:
        sys.stdout.write(f"   {C.MAGENTA}→{C.RESET} {act['label']} ")
        if act.get('reason'):
            sys.stdout.write(f" {C.DIM}({act['reason']}){C.RESET}")
        print()

    # Loop for interactive input, no default Enter allowed
    while True:
        try:
            print()
            sys.stdout.write(f"  {C.BOLD}Approve Action [y/n] ? {C.RESET}")
            sys.stdout.flush()
            ans = sys.stdin.readline().strip().lower()
            
            if ans == 'y':
                print(f"  {C.GREEN}>> Action(s) APPROVED.{C.RESET}")
                print(f"\n  {C.BOLD}{C.CYAN}[⚡] Executing Security Playbook...{C.RESET}")
                
                # Execute actions using the ResponseEngine
                report = response_engine.execute(
                    decision_id=idx,
                    auto_actions=all_acts,
                    manual_actions=[],
                    event_host=host,
                    event_type=event_type,
                    risk_score=score,
                    threat_level=level,
                    time_to_detect=1.5,
                    event_context=evt,
                    confidence=confidence,   # Passed for safety gate evaluation
                )

                for act_result in report.auto_actions_taken:
                    status_col = C.GREEN if act_result.success else C.RED
                    print(f"     {C.DIM}⚙ Executed: {act_result.action:<20}{C.RESET} | Status: {status_col}{act_result.status.value}{C.RESET}")

                # Call AnomalyDetector on the resolved event flow
                anomaly = anomaly_detector.detect(
                    event_id=idx,
                    host=host,
                    event_type=event_type,
                    risk_score=score,
                    frequency=evt.get("frequency", 1)
                )

                if anomaly.is_anomalous:
                    print(f"  {C.BOLD}{C.RED}[ANOMALY DETECTED] {anomaly.anomaly_type.value}: {anomaly.explanation[0] if anomaly.explanation else ''}{C.RESET}")

                # Update actions in place to reflect execution
                for act in all_acts:
                    act["status"] = "EXECUTED"
                    act["executed_at"] = datetime.now().isoformat()
                    
                print(f"{C.BOLD}─────────────────────────────────────────────────────────────────{C.RESET}")
                return all_acts
                
            elif ans == 'n':
                print(f"  {C.RED}>> Action(s) REJECTED.{C.RESET}")
                
                for act in all_acts:
                    act["status"] = "REJECTED"
                print(f"{C.BOLD}─────────────────────────────────────────────────────────────────{C.RESET}")
                return all_acts
            else:
                print(f"  {C.YELLOW}Invalid input. Please type 'y' or 'n'.{C.RESET}")
        except KeyboardInterrupt:
            print(f"\n  {C.YELLOW}>> Operation cancelled by user. Exiting approval loop.{C.RESET}")
            sys.exit(0)


def main():
    print(f"\n{C.BOLD}======================================================={C.RESET}")
    print(f"{C.CYAN}{C.BOLD}    AEGIS Decision Engine (Interactive Prompts){C.RESET}")
    print(f"{C.BOLD}======================================================={C.RESET}\n")

    if not DECISION_FILE.exists():
        print(f"{C.RED}[FAIL] Decision report not found: {DECISION_FILE}{C.RESET}")
        sys.exit(1)

    try:
        with open(DECISION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"{C.RED}[FAIL] Could not load fusion report: {e}{C.RESET}")
        sys.exit(1)

    decisions = data.get("decisions", [])
    if not decisions:
        print(f"{C.GREEN}[OK] No threats await decision.{C.RESET}")
        sys.exit(0)

    # Initialize execution components
    response_engine = ResponseEngine(enable_mock_execution=True, enable_feedback_loop=True, enable_anomaly_tracking=True)
    anomaly_detector = AnomalyDetector(anomaly_threshold=0.8)

    processed_decisions = []
    
    # Sort decisions by risk score descending
    sorted_decisions = sorted(decisions, key=lambda x: x.get("risk_score", 0), reverse=True)

    for i, dec in enumerate(sorted_decisions):
        idx = dec.get("decision_id", f"DEC-{(i+1):03d}")
        
        # Override IntelligenceLayer actions (if forced, user cannot reject!)
        # Wait, if they are forced, they shouldn't require approval. 
        # But for this implementation, all actions go through the prompt to show flow.
        final_actions = prompt_user_approval(dec, idx, response_engine, anomaly_detector)
        
        if final_actions:
            dec["actions"]["final_executed"] = final_actions
        
        processed_decisions.append(dec)

    data["decisions"] = processed_decisions
    data["interactive_approval_completed"] = True
    data["completion_time"] = datetime.now().isoformat()

    DECISION_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with open(DECISION_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

    print(f"\n{C.GREEN}[OK] Interactive decisions complete. Output saved to: {DECISION_OUTPUT.name}{C.RESET}\n")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
AEGIS AI — Main Entry Point (Phase 10)
======================================
This script acts as the main entry point for the Advanced Offline AI Engine.
It runs the batch classification on the Data Acquisition / Evidence directory
to provide deep malware analysis.
"""

import os
import sys
import subprocess
from pathlib import Path

def main():
    print("\n[AEGIS AI] Initializing Advanced Deep Offline Analysis...")
    
    # Root directory is two levels up if this is inside AI_AEGIS_Final
    current_dir = Path(__file__).resolve().parent
    root_dir = current_dir.parent
    
    # We will run the batch classifier on the Data Acquisition directory
    # or Evidence Analysis where hashes/files are stored.
    target_dir = root_dir / "Evidence Analysis"
    
    classify_script = current_dir / "classify_batch.py"
    
    if not classify_script.exists():
        print(f"[AEGIS AI] Error: Could not find {classify_script.name}")
        return 1
        
    print(f"[AEGIS AI] Scanning directory: {target_dir}")
    
    # Run the batch classifier
    try:
        cmd = [sys.executable, str(classify_script), str(target_dir)]
        subprocess.run(cmd, check=False)
        print("\n[AEGIS AI] Deep Offline Analysis completed successfully.")
        return 0
    except Exception as e:
        print(f"[AEGIS AI] Error during offline analysis: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())

import pandas as pd
import argparse
import logging
import os
import re
from datetime import timedelta

# ==============================
# Configuration
# ==============================

STAGE_KEYWORDS = {
    "Initial Access": [
        r"\bphishing\b",
        r"\bexploit\b",
        r"\bbrute\s?force\b",
        r"\blogin failed\b",
        r"\bauthentication failed\b"
    ],
    "Execution": [
        r"\bpowershell\b",
        r"\bcmd\.exe\b",
        r"\bbash\b",
        r"\bscript\b",
        r"\bexecute\b"
    ],
    "Persistence": [
        r"\bregistry\b",
        r"\bscheduled task\b",
        r"\bstartup\b",
        r"\bservice installed\b"
    ],
    "Communication": [
        r"\bconnect\b",
        r"\bdns\b",
        r"\bhttp\b",
        r"\bhttps\b",
        r"\bbeacon\b",
        r"\bc2\b"
    ]
}

SEVERITY_MAP = {
    "Initial Access": 4,
    "Execution": 3,
    "Persistence": 5,
    "Communication": 2,
    "Other": 1
}

# ==============================
# Setup Logging
# ==============================

logging.basicConfig(level=logging.INFO, format="%(levelname)s - %(message)s")

# ==============================
# Load Data
# ==============================

def load_data(filepath):
    import json
    if filepath.endswith(".csv"):
        return pd.read_csv(filepath)
    elif filepath.endswith(".json"):
        with open(filepath, 'r', encoding='utf-8') as f:
            raw = json.load(f)
        # Unwrap wrapper objects like {"events": [...], "log_type": ...}
        if isinstance(raw, dict):
            # Find the first key whose value is a list of dicts
            for key in raw:
                if isinstance(raw[key], list) and raw[key] and isinstance(raw[key][0], dict):
                    raw = raw[key]
                    break
            else:
                raise ValueError("JSON object has no list-of-records field.")
        return pd.DataFrame(raw)
    else:
        raise ValueError("Unsupported file format.")


def load_multiple(filepaths: list) -> pd.DataFrame:
    """Load and concatenate multiple log files into one DataFrame."""
    frames = []
    for fp in filepaths:
        try:
            logging.info(f"Loading {fp} ...")
            frames.append(load_data(fp))
        except Exception as exc:
            logging.warning(f"Skipping {fp}: {exc}")
    if not frames:
        raise ValueError("No valid log files could be loaded.")
    combined = pd.concat(frames, ignore_index=True)
    return combined


# ==============================
# Normalize Data
# ==============================

def normalize_data(df):
    import json as _json
    timestamp_col = next((c for c in df.columns if "time" in c.lower() or "date" in c.lower()), None)
    message_col = next((c for c in df.columns if "message" in c.lower() or "event" in c.lower()), None)

    if not timestamp_col:
        raise ValueError("Missing timestamp column.")

    df = df.rename(columns={timestamp_col: "timestamp"})
    if message_col and message_col != "timestamp":
        df = df.rename(columns={message_col: "message"})
    elif "message" not in df.columns:
        # Build message from 'strings' list if available, else use empty string
        if "strings" in df.columns:
            df["message"] = df["strings"].apply(
                lambda v: " | ".join(str(s) for s in v) if isinstance(v, list) else str(v) if v else ""
            )
        else:
            df["message"] = ""

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors='coerce')

    # Serialize any unhashable columns (lists/dicts) so drop_duplicates works
    for col in df.columns:
        if df[col].apply(lambda x: isinstance(x, (list, dict))).any():
            df[col] = df[col].apply(
                lambda x: _json.dumps(x, sort_keys=True) if isinstance(x, (list, dict)) else x
            )

    df = df.drop_duplicates()
    df = df.dropna(subset=["timestamp"])
    df = df.sort_values("timestamp")
    df = df.reset_index(drop=True)

    return df

# ==============================
# Dynamic Classification
# ==============================

def classify_event(message):
    message = str(message).lower()

    for stage, patterns in STAGE_KEYWORDS.items():
        for pattern in patterns:
            if re.search(pattern, message):
                return stage

    return "Other"

# ==============================
# Correlation Engine
# ==============================

def detect_attack_chain(df):
    df["attack_chain"] = False

    for i in range(1, len(df)):
        prev = df.iloc[i - 1]
        curr = df.iloc[i]

        if (
            prev["stage"] == "Initial Access"
            and curr["stage"] == "Execution"
            and (curr["timestamp"] - prev["timestamp"]) < timedelta(minutes=10)
        ):
            df.at[df.index[i], "attack_chain"] = True

    return df

# ==============================
# Risk Scoring
# ==============================

def calculate_risk(df):
    df["severity"] = df["stage"].map(SEVERITY_MAP)
    df["risk_score"] = df["severity"] * df.groupby("stage")["stage"].transform("count")
    return df

# ==============================
# Dashboard
# ==============================



# ==============================
# Main
# ==============================

def main():
    parser = argparse.ArgumentParser(description="Advanced Timeline Analysis Tool")
    parser.add_argument(
        "filepath",
        nargs="*",
        help="One or more log file paths (CSV or JSON). Multiple files will be merged."
    )
    args = parser.parse_args()

    filepaths = args.filepath
    if not filepaths:
        print("Please enter the file path(s) to analyze (space-separated).")
        raw_input = input("Enter path(s) to your log file(s) (CSV or JSON): ").strip().strip('"')
        filepaths = [p.strip().strip('"') for p in raw_input.split() if p.strip()]

    # Validate
    missing = [p for p in filepaths if not os.path.exists(p)]
    for m in missing:
        logging.error(f"File not found: {m}")
    filepaths = [p for p in filepaths if os.path.exists(p)]
    if not filepaths:
        logging.error("No valid files provided. Exiting.")
        return

    logging.info(f"Loading {len(filepaths)} file(s)...")
    df = load_multiple(filepaths)

    logging.info("Normalizing...")
    df = normalize_data(df)

    logging.info("Classifying events...")
    # Remove duplicate columns that may arise from merging different log sources
    df = df.loc[:, ~df.columns.duplicated()]
    df = df.reset_index(drop=True)
    df["stage"] = df["message"].apply(classify_event)

    logging.info("Calculating risk...")
    df = calculate_risk(df)

    logging.info("Detecting attack chains...")
    df = detect_attack_chain(df)

    # Save output next to the script
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "advanced_analyzed_timeline.json")
    df.to_json(out_path, orient="records", indent=4, date_format='iso')
    logging.info(f"Analysis complete → {out_path}")


if __name__ == "__main__":
    main()

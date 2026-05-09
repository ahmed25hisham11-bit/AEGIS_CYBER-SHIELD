import json
from aegis.ai_risk_engine.sequence_dataset import BehavioralSequenceBuilder
import os

def main():
    print("Loading raw logs...")
    with open("aegis/ai_risk_engine/botsv3_clean.json", "r", encoding="utf-8") as f:
        data = json.load(f)
    print(f"Loaded {len(data)} events")

    # Mirroring configurations from train_sequence_models.py
    builder = BehavioralSequenceBuilder(
        categorical_fields=['event_id', 'process_name', 'operation', 'file_type', 'registry_hive'],
        numeric_fields=['time_delta_seconds', 'is_cmd_shell', 'is_suspicious_ip', 'mitre_risk'],
        max_sequence_length=50,
        min_sequence_length=5,
        grouping_mode="by_host"
    )

    builder.fit_vocabulary(data)
    
    vocab_file = "models/vocab.json"
    os.makedirs("models", exist_ok=True)
    with open(vocab_file, "w") as f:
        json.dump(builder.vocab, f, indent=2)
    print(f"Vocab saved to {vocab_file}")

if __name__ == "__main__":
    main()

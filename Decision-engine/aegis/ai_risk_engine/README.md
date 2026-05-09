# AEGIS AI Risk Engine

> **Phase 7 — Deep Learning Risk Scoring**  
> Behavioral sequence analysis and threat classification for the AEGIS XDR Decision Engine.

---

## Table of Contents

1. [Overview](#overview)
2. [Module Structure](#module-structure)
3. [How It Works](#how-it-works)
   - [Stage 1 — Data Ingestion](#stage-1--data-ingestion)
   - [Stage 2 — Feature Engineering](#stage-2--feature-engineering)
   - [Stage 3 — Model Training](#stage-3--model-training)
   - [Stage 4 — Inference & Scoring](#stage-4--inference--scoring)
   - [Stage 5 — Fusion with Decision Engine](#stage-5--fusion-with-decision-engine)
4. [Neural Network Architectures](#neural-network-architectures)
5. [Data Flow Diagram](#data-flow-diagram)
6. [Commands Reference](#commands-reference)
   - [Train MLP/Autoencoder Model](#1-train-mlpautoencoder-model-trainerpy)
   - [Train LSTM/GRU/Transformer Sequence Model](#2-train-lstmgrutransformer-sequence-model-train_sequence_modelspy)
   - [Dump Vocabulary](#3-dump-vocabulary-dump_vocabpy)
   - [Run Decision Demo](#4-run-decision-demo-mainpy)
   - [Interactive Decision Connector](#5-interactive-decision-connector-connector_decisionpy)
7. [Integration with Decision Engine](#integration-with-decision-engine)
   - [LSTMSequenceBridge API](#lstmsequencebridge-api)
   - [Score Fusion Logic](#score-fusion-logic)
8. [Input & Output Formats](#input--output-formats)
9. [Model Files](#model-files)
10. [Configuration Reference](#configuration-reference)
11. [Troubleshooting](#troubleshooting)

---

## Overview

The **AI Risk Engine** is the deep learning core of the AEGIS XDR platform. It consumes forensic artifacts produced by the memory analysis and event log pipelines (Phases 4/5) and outputs a **0–100 risk score** with a threat classification (`Normal`, `Suspicious`, `Critical`), which is then fused into the Decision Engine's final verdict.

The engine operates in **two modes**:

| Mode | Model | Best For |
|------|-------|----------|
| **Supervised MLP** | `RiskScoringMLP` | Static event classification, fast CPU inference |
| **Sequence LSTM** | `LSTMRiskSequenceEncoder` | Attack-chain detection, temporal behavioral analysis |

Both models were trained on the **BOTS v3 forensic dataset** (~43,000 labeled events from real-world attacks).

---

## Module Structure

```
ai_risk_engine/
│
├── 📄 README.md                  # This file
├── 📄 __init__.py                # Public API re-exports
│
│── ── CORE ─────────────────────────────────────────────────────
├── 📄 config.py                  # ModelConfig, PreprocessingConfig, preset configs
├── 📄 models.py                  # RiskScoringMLP, TabularRiskTransformer, RiskAutoencoder
├── 📄 sequence_models.py         # LSTMRiskSequenceEncoder, GRURiskSequenceEncoder, TransformerRiskSequenceEncoder
├── 📄 preprocessor.py            # FeatureEncoder, ArtifactPreprocessor
├── 📄 sequence_dataset.py        # BehavioralSequenceBuilder, BehavioralSequenceDataset, SequenceAugmentor
│
│── ── TRAINING ─────────────────────────────────────────────────
├── 📄 trainer.py                 # RiskModelTrainer — MLP/Autoencoder training pipeline
├── 📄 sequence_trainer.py        # SequenceModelTrainer — LSTM/GRU/Transformer training + FocalLoss
├── 📄 train_sequence_models.py   # CLI entry point for sequence model training
├── 📄 rebuild_dataset.py         # Dataset preprocessing and class rebalancing
├── 📄 botsv3_to_aegis.py         # BOTS v3 → AEGIS artifact format converter
│
│── ── INFERENCE ────────────────────────────────────────────────
├── 📄 inference.py               # RiskInference — MLP batch scoring engine
├── 📄 lstm_bridge.py             # LSTMSequenceBridge — LSTM single/sequence scoring
├── 📄 integration.py             # DecisionEngineAIBridge — MLP fusion adapter
│
│── ── DATA ─────────────────────────────────────────────────────
├── 📄 botsv3_clean.json          # Cleaned BOTS v3 training events (~43k records)
├── 📄 botsv3_training_data.json  # Raw BOTS v3 data
│
│── ── UTILITIES ────────────────────────────────────────────────
├── 📄 utils.py                   # AverageMeter, metrics, synthetic data generator
├── 📄 dump_vocab.py              # Extract and save vocabulary from trained builder
├── 📄 example.py                 # Comprehensive usage examples
├── 📄 QUICKSTART.py              # Quick start demo script
└── 📄 requirements_dl.txt        # Deep learning dependencies
```

---

## How It Works

### Stage 1 — Data Ingestion

Raw forensic events from BOTS v3 (or live forensic scans) are loaded as JSON lists. Each event contains fields from multiple telemetry sources:

```json
{
  "event_id": "4625",
  "process_name": "powershell.exe",
  "operation": "file_write",
  "file_type": "exe",
  "registry_hive": "HKLM",
  "frequency_count": 15,
  "process_parent_id": 1234,
  "network_port": 4444,
  "file_size": 204800,
  "time_delta": 0.5,
  "is_suspicious_ip": 1,
  "is_cmd_shell": 1,
  "mitre_risk": 0.87,
  "label": 2
}
```

**Labels**: `0 = Normal`, `1 = Suspicious`, `2 = Critical`

---

### Stage 2 — Feature Engineering

`preprocessor.py` / `sequence_dataset.py` handle two feature tracks:

| Track | Features | Processing |
|-------|----------|------------|
| **Categorical** | `event_id`, `process_name`, `operation`, `file_type`, `registry_hive` | Label-encoded → Embedding lookup |
| **Numeric** | `frequency_count`, `process_parent_id`, `network_port`, `file_size`, `time_delta`, `is_suspicious_ip`, `is_cmd_shell`, `mitre_risk` | Z-score normalized floats |

For **sequence models**, `BehavioralSequenceBuilder` groups events by host into temporal windows (up to 50 events) and applies augmentation:
- Time-delta jitter (50% probability)
- Local window shuffle (40% probability, ±3 events)
- Gaussian numeric noise (50% probability, σ=0.01)

---

### Stage 3 — Model Training

Two separate training pipelines exist depending on the model type:

#### MLP Training (`trainer.py`)
- Balanced oversampling of minority class
- AdamW optimizer + gradient clipping
- Early stopping on ROC-AUC (patience=5)
- Saves `best_model.pt` + `encoder.pkl`

#### Sequence Training (`sequence_trainer.py` → `train_sequence_models.py`)
- **Focal Loss** to handle severe class imbalance (α=0.25, γ=2.0)
- Class weights computed inversely proportional to frequency
- Cosine annealing learning rate scheduler
- Early stopping on **validation loss** (patience=10, min_delta=1e-4)
- Stratified 70/15/15 train/val/test split
- Saves `<model>_botsv3_<timestamp>.pt` + `vocab.json`

---

### Stage 4 — Inference & Scoring

#### MLP Inference (`inference.py`)
```
artifact → ArtifactPreprocessor → [cat_tensor, num_tensor]
         → RiskScoringMLP.predict_proba()
         → softmax probabilities (3 classes)
         → RiskScore(score=0-100, threat_level, confidence)
```

#### LSTM Inference (`lstm_bridge.py`)

Two inference modes:

| Method | Description |
|--------|-------------|
| `score_single(event)` | Single event scored as 1-step padded sequence |
| `score_artifacts(events)` | Batch of independent events, each scored separately |
| `score_sequence(events)` | True temporal sequence — LSTM hidden state propagates across all events (kills-chain aware) |

Score mapping from class + confidence to 0–100:
```
Normal    → base=15,  delta = (confidence - 0.5) × 30
Suspicious→ base=55,  delta = (confidence - 0.5) × 30
Critical  → base=88,  delta = (confidence - 0.5) × 30

final_score = clamp(base + delta, 0, 100)
```

---

### Stage 5 — Fusion with Decision Engine

The LSTM bridge is loaded by `decision_engine.py` inside the AEGIS pipeline. The AI score is fused with the rule-based score in a **6-stage weighted fusion**:

```
Traditional Rule Score  ──┐
LSTM Sequence Score     ──┼──► Weighted Fusion ──► Final Risk Score (0-100)
MITRE ATT&CK Weight     ──┘         ↓
                                  Threat Level
                                  (LOW/MEDIUM/HIGH/CRITICAL)
```

Default weights: **75% traditional scoring + 25% AI scoring**  
(configurable via `fusion_weight` parameter)

---

## Neural Network Architectures

### RiskScoringMLP (Default — Static Events)

```
Input artifacts
    │
    ├── Categorical [5 fields] ──► Embedding Lookup (dims: 16/32/16/12/16)
    │                                      │
    └── Numeric [8 fields] ────────────────┤
                                           ▼
                              Concatenate (92 + 8 = 100 dims)
                                           │
                              Dense(100 → 128) + BatchNorm + ReLU + Dropout(0.3)
                                           │
                              Dense(128 → 64)  + BatchNorm + ReLU + Dropout(0.3)
                                           │
                              Dense(64 → 32)   + BatchNorm + ReLU + Dropout(0.3)
                                           │
                              Output(32 → 3) ──► Softmax ──► [P_Normal, P_Suspicious, P_Critical]
```

**~150K parameters | ~0.6 MB | <50ms CPU inference**

---

### LSTMRiskSequenceEncoder (Sequence-Aware — Attack Chains)

```
Event sequence [T events, T ≤ 50]
    │
    ├── Categorical [5 fields × T] ──► Per-field Embedding Layers
    │                                        │
    └── Numeric [8 fields × T] ─────────────┤
                                             ▼
                              Concatenate per timestep (92 + 8 = 100 dims)
                                             │
                              Projection Layer (100 → 64)
                                             │
                    ┌─────────────────────────────────────────┐
                    │   Bidirectional LSTM (hidden=64, L=1)   │
                    │   + Dropout(0.5)                        │
                    │   + Attention mechanism                 │
                    └─────────────────────────────────────────┘
                                             │
                              Attention-weighted pooling
                                             │
                              Dense (128 → 64) + ReLU
                                             │
                              Output (64 → 3) ──► Softmax ──► [P_Normal, P_Suspicious, P_Critical]
```

**~X parameters (compact) | use_bidirectional=True, use_attention=True | CPU-friendly**

---

### RiskAutoencoder (Anomaly Detection — Unsupervised)

Trained **only on normal traffic**. Anomalies yield high reconstruction error (MSE).

```
Input ──► Encoder (bottleneck=16) ──► Latent Space ──► Decoder ──► Reconstructed Numeric
                                                                           │
                             MSE(original_numeric, reconstructed_numeric) ──► Anomaly Score
```

---

## Data Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AEGIS XDR PIPELINE                           │
└─────────────────────────────────────────────────────────────────────┘

Phase 4/5 Forensic Pipeline
         │
         │  forensic artifacts (JSON list)
         │  {event_id, process_name, network_port, ...}
         ▼
╔════════════════════════╗
║   AI Risk Engine       ║  ◄── aegis/ai_risk_engine/
╠════════════════════════╣
║  1. Preprocessor       ║  preprocessor.py / sequence_dataset.py
║     Label encode cat.  ║
║     Z-score numeric    ║
╠════════════════════════╣
║  2. LSTMSequenceBridge ║  lstm_bridge.py
║     score_sequence()   ║  ← context-aware (kill chain)
║     score_artifacts()  ║  ← per-event baseline
╠════════════════════════╣
║  3. AI Scores Output   ║
║  {                     ║
║    ai_risk_score: 82,  ║
║    ai_class: "Critical"║
║    ai_confidence: 0.91 ║
║    ai_probabilities:   ║
║      [0.02,0.07,0.91]  ║
║  }                     ║
╚══════════╤═════════════╝
           │
           │  injected into artifact dicts
           ▼
╔════════════════════════╗
║   Decision Engine      ║  ◄── aegis/decision_engine.py
╠════════════════════════╣
║  Traditional Scoring   ║     (severity, frequency, correlation,
║  + MITRE ATT&CK        ║      context, MITRE weights)
╠════════════════════════╣
║  Score Fusion          ║
║  final = 0.75 × trad   ║
║        + 0.25 × AI     ║
╠════════════════════════╣
║  Intelligence Layer    ║  Business rules override (P100..P50)
╠════════════════════════╣
║  Playbook Engine       ║  SOAR action selection
╠════════════════════════╣
║  Decision Result       ║
║  {                     ║
║    risk_score: 88,     ║
║    threat_level:       ║
║      "CRITICAL",       ║
║    actions: {...}      ║
║  }                     ║
╚══════════╤═════════════╝
           │
           │  written to cache/fusion_report.json
           ▼
╔════════════════════════╗
║  connector_decision.py ║  Interactive analyst approval prompt
╠════════════════════════╣
║  ResponseEngine        ║  Mock/real action execution
║  AnomalyDetector       ║  Post-action anomaly check
╚════════════════════════╝
           │
           ▼
    cache/decision_engine_report.json
    (final persisted output)
```

---

## Commands Reference

> **Working directory**: `Decision-engine/` (where `aegis/` package lives)

---

### 1. Train MLP/Autoencoder Model (`trainer.py`)

```bash
# Supervised MLP — recommended for labeled data
python -m aegis.ai_risk_engine.trainer \
    --data   botsv3_clean.json \
    --output models/risk_models \
    --epochs 20 \
    --mode   supervised

# Autoencoder — for unsupervised anomaly detection
python -m aegis.ai_risk_engine.trainer \
    --data       botsv3_clean.json \
    --output     models/risk_models \
    --epochs     20 \
    --mode       autoencoder \
    --bottleneck 16
```

| Flag | Default | Description |
|------|---------|-------------|
| `--data` | *(required)* | Path to training JSON file |
| `--output` | `models/risk_models` | Directory to save model checkpoints |
| `--epochs` | `20` | Number of training epochs |
| `--batch-size` | `32` | Mini-batch size |
| `--lr` | `0.001` | Learning rate |
| `--bottleneck` | `16` | AE only — latent space dimensionality |
| `--mode` | `autoencoder` | `autoencoder` or `supervised` |

**Output files:**
```
models/risk_models/
├── best_model.pt          # Checkpoint with best ROC-AUC
├── final_model.pt         # Final epoch model
├── encoder.pkl            # Fitted FeatureEncoder (required for inference)
└── training_results.json  # Loss/AUC history
```

---

### 2. Train LSTM/GRU/Transformer Sequence Model (`train_sequence_models.py`)

```bash
# LSTM (recommended — compact, bidirectional + attention)
python train_sequence_models.py --model lstm

# Transformer (more powerful, needs GPU for speed)
python train_sequence_models.py --model transformer --device cuda --epochs 30

# GRU (faster than LSTM, slightly less accurate)
python train_sequence_models.py --model gru --batch-size 16

# Custom data file
python train_sequence_models.py --model lstm --data-file path/to/custom.json
```

| Flag | Default | Description |
|------|---------|-------------|
| `--model` | `lstm` | Architecture: `lstm`, `gru`, `transformer` |
| `--epochs` | `50` | Maximum training epochs |
| `--batch-size` | `32` | Mini-batch size |
| `--learning-rate` | `0.001` | Initial learning rate |
| `--device` | `cuda` | `cuda` or `cpu` |
| `--data-file` | `botsv3_clean.json` | JSON events file |

**Output files:**
```
checkpoints/
├── best_model_epoch<N>.pt   # Best checkpoint (lowest val_loss)
└── best_model.pt            # Stable alias → used by LSTMSequenceBridge

models/
└── lstm_botsv3_<YYYYMMDD_HHMMSS>.pt   # Timestamped final model
```

**Training metrics logged per epoch:**
- `Train Loss` / `Train F1`
- `Val Loss` / `Val F1` / `Val ROC-AUC`
- Confusion matrix + per-class classification report at end

---

### 3. Dump Vocabulary (`dump_vocab.py`)

After training the sequence model, export the vocabulary for the bridge:

```bash
python dump_vocab.py
```

**Output:**
```
models/vocab.json    # {field: {token: int_id}} — required by LSTMSequenceBridge
```

---

### 4. Run Decision Demo (`main.py`)

Runs 6 pre-built threat scenarios through the full Decision Engine pipeline:

```bash
cd Decision-engine/
python main.py
```

**Scenarios demonstrated:**
1. Single failed login (baseline — no rules fire)
2. Ransomware on Domain Controller (Rule P100 → force isolation)
3. LSASS dump on DC (Rule P98 → CRITICAL override)
4. Privilege escalation on payroll server (Rule P95 → compliance alert)
5. Brute force burst on DB server (Rules P75 + P50)
6. Ransomware on standard endpoint (comparison — no forced isolation)

---

### 5. Interactive Decision Connector (`connector_decision.py`)

Reads `cache/fusion_report.json` (written by the forensic pipeline) and presents each threat to an analyst for approval:

```bash
cd Decision-engine/
python connector_decision.py
```

**Flow:**
1. Loads `fusion_report.json`
2. Sorts threats by risk score (highest first)
3. Prompts analyst: `Approve Action [y/n]?`
4. If approved → `ResponseEngine.execute()` runs SOAR actions
5. `AnomalyDetector` runs post-action check
6. Saves final report to `cache/decision_engine_report.json`

---

## Integration with Decision Engine

### LSTMSequenceBridge API

```python
from aegis.ai_risk_engine.lstm_bridge import LSTMSequenceBridge

# Load trained model
bridge = LSTMSequenceBridge.from_checkpoint(
    model_path="models/lstm_botsv3_20260412_125556.pt",
    vocab_path="models/vocab.json",
    device="cpu",
)

# ── Option 1: Score independent events ──────────────────────────────
artifacts = [event_dict_1, event_dict_2, ...]
scored = bridge.score_artifacts(artifacts)
# Each artifact gets: ai_risk_score, ai_class, ai_confidence, ai_probabilities

# ── Option 2: Score a kill chain (context-aware) ─────────────────────
kill_chain_events = [login_evt, lateral_move_evt, privesc_evt, exfil_evt]
result = bridge.score_sequence(kill_chain_events)
# result["ai_sequence_length"] = 4
# LSTM sees full temporal trajectory → more accurate on multi-stage attacks

# ── Option 3: Score a single event ───────────────────────────────────
result = bridge.score_single(event_dict)
```

**Return format (all methods):**
```python
{
    "ai_risk_score":      82,           # int 0-100
    "ai_class":           "Critical",   # "Normal" | "Suspicious" | "Critical"
    "ai_confidence":      0.9134,       # float 0.0-1.0
    "ai_probabilities":   [0.02, 0.07, 0.91],  # [P_Normal, P_Suspicious, P_Critical]
    # score_sequence() only:
    "ai_sequence_length": 4,            # actual events processed
}
```

---

### Score Fusion Logic

Inside `decision_engine.py`, the AI score is blended with the traditional risk engine output:

```python
# Simplified fusion (actual logic in aegis/decision_engine.py)

traditional_score = risk_engine.compute(event)   # 0.0–1.0 normalized
ai_score          = lstm_bridge.score_single(event)["ai_risk_score"] / 100.0

fusion_weight_ai  = 0.25   # tunable parameter

fused_score = (1 - fusion_weight_ai) * traditional_score + fusion_weight_ai * ai_score
final_score = int(fused_score * 100)

# Intelligence Layer may further adjust final_score via business rules
```

**Boost logic** — confidence above threshold amplifies the AI contribution:
```python
if ai_confidence > 0.80:
    dynamic_weight = min(fusion_weight_ai * 1.5, 0.40)
```

---

## Input & Output Formats

### Input — Forensic Artifact (per event)

```json
{
  "event_id":         "4688",
  "process_name":     "powershell.exe",
  "operation":        "process_create",
  "file_type":        "ps1",
  "registry_hive":    "HKLM",
  "frequency_count":  23,
  "process_parent_id": 648,
  "network_port":     4444,
  "file_size":        0,
  "time_delta":       0.3,
  "is_suspicious_ip": 1,
  "is_cmd_shell":     1,
  "mitre_risk":       0.91,
  "label":            2
}
```

### Output — Scored Artifact

```json
{
  "event_id":         "4688",
  "process_name":     "powershell.exe",
  "...":              "... (all original fields) ...",

  "ai_risk_score":    85,
  "ai_class":         "Critical",
  "ai_confidence":    0.9134,
  "ai_probabilities": [0.02, 0.07, 0.91],
  "ai_sequence_length": 1
}
```

### Final Decision Output (`fusion_report.json`)

```json
{
  "decisions": [
    {
      "decision_id":   "DEC-001",
      "risk_score":    88,
      "threat_level":  "CRITICAL",
      "confidence":    0.91,
      "technique":     "T1059.001",
      "tactic":        "Execution",
      "explanation":   ["AI flagged Critical (conf=91%)", "..."],
      "actions": {
        "auto":   [{"action": "isolate_host", "label": "..."}],
        "manual": [{"action": "memory_capture", "impact": "..."}]
      },
      "intelligence": {
        "rules_fired":          ["RANSOMWARE_ON_CRITICAL_ASSET"],
        "score_delta":          20.0,
        "force_isolation":      true,
        "approval_bypass":      true,
        "threat_level_override":"CRITICAL"
      }
    }
  ]
}
```

---

## Model Files

| File | Location | Description |
|------|----------|-------------|
| `lstm_botsv3_<ts>.pt` | `models/` | Final LSTM state dict (from `train_sequence_models.py`) |
| `best_model.pt` | `checkpoints/` | Best LSTM checkpoint (lowest val_loss) |
| `vocab.json` | `models/` | Field → token mapping (required by `LSTMSequenceBridge`) |
| `best_model.pt` | `xdr_model_botsv3/` | MLP best checkpoint |
| `encoder.pkl` | `xdr_model_botsv3/` | Fitted `FeatureEncoder` (required by MLP bridge) |
| `training_results.json` | `xdr_model_botsv3/` | MLP training loss/AUC history |

---

## Configuration Reference

### `TrainConfig` (sequence training defaults)

```python
max_seq_length           = 50      # Max events per sequence window
min_seq_length           = 5       # Minimum to form a sequence
grouping_mode            = 'by_host'
batch_size               = 32
learning_rate            = 1e-3
weight_decay             = 1e-5
num_epochs               = 50
early_stopping_patience  = 10
```

### LSTM Architecture (must match at train AND inference time)

```python
lstm_hidden_size   = 64
num_lstm_layers    = 1
dropout_rate       = 0.5
use_attention      = True
use_bidirectional  = True
num_classes        = 3            # Normal / Suspicious / Critical
```

### Preset MLP Configs (`config.py`)

```python
from aegis.ai_risk_engine.config import (
    DEFAULT_LOCAL_CONFIG,   # CPU, batch=32
    DEFAULT_GPU_CONFIG,     # CUDA, batch=128
    DEFAULT_EDGE_CONFIG,    # Minimal, batch=16
)
```

---

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| `FileNotFoundError: LSTM model not found` | Wrong path to `.pt` file | Verify `model_path` points to `checkpoints/best_model.pt` or `models/lstm_botsv3_*.pt` |
| `FileNotFoundError: Vocab file not found` | `vocab.json` missing | Run `python dump_vocab.py` in the `Decision-engine/` directory |
| `RuntimeError: size mismatch` when loading state dict | Architecture mismatch between train and bridge | Ensure `_LSTM_HIDDEN`, `_LSTM_LAYERS`, `_EMBEDDING_DIMS` in `lstm_bridge.py` match `TrainConfig` |
| Low validation F1 after training | Class imbalance | Enable focal loss (`use_focal_loss=True`) and increase epochs |
| `fusion_report.json` not found | Forensic pipeline not run yet | Run `connector_fusion.py` first to generate the report |
| Import error: `aegis` module not found | Python path issue | Run from `Decision-engine/` directory or add it to `PYTHONPATH` |

---

## References

- [PyTorch Documentation](https://pytorch.org/docs/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [BOTS v3 Dataset — Splunk](https://github.com/splunk/botsv3)
- [Focal Loss — Lin et al. 2017](https://arxiv.org/abs/1708.02002)
- [AEGIS Decision Engine README](../../README.md)

---

**Module Version:** 2.0.0 (Sequence-Aware LSTM)  
**Last Updated:** April 2026  
**Maintainer:** AEGIS Development Team — Graduation Project

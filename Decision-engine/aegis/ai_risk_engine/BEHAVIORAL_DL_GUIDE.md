# AEGIS Behavioral Deep Learning XDR System
## Architecture & Implementation Guide

---

## Table of Contents
1. [System Architecture](#system-architecture)
2. [Data Pipeline Design](#data-pipeline-design)
3. [Feature Encoding Strategy](#feature-encoding-strategy)
4. [Model Architectures](#model-architectures)
5. [Training Pipeline](#training-pipeline)
6. [Real-time Inference](#real-time-inference)
7. [Hybrid Rule+DL Model](#hybrid-rule--dl-model)
8. [Implementation Examples](#implementation-examples)
9. [Production Considerations](#production-considerations)

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     AEGIS Behavioral DL Engine                      │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌──────────────┐    ┌──────────────────┐    ┌─────────────────┐   │
│  │  Raw Events  │───→│ Sequence Builder │───→│  Dataset        │   │
│  │  (Streaming) │    │ (Session Group)  │    │  (PyTorch)      │   │
│  └──────────────┘    └──────────────────┘    └─────────────────┘   │
│         ↓                    ↓                        ↓              │
│    BOTS v3 Logs      BY_HOST / BY_USER      Fixed Length Tensors   │
│    Event Store       BY_TIME / BY_PROCESS   (30-100 events)        │
│                                                                       │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  REPRESENTATION LEARNING LAYER                               │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │                                                               │   │
│  │  Embedding Layer:                                            │   │
│  │  ┌─────────────────────────────────────────────────────┐    │   │
│  │  │ event_id: Vocab(256) → Embedding(16)               │    │   │
│  │  │ process_name: Vocab(512) → Embedding(32)           │    │   │
│  │  │ command_line: Vocab(1000) → Embedding(48)          │    │   │
│  │  │ parent_process: Vocab(512) → Embedding(16)         │    │   │
│  │  └─────────────────────────────────────────────────────┘    │   │
│  │  Output: (batch, seq, embedding_dim=112)                    │   │
│  │                                                               │   │
│  │  Concat with Numeric Features:                              │   │
│  │  └─ elapsed_time, num_handles, memory_mb, ...              │   │
│  │     Result: (batch, seq, 112+8 = 120)                      │   │
│  │                                                               │   │
│  └──────────────────────────────────────────────────────────────┘   │
│         ↓                                                             │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  SEQUENCE LEARNING MODELS (Choose One)                       │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │                                                               │   │
│  │  Option A: LSTM (Best for longer sequences)                 │   │
│  │  ┌──────────────────────────────────────────────────────┐  │   │
│  │  │ Bidirectional LSTM (2 layers, hidden=128)            │  │   │
│  │  │ (batch, seq, 120) → (batch, seq, 256)               │  │   │
│  │  │                                                      │  │   │
│  │  │ Multi-Head Attention (4 heads)                      │  │   │
│  │  │ (batch, seq, 256) → (batch, seq, 256)              │  │   │
│  │  │                                                      │  │   │
│  │  │ Mean Pooling (over timesteps)                       │  │   │
│  │  │ (batch, seq, 256) → (batch, 256)                   │  │   │
│  │  └──────────────────────────────────────────────────────┘  │   │
│  │                                                               │   │
│  │  Option B: GRU (Faster, fewer parameters)                   │   │
│  │  ┌──────────────────────────────────────────────────────┐  │   │
│  │  │ Bidirectional GRU (2 layers, hidden=128)             │  │   │
│  │  │ (batch, seq, 120) → (batch, seq, 256)               │  │   │
│  │  │ Mean Pooling: (batch, 256)                          │  │   │
│  │  └──────────────────────────────────────────────────────┘  │   │
│  │                                                               │   │
│  │  Option C: Transformer (Parallelizable, interpretable)      │   │
│  │  ┌──────────────────────────────────────────────────────┐  │   │
│  │  │ Input Projection: (batch, seq, 120) → (batch, seq, 128)│  │   │
│  │  │ Positional Encoding: Add sequence position info        │  │   │
│  │  │ Transformer Stack: 4 layers, 8 heads                    │  │   │
│  │  │ (batch, seq, 128) → (batch, seq, 128)                 │  │   │
│  │  │ Mean Pooling: (batch, 128)                             │  │   │
│  │  └──────────────────────────────────────────────────────┘  │   │
│  │                                                               │   │
│  └──────────────────────────────────────────────────────────────┘   │
│         ↓                                                             │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  CLASSIFICATION HEAD                                         │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │  Linear(256 → 128) + ReLU + Dropout(0.3)                   │   │
│  │  Linear(128 → 64) + ReLU + Dropout(0.3)                    │   │
│  │  Linear(64 → 3)  [Normal, Suspicious, Critical]            │   │
│  │  Output: logits (batch, 3)                                  │   │
│  └──────────────────────────────────────────────────────────────┘   │
│         ↓                                                             │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  AUXILIARY MODELS                                            │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │  • Behavioral Autoencoder (VAE)                              │   │
│  │    - Unsupervised anomaly detection                          │   │
│  │    - Reconstruction error = anomaly score                    │   │
│  │                                                               │   │
│  │  • Rule-Based Engine                                         │   │
│  │    - MITRE ATT&CK pattern matching                           │   │
│  │    - Heuristic scoring                                       │   │
│  │                                                               │   │
│  └──────────────────────────────────────────────────────────────┘   │
│         ↓                                                             │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  OUTPUT (Risk Decision)                                      │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │  {                                                            │   │
│  │    "risk_class": 2,          # 0=Normal, 1=Suspicious, 2=Critical │   │
│  │    \"risk_score\": 87.5,      # 0-100 scale                │   │
│  │    \"confidence\": 0.92,      # Model certainty            │   │
│  │    \"attack_pattern\": \"T1087\",  # MITRE ATT&CK TTP     │   │
│  │    \"triggered_rules\": [...], # Which rules fired        │   │
│  │    \"anomaly_score\": 0.45,   # Autoencoder score        │   │
│  │    \"attack_chain\": [...]   # Event sequence indicators │   │
│  │  }                                                            │   │
│  └──────────────────────────────────────────────────────────────┘   │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Data Pipeline Design

### 1. Session Grouping Strategy

```python
# OPTION A: BY_HOST (Recommended for XDR)
# Group all events from a single machine
session_id = f\"host_{hostname}\"
events = [all_events_on_this_host]
# Use case: Detect local privilege escalation, lateral movement patterns

# OPTION B: BY_USER
# Group all events from a single user across machines
session_id = f\"user_{username}@{domain}\"
events = [all_events_by_this_user]
# Use case: Detect user compromise, credential abuse

# OPTION C: BY_TIME_WINDOW
# Group events in sliding time windows (e.g., 5-min buckets)
session_id = f\"time_window_{bucket_id}\"
events = [events_in_this_5min_window]
# Use case: Detect synchronized attacks, coordinated campaigns

# OPTION D: BY_PROCESS_TREE
# Group events in process parent/child chains  
session_id = f\"proc_tree_{host}_{parent_pid}\"
events = [events_in_this_process_tree]
# Use case: Detect code injection, process spawning chains
```

### 2. Sequence Length Selection

```
Sequence Length Analysis:

Minimum Length: 5-10 events
  • Reason: Too short → insufficient context
  • Real forensic use: Single events rarely conclusive
  
Optimal Length: 30-100 events
  • Typical attack pre-compromise phase: 30-50 events
  • Includes initial reconnaissance + exploitation
  • Memory efficient, good temporal coverage
  
Maximum Length: 100-200 events
  • Risk: Too long → dilutes attack signal with noise
  • GPU memory constraints
  • Each 100 events × 512 batch size = 51.2M tokens
  
Recommended: 50 events
  • Captures: reconnaissance → exploitation → post-compromise
  • Time window: ~5-10 minutes (depending on event frequency)
  • Backward compatibility with XDR streaming
```

### 3. Padding & Batching Strategy

```python
# Variable-Length Sequences → Fixed-Length Tensors

# Example: 50 events target length
sequences = [
    [e1, e2, ..., e23],        # 23 events → pad 27 zeros
    [e1, e2, ..., e50, e51],   # 51 events → truncate to 50
    [e1, e2, ..., e47],        # 47 events → pad 3 zeros
]

# Padding:
after_padding = [
    [e1, ..., e23, PAD, ..., PAD],     # (50,)
    [e1, ..., e50],                      # (50,)
    [e1, ..., e47, PAD, PAD, PAD],     # (50,)
]

# Masking (1 = valid, 0 = padding):
mask = [
    [1, 1, ..., 1 (23 times), 0, ..., 0 (27 times)],
    [1, 1, ..., 1 (50 times)],
    [1, 1, ..., 1 (47 times), 0, 0, 0],
]

# Batching (batch_size=32):
# Stack 32 sequences → (32, 50, feature_dim)
# Use mask in loss computation: ignore padding tokens
```

---

## Feature Encoding Strategy

### 1. Categorical Field Encoding

```python
# Step 1: Build Vocabulary (from training data)
raw_logs = [
    {'event_id': 1, 'process_name': 'svchost.exe', 'user': 'SYSTEM', ...},
    {'event_id': 4688, 'process_name': 'cmd.exe', 'user': 'Admin', ...},
    ...
]

# Step 2: Create Vocab (Value → Integer)
vocab = {
    'event_id': {
        'PAD': 0,                    # Reserved for padding
        'UNK': 1,                    # Unknown/OOV
        '1': 2,
        '4688': 3,
        '5156': 4,
        ...
        # Total: 256 unique event IDs
    },
    'process_name': {
        'PAD': 0,
        'UNK': 1,
        'svchost.exe': 2,
        'cmd.exe': 3,
        'powershell.exe': 4,
        ...
        # Total: 512 unique processes
    },
    ...
}

# Step 3: Encode Events
event = {'event_id': 1, 'process_name': 'svchost.exe', ...}
encoded = {'event_id': 2, 'process_name': 2, ...}

# Step 4: Embedding Layer
embedding = nn.Embedding(vocab_size + 1, embedding_dim)
# event_id=2 → 16-dim vector (learned during training)
# process_name=2 → 32-dim vector (learned during training)
```

### 2. Numeric Feature Encoding

```python
# Fields: elapsed_time_ms, num_file_objects, num_registry_keys, etc.
# Normalization: Z-score (mean=0, std=1)

from sklearn.preprocessing import StandardScaler

# Fit on training data
scaler = StandardScaler()
numeric_training_data = [
    [100.5, 5, 10],    # elapsed_time, num_files, num_registry
    [200.1, 3, 7],
    ...
]
scaler.fit(numeric_training_data)

# Apply to events
numeric_event = [100.5, 5, 10]
normalized = scaler.transform([numeric_event])
# Result: (mean=0, std=1) for each feature
```

### 3. Command-Line Tokenization (Optional NLP)

```python
# Raw: \"C:\\Windows\\System32\\cmd.exe /c whoami\"

# Option A: Character-level (simple)
tokens = list(\"cmd.exe /c whoami\")
# [c, m, d, ., e, x, e, ...]

# Option B: Word-level (better)
tokens = \"cmd.exe /c whoami\".split()
# [cmd.exe, /c, whoami]

# Option C: Semantic (best, but complex)
# Use pre-trained NLP model (BERT, RoBERTa)
# Extract meaningful command components
```

---

## Model Architectures

### 1. LSTM-Based Sequence Encoder

```python
from aegis.ai_risk_engine.sequence_models import LSTMRiskSequenceEncoder

# Initialize
model = LSTMRiskSequenceEncoder(
    vocab_sizes={
        'event_id': 256,
        'process_name': 512,
        'command_line': 1000,
        'parent_process_name': 256,
    },
    embedding_dims={
        'event_id': 16,
        'process_name': 32,
        'command_line': 48,
        'parent_process_name': 16,
    },
    num_numeric_features=8,
    lstm_hidden_size=128,
    num_lstm_layers=2,
    num_classes=3,
    dropout_rate=0.3,
    use_attention=True,
    use_bidirectional=True,
)

# Forward pass
categorical = {
    'event_id': batch_event_ids,          # (batch=32, seq=50)
    'process_name': batch_process_names,  # (batch=32, seq=50)
    ...
}
numeric = batch_numeric_features         # (batch=32, seq=50, 8)
mask = batch_mask                        # (batch=32, seq=50)

logits = model(categorical, numeric, mask)  # (batch=32, 3)

# Advantages:
# • Excellent for capturing temporal dependencies
# • Handles variable-length sequences naturally
# • Attention mechanism shows which events matter
# • SOTA for forensics analysis (well-studied)

# Disadvantages:
# • Sequential processing (slower than Transformer)
# • More memory intensive than GRU
```

### 2. GRU-Based Alternative

```python
from aegis.ai_risk_engine.sequence_models import GRURiskSequenceEncoder

model = GRURiskSequenceEncoder(
    vocab_sizes={...},
    embedding_dims={...},
    num_numeric_features=8,
    gru_hidden_size=128,
    num_gru_layers=2,
    num_classes=3,
    use_bidirectional=True,
)

# Advantages:
# • 20-30% fewer parameters than LSTM
# • ~15% faster training
# • Similar accuracy on most tasks
# • Better for resource-constrained SOCs

# Disadvantages:
# • Slightly less expressive than LSTM
# • May struggle with very long sequences
```

### 3. Transformer-Based Encoder

```python
from aegis.ai_risk_engine.sequence_models import TransformerRiskSequenceEncoder

model = TransformerRiskSequenceEncoder(
    vocab_sizes={...},
    embedding_dims={...},
    num_numeric_features=8,
    d_model=128,
    num_heads=8,
    num_layers=4,
    feedforward_dim=256,
    num_classes=3,
    dropout_rate=0.3,
    max_seq_length=512,
)

# Advantages:
# • Fully parallelizable (10x faster than LSTM)
# • Self-attention weights = explainability
# • Scales to longer sequences (512+ tokens)
# • Modern, well-understood architecture
# • Better GPU utilization

# Disadvantages:
# • More parameters to learn
# • Needs large training data
# • Positional encoding design matters

# Recommended for:
# • High-volume XDR environments (>10k events/sec)
# • Explainability requirements (attention heatmaps)
# • Edge deployments (GPU-accelerated)
```

---

## Training Pipeline

### 1. Loss Function Selection

```python
# Option A: Focal Loss (Best for imbalance)
# Down-weights easy examples, focuses on hard negatives
focal_loss = FocalLoss(alpha=0.25, gamma=2.0)
# Recommended: 90% of forensic datasets are imbalanced

# Option B: Weighted CrossEntropyLoss
# Manual class weights based on distribution
class_weights = torch.tensor([1.0, 5.0, 10.0])  # 1:5:10 ratio
criterion = nn.CrossEntropyLoss(weight=class_weights)

# Option C: Oversampling (pre-processing)
# Duplicate minority class examples
# SMOTE (Synthetic Minority Over-sampling)
# Not recommended: Can cause overfitting with small datasets
```

### 2. Class Imbalance Handling

```
Typical XDR Dataset Distribution:
  Normal Events:      70%  (majority)
  Suspicious Events:  20%  (minority)
  Critical Events:    10%  (rare)

Strategy 1: Focal Loss (Recommended!)
  loss(p_t) = -α(1-p_t)^γ log(p_t)
  • Automatically upweights hard examples
  • No need for manual class weights
  • Works well empirically
  
Strategy 2: Class Weights
  weights = torch.tensor([0.33, 1.67, 3.33]) / 3
  # Scale inversely to frequency
  
Strategy 3: Weighted Sampler
  from torch.utils.data import WeightedRandomSampler
  sampler = WeightedRandomSampler(
      weights=compute_sample_weights(labels),
      num_samples=len(labels),
      replacement=True,
  )
  # Balance classes in each batch
  
Strategy 4: Hybrid
  • Use focal loss: 70% of effect
  • Add class weights: fine-tuning
```

### 3. Training Configuration

```python
from aegis.ai_risk_engine.sequence_trainer import SequenceModelTrainer

trainer = SequenceModelTrainer(
    model=model,
    device='cuda',
    learning_rate=1e-3,
    weight_decay=1e-5,
    use_focal_loss=True,        # KEY: Handles imbalance
    gradient_clip=1.0,
)

# Training loop
history = trainer.train(
    train_loader=train_dataloader,
    val_loader=val_dataloader,
    num_epochs=100,
    early_stopping_patience=15,  # Stop if no improvement for 15 epochs
    checkpoint_dir='./checkpoints',
)

# What happens:
# 1. Each epoch: train on all batches with gradient updates
# 2. After each epoch: validate on hold-out set
# 3. If val F1 improves: save model checkpoint
# 4. If no improvement for 15 epochs: stop training
# 5. Restore best checkpoint for inference
```

### 4. Evaluation Metrics

```python
# Primary Metric: F1-Score (weighted)
# Harmonic mean of precision & recall
# Balanced for multi-class problems

# Additional Metrics:
# • ROC-AUC: Area under ROC curve (separability)
# • Precision: TP / (TP + FP) - false positive rate
# • Recall: TP / (TP + FN) - detection rate
# • Confusion Matrix: TP/TN/FP/FN per class

from sklearn.metrics import f1_score, roc_auc_score, confusion_matrix

y_true = [0, 1, 2, 1, 0, 2, 2]
y_pred = [0, 1, 1, 1, 0, 2, 2]

f1 = f1_score(y_true, y_pred, average='weighted')
roc_auc = roc_auc_score(y_true, y_proba, multi_class='ovr', average='weighted')
cm = confusion_matrix(y_true, y_pred)

# Confusion matrix interpretation:
#           Predicted:  Normal  Suspicious  Critical
# Actual:
#   Normal             TP        FP          FP
#   Suspicious         FN        TP          FP
#   Critical           FN        FN          TP
```

---

## Real-time Inference

### 1. Streaming Session Buffering

```python
from aegis.ai_risk_engine.sequence_inference import StreamingSessionBuffer

buffer = StreamingSessionBuffer(
    max_session_length=100,         # Flush after 100 events
    session_timeout_seconds=600,    # Close after 10 min inactivity
    grouping_key='host',            # Group by hostname
)

# Simulate streaming events
for event in event_stream:
    result = buffer.add_event(event, timestamp_unix=time.time())
    
    if result is not None:
        session_id, events = result
        # Session is ready for inference
        prediction = inference_engine.predict(events)
        send_alert(prediction)
    
    # Check for timed-out sessions
    timed_out = buffer.get_timed_out_sessions(time.time())
    for session_id, events in timed_out.items():
        # Process late-arriving events
        prediction = inference_engine.predict(events)
        send_alert(prediction)
```

### 2. Real-Time Prediction

```python
from aegis.ai_risk_engine.sequence_inference import RealTimeSequenceInference

inference = RealTimeSequenceInference(
    model=trained_model,
    vocab_sizes=sequence_builder.vocab_sizes,
    categorical_fields=['event_id', 'process_name', ...],
    numeric_fields=['elapsed_time', 'num_handles', ...],
    max_sequence_length=50,
    device='cuda',
    anomaly_detector=autoencoder_model,
)

# Predict on single sequence
events = [e1, e2, ..., e50]  # From session buffer
prediction = inference.predict(
    events,
    return_confidence=True,
    return_anomaly_score=True,
)

print(prediction)
# Output:
# {
#     'risk_class': 2,                    # Critical
#     'risk_score': 87.5,                 # 0-100 scale
#     'confidence': 0.92,                 # Model certainty
#     'top_k_probs': [[2, 0.92], [1, 0.07], [0, 0.01]],
#     'anomaly_score': 0.45,              # Autoencoder MSE
#     'num_events': 50,
#     'prediction_time_ms': 15.2,         # ~15ms on GPU
# }

# Prediction time breakdown:
# • Preprocessing: ~2ms
# • GPU inference: ~10ms  
# • Output formatting: ~3ms
# Total: ~15ms → suitable for real-time (1000 events/sec per GPU)
```

---

## Hybrid Rule + DL Model

### 1. MITRE ATT&CK Integration

```python
from aegis.ai_risk_engine.sequence_inference import HybridRiskEngine

# Pre-defined attack patterns (MITRE ATT&CK)
# T1087: Account Discovery (net user, whoami, Get-LocalUser)
# T1083: File Discovery (dir, ls, Get-ChildItem)
# T1059: Command Execution (cmd.exe, powershell, /c)
# T1566: Phishing (mailto:, .exe attachments, drives-by)
# T1189: Drive-by Download (http:, https:, .exe downloads)

hybrid_engine = HybridRiskEngine(
    sequence_inference=inference,
    rule_weight=0.3,      # 30% importance from rules
    dl_weight=0.7,        # 70% importance from DL
)

# Make hybrid prediction
events = [...]
result = hybrid_engine.predict(events)

print(result)
# Output:
# {
#     'risk_class': 2,
#     'risk_score': 78.5,              # (0.3*50 + 0.7*90)
#     'rule_score': 50,                # Rule-based: matched T1087 + T1083
#     'dl_score': 90,                  # DL model: 90/100
#     'triggered_rules': ['T1087', 'T1083'],
#     'confidence': 0.88,
#     'num_events': 50,
#     'prediction_time_ms': 22.5,
# }

# Fusion strategy:
# • If rule triggers: down-weight DL score (false positives)
# • If rule + DL agree: high confidence
# • If only DL high: autoencoder anomaly score as tiebreaker
```

---

## Implementation Examples

### Example 1: Complete Training Pipeline

```python
from aegis.ai_risk_engine.sequence_models import LSTMRiskSequenceEncoder
from aegis.ai_risk_engine.sequence_dataset import BehavioralSequenceBuilder, BehavioralSequenceDataset
from aegis.ai_risk_engine.sequence_trainer import SequenceModelTrainer
import torch
from torch.utils.data import DataLoader, random_split

# Step 1: Load raw BOTS v3 logs
raw_logs = load_botsv3_logs('path/to/botsv3_logs.json')
print(f\"Loaded {len(raw_logs)} raw events\")

# Step 2: Build sequences (with session grouping)
builder = BehavioralSequenceBuilder(
    categorical_fields=['event_id', 'process_name', 'user', 'parent_process'],
    numeric_fields=['elapsed_time_ms', 'num_handles', 'memory_mb'],
    max_sequence_length=50,
    min_sequence_length=5,
    grouping_mode='by_host',
)

sequences = builder.build_sequences(raw_logs)
print(f\"Built {len(sequences)} behavioral sequences\")

# Step 3: Create PyTorch dataset
dataset = BehavioralSequenceDataset(
    sequences,
    max_sequence_length=50,
    device='cuda',
)

# Step 4: Split into train/val/test
train_size = int(0.7 * len(dataset))
val_size = int(0.15 * len(dataset))
test_size = len(dataset) - train_size - val_size

train_dataset, val_dataset, test_dataset = random_split(
    dataset,
    [train_size, val_size, test_size],
)

# Step 5: Create DataLoaders
train_loader = DataLoader(
    train_dataset,
    batch_size=32,
    shuffle=True,
    collate_fn=collate_sequences,
)
val_loader = DataLoader(
    val_dataset,
    batch_size=32,
    shuffle=False,
    collate_fn=collate_sequences,
)

# Step 6: Initialize model
model = LSTMRiskSequenceEncoder(
    vocab_sizes=builder.vocab_sizes,
    embedding_dims={
        'event_id': 16,
        'process_name': 32,
        'user': 16,
        'parent_process': 16,
    },
    num_numeric_features=3,
    lstm_hidden_size=128,
    num_lstm_layers=2,
    num_classes=3,
    use_attention=True,
)

# Step 7: Training
trainer = SequenceModelTrainer(
    model=model,
    device='cuda',
    learning_rate=1e-3,
    use_focal_loss=True,
)

history = trainer.train(
    train_loader=train_loader,
    val_loader=val_loader,
    num_epochs=100,
    early_stopping_patience=15,
    checkpoint_dir='./checkpoints',
)

print(\"Training complete!\")
print(f\"Best Epoch: {history['best_epoch']}, Best F1: {history['best_val_f1']:.4f}\")

# Step 8: Save model
torch.save(model.state_dict(), './models/lstm_risk_detection.pt')
print(\"Model saved!\")
```

### Example 2: Real-Time Inference

```python
from aegis.ai_risk_engine.sequence_inference import RealTimeSequenceInference, StreamingSessionBuffer
from aegis.ai_risk_engine.sequence_models import LSTMRiskSequenceEncoder
import torch

# Load trained model
model = LSTMRiskSequenceEncoder(...)
model.load_state_dict(torch.load('./models/lstm_risk_detection.pt'))

# Initialize inference engine
inference = RealTimeSequenceInference(
    model=model,
    vocab_sizes={...},
    categorical_fields=['event_id', 'process_name', ...],
    numeric_fields=['elapsed_time_ms', ...],
    max_sequence_length=50,
    device='cuda',
)

# Initialize session buffer
buffer = StreamingSessionBuffer(
    max_session_length=50,
    session_timeout_seconds=300,
    grouping_key='host',
)

# Process streaming events
def handle_event(event, timestamp):
    # Add to buffer
    result = buffer.add_event(event, timestamp_unix=timestamp)
    
    if result is not None:
        session_id, events = result
        
        # Make prediction
        pred = inference.predict(events)
        
        # Send alert if critical
        if pred['risk_class'] >= 1:  # Suspicious or Critical
            send_security_alert({
                'host': session_id,
                'risk_score': pred['risk_score'],
                'num_events': pred['num_events'],
                'confidence': pred['confidence'],
            })

# Simulate event stream
for raw_event in event_stream:
    handle_event(raw_event, timestamp=time.time())
```

---

## Production Considerations

### 1. Model Deployment

```
Deployment Options:

Option A: GPU Server (Recommended for high-volume)
  • Single V100 GPU: ~500-1000 events/sec inference
  • Suitable for: Central SOC, cloud deployments
  
Option B: CPU-only (Resource-constrained)
  • Modern CPU (Xeon): ~50-100 events/sec inference
  • Trade-off: Latency vs. cost
  • Use: Edge devices, small SOCs
  
Option C: Edge TPU / Mobile GPU
  • Quantized model: ~1000+ events/sec
  • Trade-off: Accuracy loss (5-10%)
  • Use: On-host deployment, response time critical
```

### 2. Model Monitoring

```python
# Monitor drift in runtime
import numpy as np

predictions_window = []  # Last 1000 predictions

for pred in predictions_stream:
    predictions_window.append(pred['risk_score'])
    
    # Check if distribution has shifted
    if len(predictions_window) == 1000:
        baseline_mean = 35.5  # Mean from training
        current_mean = np.mean(predictions_window)
        
        if abs(current_mean - baseline_mean) > 10:
            alert_model_drift()  # Retrain needed
        
        predictions_window = []
```

### 3. Security Considerations

```
• Adversarial Attacks: Craft events to fool model
  Mitigation: Certified defenses, randomized smoothing
  
• Data Poisoning: Attackers inject malicious training data
  Mitigation: Data validation, anomaly detection on logs
  
• Model Stealing: Competitor extracts model via queries
  Mitigation: Rate limiting, prediction obfuscation
  
• Privacy: Risk of re-identifying individuals from predictions
  Mitigation: Differential privacy, aggregation
```

### 4. Inference Optimization

```
Quantization (32-bit → 8-bit):
  • Model size: 400MB → 100MB
  • Speed: +3-5x faster
  • Accuracy loss: ~2-3%
  
Pruning (remove unimportant weights):
  • Model size: 400MB → 200MB
  • Speed: +2x faster
  • Accuracy loss: ~1-2%
  
Knowledge Distillation (teacher → student):
  • Student model: 50MB, 10x faster
  • Accuracy: 90% of teacher
  • Use: Edge deployments
  
Batching:
  • Single inference: 15ms
  • Batch of 32: 0.5ms per sample
  • Key for high-volume XDR
```

### 5. Continuous Learning

```python
# Periodic retraining with new ground truth

def retrain_model(new_labeled_events, retrain_frequency_days=7):
    \"\"\"
    Incrementally retrain model on new events.
    Preserves old knowledge (transfer learning).
    \"\"\"
    # Load model trained on old data
    model = load_best_model('./models/lstm_risk_detection.pt')
    
    # Add new events to training set
    new_sequences = builder.build_sequences(new_labeled_events)
    
    # Train for fewer epochs (warm-start)
    new_history = trainer.train(
        train_loader=DataLoader(new_sequences),
        val_loader=existing_val_loader,
        num_epochs=10,  # Fewer than initial training
        early_stopping_patience=5,
    )
    
    # Save updated model
    torch.save(model.state_dict(), './models/lstm_risk_detection_v2.pt')
```


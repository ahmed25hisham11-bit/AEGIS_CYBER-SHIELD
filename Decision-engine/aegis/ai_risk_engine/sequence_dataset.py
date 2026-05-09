"""
sequence_dataset.py — Behavioral Sequence Dataset Pipeline
===========================================================
Converts raw forensic logs into behavioral sequences for deep learning.

Key Concepts:
  • Session: Group of events for a single host/user/process tree
  • Sequence: Ordered events within a session (e.g., last 50 events)
  • Padding: Fill short sequences to fixed length
  • Event Tokenization: Map categorical fields to integers

Design for XDR:
  • By-host sessions (all events on one machine = one session)
  • By-user sessions (all events by one user across machines)
  • Time-windowed sessions (events in sliding window)
"""

from __future__ import annotations

import logging
import numpy as np
import torch
from torch.utils.data import Dataset
from typing import Any, Dict, List, Optional, Tuple
from collections import defaultdict, Counter
from dataclasses import dataclass
from pathlib import Path
import json

logger = logging.getLogger("aegis.ai_risk_engine.sequence_dataset")


# ═══════════════════════════════════════════════════════════════════════════════
# ★ DATA AUGMENTATION
# ═══════════════════════════════════════════════════════════════════════════════

class SequenceAugmentor:
    """
    Data Augmentation for forensic log sequences.

    Why this matters for AEGIS:
      Logs repeat patterns with slight timing offsets, different PIDs, and
      minor numeric variance.  Augmenting teaches the model to be invariant
      to these low-signal changes and dramatically reduces overfitting.

    Techniques:
      1. Timestamp Jitter    — Perturb time_delta by ±10 % (Gaussian).
      2. Sequence Shuffle    — Shuffle events within a small sliding window
                               (±2 steps) to avoid strict order memorization.
      3. Numeric Noise       — Inject low-amplitude Gaussian noise on all
                               numeric fields (σ = 0.01 × feature_std).
    """

    def __init__(
        self,
        jitter_prob:  float = 0.5,   # probability to apply jitter to a sequence
        shuffle_prob: float = 0.4,   # probability to apply window shuffle
        noise_prob:   float = 0.5,   # probability to apply numeric noise
        noise_std:    float = 0.01,  # std-dev scale for numeric noise
        shuffle_window: int = 3,     # half-window size for local shuffle
    ):
        self.jitter_prob    = jitter_prob
        self.shuffle_prob   = shuffle_prob
        self.noise_prob     = noise_prob
        self.noise_std      = noise_std
        self.shuffle_window = shuffle_window

    def augment(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Return an augmented *copy* of the event list.
        The original is never mutated.
        """
        import copy, random
        events = copy.deepcopy(events)

        # 1. Timestamp / time_delta jitter
        if random.random() < self.jitter_prob:
            for ev in events:
                if "time_delta" in ev:
                    orig = float(ev["time_delta"])
                    ev["time_delta"] = max(0.0, orig * (1.0 + random.gauss(0, 0.10)))

        # 2. Local window shuffle (preserves overall temporal order)
        if random.random() < self.shuffle_prob and len(events) > self.shuffle_window:
            w = self.shuffle_window
            start = random.randint(0, len(events) - w - 1)
            window = events[start: start + w]
            random.shuffle(window)
            events[start: start + w] = window

        # 3. Numeric Gaussian noise
        if random.random() < self.noise_prob:
            numeric_keys = [
                "frequency_count", "network_port", "file_size",
                "time_delta", "mitre_risk",
            ]
            for ev in events:
                for key in numeric_keys:
                    if key in ev:
                        val = float(ev[key])
                        ev[key] = val + random.gauss(0, self.noise_std * (abs(val) + 1e-6))

        return events



@dataclass
class BehavioralSequence:
    """Represents a single behavioral sequence for training."""
    
    session_id: str
    categorical_features: Dict[str, np.ndarray]  # {field: [seq_length]}
    numeric_features: np.ndarray  # [seq_length, num_numeric]
    label: int  # Risk class: 0=Normal, 1=Suspicious, 2=Critical
    sequence_length: int
    metadata: Dict[str, Any]  # host, user, time_range, etc.


class BehavioralSequenceBuilder:
    """
    Converts raw log events into behavioral sequences.
    
    Grouping strategies:
      • BY_HOST: All events on same host
      • BY_USER: All events by same user
      • BY_TIME_WINDOW: Events in fixed time window
      • BY_PROCESS_TREE: Events in process parent/child chain
    """
    
    GROUPING_MODE_BY_HOST = "by_host"
    GROUPING_MODE_BY_USER = "by_user"
    GROUPING_MODE_BY_TIME = "by_time"
    GROUPING_MODE_BY_PROCESS = "by_process"
    
    def __init__(
        self,
        categorical_fields: List[str],
        numeric_fields: List[str],
        max_sequence_length: int = 100,
        min_sequence_length: int = 5,
        grouping_mode: str = "by_host",
        time_window_seconds: int = 300,
        augmentor: Optional["SequenceAugmentor"] = None,
    ):
        """
        Args:
            categorical_fields: Fields to embed (e.g., ['event_id', 'process_name'])
            numeric_fields: Numeric features (e.g., ['elapsed_time', 'num_handles'])
            max_sequence_length: Truncate sequences to this length
            min_sequence_length: Discard sequences shorter than this
            grouping_mode: How to group events into sessions
            time_window_seconds: Window size for time-based grouping
            augmentor: Optional SequenceAugmentor for data augmentation (training only).
        """
        self.categorical_fields = categorical_fields
        self.numeric_fields = numeric_fields
        self.max_sequence_length = max_sequence_length
        self.min_sequence_length = min_sequence_length
        self.grouping_mode = grouping_mode
        self.time_window_seconds = time_window_seconds
        self.augmentor = augmentor
        
        # Vocabulary for each categorical field
        self.vocab: Dict[str, Dict[str, int]] = {
            field: {} for field in categorical_fields
        }
        self.vocab_inv: Dict[str, Dict[int, str]] = {
            field: {} for field in categorical_fields
        }
        
        logger.info(
            f"BehavioralSequenceBuilder: max_len={max_sequence_length}, "
            f"min_len={min_sequence_length}, mode={grouping_mode}"
        )
    
    @property
    def vocab_sizes(self) -> Dict[str, int]:
        """Return the size of vocabulary for each categorical field."""
        return {field: len(v) for field, v in self.vocab.items()}
    
    def fit_vocabulary(self, raw_logs: List[Dict[str, Any]]) -> None:
        """
        Build vocabulary from raw logs.
        
        Args:
            raw_logs: List of log event dictionaries
        """
        logger.info("Fitting vocabulary from raw logs...")
        
        # Count unique values per categorical field
        for field in self.categorical_fields:
            counter: Counter = Counter()
            
            for log in raw_logs:
                value = str(log.get(field, "UNKNOWN"))
                counter[value] += 1
            
            # Create vocab: value → integer (0 reserved for padding/unknown)
            vocab_list = [v for v, _ in counter.most_common()]
            self.vocab[field] = {"PAD": 0, "UNK": 1}
            
            for idx, value in enumerate(vocab_list, start=2):
                self.vocab[field][value] = idx
            
            self.vocab_inv[field] = {v: k for k, v in self.vocab[field].items()}
            
            logger.info(f"  {field}: {len(self.vocab[field])} unique values")
    
    def encode_categorical(self, field: str, value: Any) -> int:
        """Encode categorical value to integer."""
        value_str = str(value)
        return self.vocab[field].get(value_str, self.vocab[field]["UNK"])
    
    def group_logs_into_sessions(
        self,
        raw_logs: List[Dict[str, Any]],
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Group raw logs into behavioral sessions based on grouping_mode.
        
        Args:
            raw_logs: Sorted list of log events (must be sorted by timestamp)
        
        Returns:
            {session_id: [ordered_events]}
        """
        sessions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        
        if self.grouping_mode == self.GROUPING_MODE_BY_HOST:
            for log in raw_logs:
                host = log.get("host", "UNKNOWN")
                sessions[f"host_{host}"].append(log)
        
        elif self.grouping_mode == self.GROUPING_MODE_BY_USER:
            for log in raw_logs:
                user = log.get("user", "UNKNOWN")
                host = log.get("host", "")
                sessions[f"user_{user}@{host}"].append(log)
        
        elif self.grouping_mode == self.GROUPING_MODE_BY_TIME:
            # Sliding window grouping (every 300 seconds = new session)
            current_session_id = 0
            last_time = None
            
            for log in raw_logs:
                timestamp = log.get("timestamp", 0)
                
                if last_time is None or (timestamp - last_time) > self.time_window_seconds:
                    current_session_id += 1
                    last_time = timestamp
                
                sessions[f"time_window_{current_session_id}"].append(log)
        
        elif self.grouping_mode == self.GROUPING_MODE_BY_PROCESS:
            # Group by process tree (parent/child relationships)
            for log in raw_logs:
                parent_pid = log.get("parent_process_id", "0")
                process_name = log.get("process_name", "UNKNOWN")
                host = log.get("host", "")
                sessions[f"proc_{host}_{process_name}_{parent_pid}"].append(log)
        
        logger.info(f"Grouped logs into {len(sessions)} sessions (mode={self.grouping_mode})")
        return sessions
    
    def build_sequences(
        self,
        raw_logs: List[Dict[str, Any]],
        labels: Optional[List[int]] = None,
    ) -> List[BehavioralSequence]:
        """
        Convert raw logs to behavioral sequences.
        
        Args:
            raw_logs: List of log events (should be chronologically sorted)
            labels: Optional label (risk class) for whole dataset
        
        Returns:
            List of BehavioralSequence objects
        """
        if not self.vocab[self.categorical_fields[0]]:
            self.fit_vocabulary(raw_logs)
        
        sessions = self.group_logs_into_sessions(raw_logs)
        sequences: List[BehavioralSequence] = []
        
        for session_id, raw_events in sessions.items():
            if len(raw_events) < self.min_sequence_length:
                logger.debug(f"Skipping session {session_id} (too short: {len(raw_events)})")
                continue
            
            # Split long sessions into chunks of max_sequence_length rather than discarding
            chunks = [raw_events[i:i + self.max_sequence_length] 
                      for i in range(0, len(raw_events), self.max_sequence_length)
                      if len(raw_events[i:i + self.max_sequence_length]) >= self.min_sequence_length]
            
            for chunk_idx, events in enumerate(chunks):
                chunk_session_id = f"{session_id}_part{chunk_idx}" if len(chunks) > 1 else session_id

                # Apply data augmentation (training only — not when external labels supplied)
                if self.augmentor is not None and labels is None:
                    events = self.augmentor.augment(events)
                
                # Encode categorical features
                categorical_encoded: Dict[str, List[int]] = {
                    field: [] for field in self.categorical_fields
                }
                
                numeric_list: List[List[float]] = []
                
                for event in events:
                    # Categorical encoding
                    for field in self.categorical_fields:
                        encoded_value = self.encode_categorical(field, event.get(field))
                        categorical_encoded[field].append(encoded_value)
                    
                    # Numeric features
                    numeric_row = [
                        float(event.get(field, 0.0)) for field in self.numeric_fields
                    ]
                    numeric_list.append(numeric_row)
                
                # Convert to numpy arrays
                categorical_arrays = {
                    field: np.array(values, dtype=np.int64)
                    for field, values in categorical_encoded.items()
                }
                
                numeric_array = np.array(numeric_list, dtype=np.float32)
                
                # Determine sequence-level label (weighted scoring — no feature leakage shortcuts)
                if labels is not None:
                    label = labels[0]
                else:
                    n = len(events)
                    if n == 0:
                        label = 0
                    else:
                        # ── Method 1: Weighted mitre_risk score (primary signal) ──────────
                        # Uses average risk across the sequence — realistic & noisy
                        risk_scores = [float(e.get("mitre_risk", 0.0)) for e in events]
                        avg_risk = sum(risk_scores) / n

                        # ── Method 2: Attack event ratio (secondary signal) ──────────────
                        # Count events already labeled by rebuild_dataset (0/1/2)
                        event_labels = [int(e.get("label", 0)) for e in events
                                        if int(e.get("label", -1)) >= 0]
                        if event_labels:
                            attack_ratio     = sum(1 for l in event_labels if l == 2) / len(event_labels)
                            suspicious_ratio = sum(1 for l in event_labels if l == 1) / len(event_labels)
                        else:
                            attack_ratio = suspicious_ratio = 0.0

                        # ── Combined multi-threshold decision ────────────────────────────
                        # Attack: avg_risk > 0.7  OR  >= 60% events are Critical
                        # Suspicious: avg_risk > 0.3  OR  >= 20% events are Critical/Suspicious
                        # Normal: everything else
                        if avg_risk > 0.7 or attack_ratio >= 0.6:
                            label = 2  # Critical / Attack
                        elif avg_risk > 0.3 or (attack_ratio + suspicious_ratio) >= 0.2:
                            label = 1  # Suspicious
                        else:
                            label = 0  # Normal

                
                # Create sequence
                sequence = BehavioralSequence(
                    session_id=chunk_session_id,
                    categorical_features=categorical_arrays,
                    numeric_features=numeric_array,
                    label=label,
                    sequence_length=len(events),
                    metadata={
                        "host": events[0].get("host", ""),
                        "user": events[0].get("user", ""),
                        "start_time": events[0].get("timestamp", 0),
                        "end_time": events[-1].get("timestamp", 0),
                        "num_events": len(events),
                    },
                )
                
                sequences.append(sequence)
        
        logger.info(f"Built {len(sequences)} sequences from {len(sessions)} sessions")
        return sequences


class BehavioralSequenceDataset(Dataset):
    """
    PyTorch Dataset for behavioral sequences with padding and batching.
    
    Handles:
      • Variable-length sequences
      • Padding to fixed length
      • Masking for loss computation
    """
    
    def __init__(
        self,
        sequences: List[BehavioralSequence],
        max_sequence_length: int = 100,
        device: str = "cpu",
    ):
        """
        Args:
            sequences: List of BehavioralSequence objects
            max_sequence_length: Pad/truncate to this length
            device: Device to place tensors on ('cpu' or 'cuda')
        """
        self.sequences = sequences
        self.max_sequence_length = max_sequence_length
        self.device = device
    
    def __len__(self) -> int:
        return len(self.sequences)
    
    def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
        """
        Returns a single sequence as tensors.
        
        Returns:
            {
                'categorical': {field: tensor},
                'numeric': tensor,
                'label': tensor,
                'mask': tensor,
                'metadata': dict,
            }
        """
        seq = self.sequences[idx]
        
        # Pad categorical features
        categorical_padded = {}
        for field, arr in seq.categorical_features.items():
            padded = np.zeros(self.max_sequence_length, dtype=np.int64)
            seq_len = min(len(arr), self.max_sequence_length)
            padded[:seq_len] = arr[:seq_len]
            categorical_padded[field] = torch.from_numpy(padded).to(self.device)
        
        # Pad numeric features
        numeric_padded = np.zeros(
            (self.max_sequence_length, seq.numeric_features.shape[1]),
            dtype=np.float32
        )
        seq_len = min(seq.numeric_features.shape[0], self.max_sequence_length)
        numeric_padded[:seq_len] = seq.numeric_features[:seq_len]
        numeric_tensor = torch.from_numpy(numeric_padded).to(self.device)
        
        # Create mask (1 for valid, 0 for padding)
        mask = np.zeros(self.max_sequence_length, dtype=np.float32)
        mask[:seq_len] = 1.0
        mask_tensor = torch.from_numpy(mask).to(self.device)
        
        # Label
        label_tensor = torch.tensor(seq.label, dtype=torch.long).to(self.device)
        
        return {
            'categorical': categorical_padded,
            'numeric': numeric_tensor,
            'label': label_tensor,
            'mask': mask_tensor,
            'metadata': seq.metadata,
        }


def collate_sequences(
    batch: List[Dict[str, Any]],
) -> Dict[str, torch.Tensor]:
    """
    Custom collate function for DataLoader.
    Stacks padded sequences into batches.
    """
    # Stack categorical features
    categorical_keys = batch[0]['categorical'].keys()
    categorical_batch = {}
    
    for key in categorical_keys:
        stacked = torch.stack([item['categorical'][key] for item in batch])
        categorical_batch[key] = stacked
    
    # Stack numeric features
    numeric_batch = torch.stack([item['numeric'] for item in batch])
    
    # Stack labels
    label_batch = torch.stack([item['label'] for item in batch])
    
    # Stack masks
    mask_batch = torch.stack([item['mask'] for item in batch])
    
    # Collect metadata
    metadata_batch = [item['metadata'] for item in batch]
    
    return {
        'categorical': categorical_batch,
        'numeric': numeric_batch,
        'label': label_batch,
        'mask': mask_batch,
        'metadata': metadata_batch,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Example Usage
# ═══════════════════════════════════════════════════════════════════════════════

def example_dataset_creation():
    """Example: Creating behavioral sequences from BOTS v3 logs."""
    
    # 1. Define categorical and numeric fields
    categorical_fields = ['event_id', 'process_name', 'parent_process_name', 'user']
    numeric_fields = ['elapsed_time', 'num_handles', 'memory_mb']
    
    # 2. Create builder
    builder = BehavioralSequenceBuilder(
        categorical_fields=categorical_fields,
        numeric_fields=numeric_fields,
        max_sequence_length=100,
        min_sequence_length=5,
        grouping_mode="by_host",  # Group by hostname
    )
    
    # 3. Load raw logs from BOTS v3 dataset
    # raw_logs = load_botsv3_logs("path/to/logs.json")
    
    # 4. Build sequences
    # sequences = builder.build_sequences(raw_logs)
    
    # 5. Create PyTorch dataset
    # dataset = BehavioralSequenceDataset(sequences, max_sequence_length=100)
    
    # 6. Create DataLoader
    # from torch.utils.data import DataLoader
    # dataloader = DataLoader(
    #     dataset,
    #     batch_size=32,
    #     shuffle=True,
    #     collate_fn=collate_sequences,
    # )
    
    logger.info("Example workflow documented in docstring")

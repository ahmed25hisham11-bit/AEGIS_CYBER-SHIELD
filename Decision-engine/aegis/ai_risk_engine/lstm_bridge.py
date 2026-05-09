"""
lstm_bridge.py — AEGIS LSTM Sequence Model Bridge
==================================================
Properly loads the trained LSTMRiskSequenceEncoder checkpoint
(saved as a raw state_dict by train_sequence_models.py) and
exposes scoring interfaces expected by decision_engine.py.

Public API:
  score_artifacts(events)  — Score a list of individual events (single-step each).
  score_sequence(events)   — Score a TRUE temporal sequence of up to MAX_SEQ_LEN
                              events as a single unified inference call.  This is
                              the Context-Aware mode used by the Correlation Engine.
  score_single(artifact)   — Score one event dict.

All methods return the canonical AI result dict:
    {
        "ai_risk_score":      int   (0–100),
        "ai_class":           str   ("Normal" | "Suspicious" | "Critical"),
        "ai_confidence":      float (0–1),
        "ai_probabilities":   [float, float, float],
        "ai_sequence_length": int   (number of real events encoded, not padding),  # score_sequence only
    }
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import torch

logger = logging.getLogger("aegis.ai_risk_engine.lstm_bridge")

# ── Constants that must match train_sequence_models.py ──────────────────────
_CATEGORICAL_FIELDS = ["event_id", "process_name", "operation", "file_type", "registry_hive"]
_NUMERIC_FIELDS = [
    "frequency_count", "process_parent_id", "network_port", "file_size",
    "time_delta", "is_suspicious_ip", "is_cmd_shell", "mitre_risk",
]
_EMBEDDING_DIMS = {
    "event_id": 16,
    "process_name": 32,
    "operation": 16,
    "file_type": 12,
    "registry_hive": 16,
}
_LSTM_HIDDEN = 64    # compact model: hidden=64, layers=1, dropout=0.5
_LSTM_LAYERS = 1
_MAX_SEQ_LEN = 50
_NUM_CLASSES  = 3
_CLASS_NAMES  = ["Normal", "Suspicious", "Critical"]

# Risk score bands per class (maps class → base score range centre)
_CLASS_SCORE_CENTER = {0: 15, 1: 55, 2: 88}


class LSTMSequenceBridge:
    """
    Wraps a trained LSTMRiskSequenceEncoder for single-event scoring
    inside the AEGIS 6-stage fusion pipeline.

    Usage:
        bridge = LSTMSequenceBridge.from_checkpoint(
            model_path="models/lstm_botsv3_20260412_125556.pt",
            vocab_path="models/vocab.json",
        )
        results = bridge.score_artifacts([event_dict])
        # results[0]["ai_risk_score"]  → int 0-100
        # results[0]["ai_class"]       → "Normal" | "Suspicious" | "Critical"
    """

    def __init__(
        self,
        model: torch.nn.Module,
        vocab: Dict[str, Dict[str, int]],
        device: str = "cpu",
    ):
        self.model  = model.to(device)
        self.model.eval()
        self.vocab  = vocab
        self.device = device
        logger.info("LSTMSequenceBridge ready on device=%s", device)

    # ── Factory ──────────────────────────────────────────────────────────────

    @classmethod
    def from_checkpoint(
        cls,
        model_path: str | Path,
        vocab_path: str | Path,
        device: str = "cpu",
    ) -> "LSTMSequenceBridge":
        """
        Load from a raw state_dict .pt file + vocab.json.

        Args:
            model_path: Path to <name>.pt saved by train_sequence_models.py
            vocab_path: Path to models/vocab.json saved by dump_vocab.py
            device:     'cpu' or 'cuda'
        """
        from aegis.ai_risk_engine.sequence_models import LSTMRiskSequenceEncoder

        model_path = Path(model_path)
        vocab_path = Path(vocab_path)

        if not model_path.exists():
            raise FileNotFoundError(f"LSTM model not found: {model_path}")
        if not vocab_path.exists():
            raise FileNotFoundError(f"Vocab file not found: {vocab_path}")

        # Load vocabulary
        with open(vocab_path, "r", encoding="utf-8") as fh:
            vocab: Dict[str, Dict[str, int]] = json.load(fh)

        # Build vocab_sizes from vocab (total unique tokens including PAD and UNK)
        vocab_sizes = {
            field: len(token_map)
            for field, token_map in vocab.items()
            if field in _CATEGORICAL_FIELDS
        }

        # Instantiate model with exact same config used during training
        model = LSTMRiskSequenceEncoder(
            vocab_sizes=vocab_sizes,
            embedding_dims=_EMBEDDING_DIMS,
            num_numeric_features=len(_NUMERIC_FIELDS),
            lstm_hidden_size=_LSTM_HIDDEN,
            num_lstm_layers=_LSTM_LAYERS,
            num_classes=_NUM_CLASSES,
            dropout_rate=0.5,        # must match train_sequence_models.py
            use_attention=True,
            use_bidirectional=True,
        )

        # Load raw state dict
        state_dict = torch.load(model_path, map_location=device, weights_only=True)
        model.load_state_dict(state_dict)

        logger.info(
            "Loaded LSTM checkpoint: %s  (vocab_sizes=%s)",
            model_path.name,
            {k: v for k, v in vocab_sizes.items()},
        )
        return cls(model=model, vocab=vocab, device=device)

    # ── Public API ───────────────────────────────────────────────────────────

    def score_artifacts(
        self,
        artifacts: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Score a list of event dicts.

        Each event is treated as a single-timestep sequence (padded to
        _MAX_SEQ_LEN).  This is intentionally lightweight — the model was
        trained on host sequences, so scoring a single event gives a
        per-event behavioral prior.

        Returns the input list with AI scoring fields injected.
        """
        results = []
        for artifact in artifacts:
            scored = self._score_single(artifact)
            merged = dict(artifact)
            merged.update(scored)
            results.append(merged)
        return results

    def score_single(self, artifact: Dict[str, Any]) -> Dict[str, Any]:
        """Score one event dict."""
        return self._score_single(artifact)

    @torch.no_grad()
    def score_sequence(
        self,
        events: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Context-Aware Sequence Scoring.

        Accepts a TRUE temporal sequence of multiple event dicts (e.g., an
        entire attack session / kill chain) and runs a *single* LSTM inference
        pass over all of them.  This is fundamentally different from
        score_artifacts(), which wraps each event independently into a
        single-step padded tensor.

        The LSTM's hidden state naturally propagates through all timesteps,
        so the final prediction captures the full behavioural trajectory:
            login → failed_login → privilege_escalation → disable_logs
        …instead of just the last isolated event.

        Args:
            events: Ordered list of event dicts (oldest → newest).
                    Truncated to _MAX_SEQ_LEN if longer.

        Returns:
            AI scoring dict with an additional 'ai_sequence_length' key.
        """
        if not events:
            return {
                "ai_risk_score":      0,
                "ai_class":           "Normal",
                "ai_confidence":      0.0,
                "ai_probabilities":   [1.0, 0.0, 0.0],
                "ai_sequence_length": 0,
            }

        # Truncate to model's maximum sequence length (oldest events dropped)
        seq = events[-_MAX_SEQ_LEN:]
        real_len = len(seq)

        cat_tensors, num_tensor, mask_tensor = self._event_to_tensors(seq)

        logits = self.model(cat_tensors, num_tensor, mask_tensor)   # (1, 3)
        probs  = torch.softmax(logits, dim=1).cpu().numpy()[0]      # (3,)

        risk_class  = int(np.argmax(probs))
        confidence  = float(probs[risk_class])
        class_label = _CLASS_NAMES[risk_class]

        base  = _CLASS_SCORE_CENTER[risk_class]
        delta = int((confidence - 0.5) * 30)
        ai_score = max(0, min(100, base + delta))

        logger.debug(
            "score_sequence: seq_len=%d  class=%s  conf=%.3f  score=%d",
            real_len, class_label, confidence, ai_score,
        )

        return {
            "ai_risk_score":      ai_score,
            "ai_class":           class_label,
            "ai_confidence":      round(confidence, 4),
            "ai_probabilities":   [round(float(p), 4) for p in probs],
            "ai_sequence_length": real_len,
        }

    # ── Internal ─────────────────────────────────────────────────────────────

    @torch.no_grad()
    def _score_single(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run LSTM inference on a single event (padded sequence of length 1).
        Returns the AI scoring dict.
        """
        cat_tensors, num_tensor, mask_tensor = self._event_to_tensors([event])

        logits = self.model(cat_tensors, num_tensor, mask_tensor)   # (1, 3)
        probs  = torch.softmax(logits, dim=1).cpu().numpy()[0]      # (3,)

        risk_class  = int(np.argmax(probs))
        confidence  = float(probs[risk_class])
        class_label = _CLASS_NAMES[risk_class]

        # Map class + confidence to 0-100 score
        base  = _CLASS_SCORE_CENTER[risk_class]
        # nudge by ±15 within the class band based on confidence deviation from 0.5
        delta = int((confidence - 0.5) * 30)
        ai_score = max(0, min(100, base + delta))

        return {
            "ai_risk_score":    ai_score,
            "ai_class":         class_label,
            "ai_confidence":    round(confidence, 4),
            "ai_probabilities": [round(float(p), 4) for p in probs],
        }

    def _event_to_tensors(
        self,
        events: List[Dict[str, Any]],
    ):
        """
        Convert a list of event dicts to the padded tensors expected by
        LSTMRiskSequenceEncoder.forward().

        Returns:
            cat_tensors  : Dict[str, Tensor]  shape (1, MAX_SEQ_LEN)
            num_tensor   : Tensor             shape (1, MAX_SEQ_LEN, num_numeric)
            mask_tensor  : Tensor             shape (1, MAX_SEQ_LEN)
        """
        n_events  = len(events)
        seq_len   = _MAX_SEQ_LEN

        # --- Categorical -------------------------------------------------------
        cat_arrays: Dict[str, list] = {f: [] for f in _CATEGORICAL_FIELDS}
        for ev in events:
            for field in _CATEGORICAL_FIELDS:
                raw   = str(ev.get(field, "unknown"))
                token = self.vocab.get(field, {}).get(raw, 1)   # 1 = UNK
                cat_arrays[field].append(token)

        cat_tensors: Dict[str, torch.Tensor] = {}
        for field in _CATEGORICAL_FIELDS:
            arr    = np.zeros(seq_len, dtype=np.int64)
            arr[:n_events] = cat_arrays[field]
            cat_tensors[field] = (
                torch.from_numpy(arr).unsqueeze(0).to(self.device)  # (1, seq)
            )

        # --- Numeric -----------------------------------------------------------
        num_rows = []
        for ev in events:
            row = [float(ev.get(f, 0.0)) for f in _NUMERIC_FIELDS]
            num_rows.append(row)

        num_arr = np.zeros((seq_len, len(_NUMERIC_FIELDS)), dtype=np.float32)
        num_arr[:n_events] = np.array(num_rows, dtype=np.float32)
        num_tensor = (
            torch.from_numpy(num_arr).unsqueeze(0).to(self.device)  # (1, seq, num)
        )

        # --- Mask --------------------------------------------------------------
        mask_arr = np.zeros(seq_len, dtype=np.float32)
        mask_arr[:n_events] = 1.0
        mask_tensor = (
            torch.from_numpy(mask_arr).unsqueeze(0).to(self.device)  # (1, seq)
        )

        return cat_tensors, num_tensor, mask_tensor

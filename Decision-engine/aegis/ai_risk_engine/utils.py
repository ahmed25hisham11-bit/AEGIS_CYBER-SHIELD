"""
utils.py — AI Risk Engine Utilities
===================================
Helper functions for training, evaluation, and data handling.
"""

from __future__ import annotations

import logging
import json
import numpy as np
import torch
from typing import Any, Dict, List, Optional, Tuple
from pathlib import Path
from datetime import datetime

logger = logging.getLogger("aegis.ai_risk_engine.utils")


def load_training_data(
    filepath: str | Path,
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Load training data from JSON file.
    
    Args:
        filepath: Path to JSONL or JSON file
        limit: Max number of records to load
    
    Returns:
        List of dictionaries
    """
    filepath = Path(filepath)
    data = []
    
    if filepath.suffix == ".jsonl":
        # JSONL format (one JSON per line)
        with open(filepath, "r") as f:
            for line in f:
                if line.strip():
                    data.append(json.loads(line))
                    if limit and len(data) >= limit:
                        break
    else:
        # JSON format
        with open(filepath, "r") as f:
            content = json.load(f)
            if isinstance(content, list):
                data = content[:limit] if limit else content
            else:
                data = [content]
    
    logger.info(f"Loaded {len(data)} records from {filepath}")
    return data


def save_results(
    results: List[Dict[str, Any]],
    filepath: str | Path,
    format: str = "json",
) -> None:
    """
    Save inference results to file.
    
    Args:
        results: List of result dictionaries
        filepath: Output file path
        format: 'json' or 'jsonl'
    """
    filepath = Path(filepath)
    filepath.parent.mkdir(parents=True, exist_ok=True)
    
    if format == "jsonl":
        with open(filepath, "w") as f:
            for result in results:
                f.write(json.dumps(result) + "\n")
    else:
        with open(filepath, "w") as f:
            json.dump(results, f, indent=2)
    
    logger.info(f"Saved {len(results)} results to {filepath}")


def compute_metrics(
    predictions: np.ndarray,
    ground_truth: np.ndarray,
) -> Dict[str, float]:
    """
    Compute classification metrics.
    
    Args:
        predictions: Predicted class indices (shape: n_samples)
        ground_truth: True class indices
    
    Returns:
        Dict with accuracy, precision, recall, f1
    """
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
    
    accuracy = accuracy_score(ground_truth, predictions)
    
    metrics = {
        "accuracy": float(accuracy),
        "precision_weighted": float(precision_score(ground_truth, predictions, average="weighted", zero_division=0)),
        "recall_weighted": float(recall_score(ground_truth, predictions, average="weighted", zero_division=0)),
        "f1_weighted": float(f1_score(ground_truth, predictions, average="weighted", zero_division=0)),
    }
    
    logger.info(f"Metrics: accuracy={metrics['accuracy']:.4f}, f1={metrics['f1_weighted']:.4f}")
    return metrics


def create_synthetic_training_data(
    num_samples: int = 1000,
    num_classes: int = 3,
    random_state: int = 42,
) -> List[Dict[str, Any]]:
    """
    Create synthetic training data for demonstration/testing.
    
    Args:
        num_samples: Number of synthetic records
        num_classes: Number of classes (2 or 3)
        random_state: Seed for reproducibility
    
    Returns:
        List of synthetic artifact dictionaries
    """
    np.random.seed(random_state)
    
    event_ids = np.random.choice([4688, 4689, 4690, 1102, 1000, 1001], size=num_samples)
    process_names = np.random.choice(
        ["svchost.exe", "explorer.exe", "notepad.exe", "malware.exe", "cmd.exe"],
        size=num_samples
    )
    access_levels = np.random.choice(["low", "medium", "high", "system"], size=num_samples)
    operations = np.random.choice(
        ["T1021", "T1574", "T1547", "T1218", "T1566"],
        size=num_samples
    )
    
    data = []
    for i in range(num_samples):
        # Generate features
        label = np.random.randint(0, num_classes)
        
        # Bias features toward label
        if label == 0:  # Normal
            freq = np.random.randint(1, 5)
            is_malware = 0
        elif label == 1:  # Suspicious
            freq = np.random.randint(5, 15)
            is_malware = 0.3
        else:  # Critical
            freq = np.random.randint(15, 100)
            is_malware = 1
        
        artifact = {
            "event_log": {
                "event_id": int(event_ids[i]),
                "count": freq,
            },
            "process": {
                "name": str(process_names[i]),
                "access_level": str(access_levels[i]),
                "parent_pid": np.random.randint(0, 5000),
            },
            "network": {
                "port": np.random.randint(1, 65535),
            },
            "file": {
                "type": np.random.choice(["exe", "dll", "txt", "pdf"]),
                "size": float(np.random.randint(1000, 1000000)),
            },
            "registry": {
                "hive": np.random.choice(["HKLM", "HKCU", "HKU", "HKCC"]),
            },
            "mitre_ttps": [{"technique": operations[i]}],
            "time_delta_seconds": float(np.random.randint(0, 86400)),
            "label": label,  # Ground truth
        }
        
        data.append(artifact)
    
    logger.info(f"Generated {num_samples} synthetic training samples")
    return data


class AverageMeter:
    """Track running average of a metric."""
    
    def __init__(self):
        self.val = 0
        self.avg = 0
        self.sum = 0
        self.count = 0
    
    def update(self, val: float, n: int = 1) -> None:
        self.val = val
        self.sum += val * n
        self.count += n
        self.avg = self.sum / self.count


def log_model_info(model: torch.nn.Module) -> Dict[str, Any]:
    """
    Log model information (parameters, architecture).
    
    Args:
        model: PyTorch model
    
    Returns:
        Dict with model statistics
    """
    total_params = sum(p.numel() for p in model.parameters())
    trainable_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    
    info = {
        "model_class": model.__class__.__name__,
        "total_parameters": int(total_params),
        "trainable_parameters": int(trainable_params),
        "model_size_mb": float(total_params * 4 / 1e6),  # Approx, assuming float32
    }
    
    logger.info(f"Model: {info['model_class']}, "
               f"params: {info['trainable_parameters']:,} / {info['total_parameters']:,}, "
               f"size: {info['model_size_mb']:.2f} MB")
    
    return info


def print_inference_summary(results: List[Dict[str, Any]]) -> None:
    """
    Print summary statistics of inference results.
    
    Args:
        results: List of result dictionaries from inference
    """
    if not results:
        logger.warning("No results to summarize")
        return
    
    scores = [r.get("score", 0) for r in results]
    threat_levels = [r.get("threat_level", "UNKNOWN") for r in results]
    confidences = [r.get("confidence", 0) for r in results]
    
    from collections import Counter
    threat_counts = Counter(threat_levels)
    
    print("\n" + "="*60)
    print("INFERENCE SUMMARY")
    print("="*60)
    print(f"Total artifacts analyzed: {len(results)}")
    print(f"Score range: {min(scores):.0f} - {max(scores):.0f}")
    print(f"Average score: {np.mean(scores):.1f}")
    print(f"Average confidence: {np.mean(confidences):.3f}")
    print(f"\nThreat level distribution:")
    for level in sorted(threat_counts.keys()):
        count = threat_counts[level]
        pct = 100 * count / len(results)
        print(f"  {level:12s}: {count:4d} ({pct:5.1f}%)")
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="AEGIS AI Risk Engine — Utils CLI")
    parser.add_argument("--num", type=int, default=1000, help="Number of samples to generate")
    parser.add_argument("--output", type=str, default="synthetic_training_data.json", help="Output path")
    parser.add_argument("--classes", type=int, default=3, help="Number of classes")
    
    args = parser.parse_args()
    
    print(f"Generating {args.num} synthetic samples...")
    data = create_synthetic_training_data(num_samples=args.num, num_classes=args.classes)
    
    output_path = Path(args.output)
    print(f"Saving data to {output_path}...")
    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)
    
    print("Done.")

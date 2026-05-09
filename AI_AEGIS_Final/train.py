#!/usr/bin/env python3
"""
AEGIS AI — train.py
====================
Detector Model Trainer: Binary classifier (Clean vs Malware).

This is Model 1 in the two-stage pipeline:
  File → [Detector] → Clean ✅ / Malware → [Classifier] → Type

Usage:
    python train.py                        # Full training (clean + malware)
    python train.py --sample               # Quick test on 10k records
    python train.py --validate             # Validate dataset only
    python train.py --maldict PATH         # Custom MalDICT path

The detector converts ALL malware types (trojan, ransomware, worm, ...)
to a single label: 'malware', and keeps clean files as 'clean'.
It is saved to  models/detector/
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

from config import CFG, setup_logging
from clean_data_collector import CleanDataCollector
from dataset_manager import DatasetManager
from balancer import Balancer
from feature_extractor import FeatureExtractor
from model_engine import ModelEngine

setup_logging()
logger = logging.getLogger("train_detector")

# ── Constants ──────────────────────────────────────────────────────────────
DETECTOR_VERSION = "detector"
CLEAN_LABEL = "clean"
MALWARE_LABEL = "malware"


def _ensure_size_ext(df: pd.DataFrame) -> pd.DataFrame:
    """Guarantee size/extension columns exist (MalDICT records lack them)."""
    out = df.copy()
    if "size" not in out.columns:
        out["size"] = 0
    else:
        out["size"] = pd.to_numeric(out["size"], errors="coerce").fillna(0)
    if "extension" not in out.columns:
        out["extension"] = ""
    else:
        out["extension"] = out["extension"].fillna("").astype(str)
    return out


def _records_to_df(records: list) -> pd.DataFrame:
    if not records:
        return pd.DataFrame()
    raw = pd.DataFrame(records)
    return pd.DataFrame({
        "sha256":    raw["sha256"],
        "label":     raw["label"],
        "size":      pd.to_numeric(raw.get("size", 0), errors="coerce").fillna(0),
        "extension": raw.get("extension", pd.Series([""] * len(raw))).fillna("").astype(str),
    })


def binarize_labels(df: pd.DataFrame, label_col: str = "label") -> pd.DataFrame:
    """
    Convert all non-clean labels → 'malware'.
    Keeps 'clean' samples as-is.

    Before: trojan / ransomware / worm / backdoor / ... / clean
    After:  malware / malware / malware / malware / ... / clean
    """
    out = df.copy()
    out[label_col] = out[label_col].apply(
        lambda lbl: CLEAN_LABEL if str(lbl).lower() == CLEAN_LABEL else MALWARE_LABEL
    )
    dist = out[label_col].value_counts().to_dict()
    logger.info("Binary labels applied: %s", dist)
    return out


def load_clean_data(cfg: dict) -> pd.DataFrame:
    """Collect benign files from safe system directories."""
    cc_cfg = cfg.get("clean_collector", {})
    if not cc_cfg.get("enabled", True) or not cc_cfg.get("merge_for_training", True):
        logger.info("Clean data collection disabled in config.")
        return pd.DataFrame()

    collector = CleanDataCollector(cfg)
    records = collector.collect()

    max_clean = int(cc_cfg.get("training_max_clean", 50_000))
    if len(records) > max_clean:
        import random
        rng = random.Random(42)
        records = rng.sample(records, max_clean)
        logger.info("Capped clean samples to %d.", max_clean)

    df = _records_to_df(records)
    logger.info("Collected %d clean file records.", len(df))
    return df


def merge_and_deduplicate(df_malware: pd.DataFrame, df_clean: pd.DataFrame) -> pd.DataFrame:
    """
    Merge malware + clean, de-duplicate by hash.
    If a hash appears in both, keep the malware label (priority).
    """
    df_m = _ensure_size_ext(df_malware)

    if df_clean.empty:
        logger.info("No clean samples - training on malware labels only.")
        return df_m

    df = pd.concat([df_m, df_clean], ignore_index=True)
    # Sort so malware rows come first → keep='first' keeps malware on dup hash
    df["_prio"] = (df["label"].str.lower() != CLEAN_LABEL).astype(int)
    df = df.sort_values("_prio", ascending=False)
    df = df.drop_duplicates(subset=["sha256"], keep="first").drop(columns="_prio")

    n_clean   = int((df["label"] == CLEAN_LABEL).sum())
    n_malware = int((df["label"] == MALWARE_LABEL).sum())
    logger.info("Merged dataset: %d total (clean=%d / malware=%d)", len(df), n_clean, n_malware)
    return df.reset_index(drop=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="AEGIS AI — Detector Trainer (Clean vs Malware)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--sample",   action="store_true", help="Use 10k sample for quick testing")
    parser.add_argument("--validate", action="store_true", help="Validate dataset only (no train)")
    parser.add_argument("--maldict",  type=str, default=None, help="Path to MalDICT JSONL file")
    parser.add_argument("--mode",     type=str, default="classification",
                        help="Mode (kept for compatibility, always binary here)")
    args = parser.parse_args()

    if args.maldict:
        CFG["dataset"]["maldict_path"] = args.maldict

    print("\n" + "=" * 70)
    print("  AEGIS AI — Detector Training  (Clean vs Malware Binary)")
    print("=" * 70 + "\n")

    # ── Step 1: Load MalDICT ───────────────────────────────────────────
    print("[1/6] Loading MalDICT dataset...")
    dm = DatasetManager(CFG)
    dm.load_primary()
    df_malware = dm.to_dataframe(drop_unknown=True)

    if df_malware.empty:
        logger.error("MalDICT is empty! Check config.yaml → dataset.maldict_path")
        return 1
    logger.info("MalDICT rows: %d", len(df_malware))

    # ── Step 2: Load clean files ───────────────────────────────────────
    print("[2/6] Collecting clean file samples...")
    df_clean = load_clean_data(CFG)

    # ── Step 3: Merge + binarize ───────────────────────────────────────
    print("[3/6] Merging and binarizing labels...")
    df = merge_and_deduplicate(df_malware, df_clean)
    df = binarize_labels(df)

    if args.sample:
        n = min(10_000, len(df))
        vc = df["label"].value_counts()
        strat = df["label"] if int(vc.min()) >= 2 else None
        try:
            df, _ = train_test_split(df, train_size=n, stratify=strat, random_state=42)
        except ValueError:
            df = df.sample(n=n, random_state=42)
        logger.info("Sample mode: %d rows", len(df))

    if args.validate:
        report = dm.validate(df)
        print(f"\n✅ Validation complete: {report}")
        return 0

    # ── Step 4: Balance ────────────────────────────────────────────────
    print("[4/6] Balancing dataset...")
    # For binary detector: use smart_undersample to cap if needed, else class_weight
    balance_cfg = CFG.get("balancer", {}).copy()
    balance_cfg["strategy"] = "smart_undersample"
    balance_cfg["max_samples_per_class"] = {
        MALWARE_LABEL: 200_000,
        CLEAN_LABEL: 200_000,
    }
    detector_cfg = {**CFG, "balancer": balance_cfg}
    balancer = Balancer(detector_cfg)
    df_balanced = balancer.balance(df, label_col="label")
    logger.info("Balanced dataset: %d rows", len(df_balanced))

    # ── Step 5: Extract features ───────────────────────────────────────
    print("[5/6] Extracting features...")
    fe = FeatureExtractor(CFG)
    X = fe.extract(df_balanced)
    y = df_balanced["label"]
    logger.info("Features: %d rows × %d columns", X.shape[0], X.shape[1])

    # ── Step 6: Train ──────────────────────────────────────────────────
    print("[6/6] Training Detector model (LightGBM)...")
    engine = ModelEngine(CFG, mode="classification")
    try:
        metadata = engine.train(X, y)
        engine.save(version=DETECTOR_VERSION)
        logger.info("Detector model saved to models/%s/", DETECTOR_VERSION)

        print("\n" + "=" * 70)
        print("  DETECTOR TRAINING SUMMARY")
        print("=" * 70)
        print(f"  Dataset size   : {len(df_balanced):,} records")
        print(f"  Features       : {X.shape[1]} features")
        print(f"  Classes        : {metadata['classes']}")
        print(f"  Accuracy       : {metadata['accuracy']:.1%}")
        macro = metadata.get("macro_avg", {})
        print(f"  Macro recall   : {macro.get('recall', 0):.1%}")
        print(f"  Macro F1       : {macro.get('f1_score', 0):.1%}")
        print(f"  Model path     : models/{DETECTOR_VERSION}/")
        print("=" * 70 + "\n")
        return 0

    except Exception as exc:
        logger.error("Training failed: %s", exc)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())

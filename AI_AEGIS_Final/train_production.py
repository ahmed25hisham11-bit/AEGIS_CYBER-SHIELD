#!/usr/bin/env python3
"""
AEGIS AI -- train_production.py
==============================
Classifier Model Trainer: Malware-type classifier (Model 2 in the pipeline).

This model runs AFTER the Detector confirms a file is malware.
It classifies the malware into types (Trojan-like / Network / Stealth / ...).

Usage:
    python train_production.py              # Full training with grouping
    python train_production.py --no-clean   # Skip clean files (recommended for classifier)
    python train_production.py --no-grouping  # Use 11 raw classes instead of 5 groups
    python train_production.py --sample     # Quick 10k test
    python train_production.py --validate   # Validate data only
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
logger = logging.getLogger("train_production")


def _ensure_size_ext_columns(df: pd.DataFrame) -> pd.DataFrame:
    """MalDICT rows may lack size/extension; feature extractor expects them."""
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


def _clean_records_to_dataframe(records: list) -> pd.DataFrame:
    if not records:
        return pd.DataFrame()
    raw = pd.DataFrame(records)
    return pd.DataFrame(
        {
            "sha256": raw["sha256"],
            "label": raw["label"],
            "size": pd.to_numeric(raw.get("size", 0), errors="coerce").fillna(0),
            "extension": raw.get("extension", "").fillna("").astype(str),
        }
    )


def merge_malware_and_clean(df_malware: pd.DataFrame, df_clean: pd.DataFrame | None) -> pd.DataFrame:
    """
    يدمج عينات نظيفة مع MalDICT. عند تطابق الـ hash يُفضّل تصنيف البرمجيات الخبيثة.
    """
    df_m = _ensure_size_ext_columns(df_malware)
    if df_clean is None or df_clean.empty:
        logger.info("No clean samples merged — training on malware labels only.")
        return df_m

    df_c = df_clean.copy()
    df = pd.concat([df_m, df_c], ignore_index=True)
    df["_prio"] = (df["label"].astype(str).str.lower() != "clean").astype(int)
    df = df.sort_values("_prio", ascending=False)
    df = df.drop_duplicates(subset=["sha256"], keep="first").drop(columns="_prio")
    n_clean = int((df["label"].astype(str).str.lower() == "clean").sum())
    logger.info("Merged clean + malware: %d rows (clean label count: %d)", len(df), n_clean)
    return df.reset_index(drop=True)


def load_clean_training_data(cfg: dict, no_clean: bool):
    """يجمع ملفات benign من المسارات الآمنة في الإعداد (بدون تنفيذ الملفات)."""
    if no_clean:
        logger.info("Skipping clean sample collection (--no-clean).")
        return _clean_records_to_dataframe([])

    cc = cfg.get("clean_collector", {})
    if not cc.get("merge_for_training", True):
        return _clean_records_to_dataframe([])

    collector = CleanDataCollector(cfg)
    records = collector.collect()
    max_c = int(cc.get("training_max_clean", 50_000))
    if len(records) > max_c:
        import random

        rng = random.Random(42)
        records = rng.sample(records, max_c)
        logger.info("Capped clean training samples to %d (training_max_clean).", max_c)

    df_clean = _clean_records_to_dataframe(records)
    if not df_clean.empty:
        logger.info("Collected %d clean file records for training.", len(df_clean))
    return df_clean


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS AI Production Trainer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Train on a small sample (10k records) for quick testing",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate dataset without training",
    )
    parser.add_argument(
        "--maldict",
        type=str,
        default=None,
        help="Path to MalDICT JSONL file (default: from config)",
    )
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Do not scan/merge benign (clean) files for training",
    )
    parser.add_argument(
        "--no-grouping",
        action="store_true",
        help="Skip class grouping (keep all 11 fine-grained labels)",
    )
    args = parser.parse_args()

    if args.maldict:
        CFG["dataset"]["maldict_path"] = args.maldict
        logger.info("Using MalDICT path from CLI: %s", args.maldict)

    print("\n" + "=" * 70)
    print("  AEGIS AI -- Classifier Training  (Malware Types)")
    print("=" * 70 + "\n")

    # --- Step 1: Load MalDICT + optional clean ---
    print("[1/6] Loading MalDICT + clean samples...")
    dm = DatasetManager(CFG)
    dm.load_primary()
    df_malware = dm.to_dataframe(drop_unknown=True)

    if df_malware.empty:
        logger.error("MalDICT dataset is empty! Check config.yaml and maldict_path")
        return 1
    logger.info("MalDICT rows: %s", f"{len(df_malware):,}")

    df_clean = load_clean_training_data(CFG, args.no_clean)
    df = merge_malware_and_clean(df_malware, df_clean)

    if df.empty:
        logger.error("Combined dataset is empty")
        return 1
    logger.info("Combined training rows: %s", f"{len(df):,}")

    # --- Step 2: Apply class grouping (11 -> 5) ---
    use_grouping = not getattr(args, "no_grouping", False)
    if use_grouping:
        print("[2/6] Applying class grouping (fine classes -> 8 groups)...")
        df = dm.apply_grouping(df, label_col="label")
    else:
        print("[2/6] Skipping grouping (--no-grouping flag set).")

    # --- Subsample for quick runs ---
    if args.sample:
        sample_size = min(10000, len(df))
        if len(df) > sample_size:
            vc = df["label"].value_counts()
            strat = df["label"] if int(vc.min()) >= 2 else None
            try:
                df, _ = train_test_split(
                    df, train_size=sample_size, stratify=strat, random_state=42,
                )
            except ValueError:
                df = df.sample(n=sample_size, random_state=42)
        logger.info("Sample mode: using %s rows", f"{len(df):,}")

    # --- Step 3: Validate ---
    print("\n[3/6] Validating dataset...")
    validation = dm.validate(df)
    logger.info("Classes: %s", validation.get('class_distribution', {}))
    logger.info("Total records: %d", validation.get('records', 0))

    if args.validate:
        logger.info("Validation complete (--validate flag set)")
        return 0

    # --- Step 4: Balance dataset ---
    print("\n[4/6] Balancing dataset (smart undersample)...")
    balancer = Balancer(CFG)
    df_balanced = balancer.balance(df, label_col="label")
    logger.info("Balanced: %d records", len(df_balanced))

    # --- Step 5: Extract features ---
    print("\n[5/6] Extracting features...")
    fe = FeatureExtractor(CFG)
    X = fe.extract(df_balanced)
    y = df_balanced["label"]
    logger.info("Features: %d rows x %d columns", X.shape[0], X.shape[1])

    # --- Step 6: Train model ---
    print("\n[6/6] Training Classifier model (LightGBM)...")
    engine = ModelEngine(CFG, mode="classification")
    try:
        metadata = engine.train(X, y)
        logger.info("Training complete!")

        # Save to 'classifier' (Model 2 slot)
        engine.save(version="classifier")
        logger.info("Classifier model saved to models/classifier/")

        # Print summary
        print("\n" + "=" * 70)
        print("  CLASSIFIER TRAINING SUMMARY")
        print("=" * 70)
        print(f"  Dataset size   : {len(df_balanced):,} records")
        print(f"  Features       : {X.shape[1]} features")
        print(f"  Classes        : {metadata.get('num_classes', 0)}")
        print(f"  Class names    : {metadata.get('classes', [])}")
        print(f"  Accuracy       : {metadata.get('accuracy', 0):.1%}")
        macro = metadata.get("macro_avg", {})
        print(f"  Macro recall   : {macro.get('recall', 0):.1%}")
        print(f"  Macro F1       : {macro.get('f1_score', 0):.1%}")
        print(f"  Grouping used  : {'Yes (8 groups)' if use_grouping else 'No (fine classes)'}")
        print(f"  Model path     : models/classifier/")
        print("=" * 70 + "\n")
        return 0

    except Exception as e:
        logger.error("Training failed: %s", e)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())

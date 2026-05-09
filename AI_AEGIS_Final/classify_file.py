#!/usr/bin/env python3
"""
AEGIS AI — File Classification Tool
====================================
Analyze a file and determine if it's clean or malware, and if malware, what type.

Usage:
    python classify_file.py <file_path>
    python classify_file.py --hash <sha256_hash>
    
Examples:
    python classify_file.py C:\Windows\System32\notepad.exe
    python classify_file.py data/samples/malware.bin
    python classify_file.py --hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import sys
from pathlib import Path

import pandas as pd

from config import CFG, setup_logging
from feature_extractor import FeatureExtractor
from model_engine import ModelEngine

setup_logging()
logger = logging.getLogger("classify")


def calculate_hash(file_path: Path, algorithm: str = "sha256") -> str:
    """Calculate file hash."""
    hasher = hashlib.new(algorithm)
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def get_file_size(file_path: Path) -> int:
    """Get file size in bytes."""
    return file_path.stat().st_size


def get_extension(file_path: Path) -> str:
    """Get file extension."""
    ext = file_path.suffix.lower()
    return ext if ext else "unknown"


def classify_file(target: str | Path, is_hash: bool = False) -> dict:
    """
    Classify a file as clean or malware.
    
    Returns:
    --------
    {
        "file": "path/to/file",
        "status": "success" | "error",
        "message": "explanation",
        "hash": "sha256_hash",
        "size": 12345,
        "extension": ".exe",
        "classification": "clean" | "malware",
        "malware_type": "trojan" | "adware" | ... | None,
        "confidence": 0.87,
        "top_predictions": [["trojan", 0.87], ["dropper", 0.10], ...],
    }
    """
    
    try:
        if is_hash:
            sha256 = str(target)
            size = 0
            ext = "unknown"
            target_name = f"hash:{sha256}"
        else:
            file_path = Path(target)
            target_name = str(file_path)
            
            # --- Validation ---
            if not file_path.exists():
                return {
                    "file": target_name,
                    "status": "error",
                    "message": f"❌ File not found: {file_path}",
                    "classification": None,
                    "malware_type": None,
                }
            
            if not file_path.is_file():
                return {
                    "file": target_name,
                    "status": "error",
                    "message": f"❌ Path is not a file: {file_path}",
                    "classification": None,
                    "malware_type": None,
                }
            
            # --- Extract file info ---
            sha256 = calculate_hash(file_path, "sha256")
            size = get_file_size(file_path)
            ext = get_extension(file_path)

        
        logger.info(f"Target: {target_name}")
        logger.info(f"  SHA-256: {sha256[:16]}...")
        logger.info(f"  Size: {size:,} bytes")
        logger.info(f"  Extension: {ext}")
        
        # --- Create DataFrame ---
        df = pd.DataFrame([{
            "sha256": sha256,
            "size": size,
            "extension": ext,
        }])
        
        # --- Extract features ---
        logger.info("Extracting features...")
        fe = FeatureExtractor(CFG)
        X = fe.extract(df)
        logger.info(f"  ✅ {X.shape[1]} features extracted")
        
        # --- Load model ---
        logger.info("Loading model...")
        engine = ModelEngine(CFG, mode="classification")
        try:
            # We use 'classifier' as train_production.py saves to models/classifier/
            engine.load(version="classifier")
            logger.info("  ✅ Model loaded (classifier)")
        except Exception as e:
            logger.error(f"  ❌ No model found: {e}")
            return {
                "file": target_name,
                "status": "error",
                "message": f"❌ No trained model found. Train first: python train_production.py --sample",
                "classification": None,
                "malware_type": None,
            }
        
        # --- Predict ---
        logger.info("Classifying file...")
        results = engine.predict(X)
        result = results[0]
        
        # --- Parse result ---
        prediction = result.get("prediction", "unknown")
        confidence = result.get("confidence", 0.0)
        top_k = result.get("top_k", [])
        
        # --- Decode predictions if they are encoded numbers ---
        # Check if prediction is encoded (number) vs actual class name
        if engine.label_encoder and hasattr(engine.label_encoder, 'classes_'):
            classes = engine.label_encoder.classes_
            try:
                pred_idx = int(prediction) if isinstance(prediction, (str, int)) else prediction
                if 0 <= pred_idx < len(classes):
                    prediction = str(classes[pred_idx])
            except (ValueError, IndexError, TypeError):
                pass  # Keep original if can't decode
            
            # Decode top_k
            decoded_top_k = []
            for item in top_k:
                try:
                    if len(item) >= 2:
                        idx = int(item[0]) if isinstance(item[0], (str, int)) else item[0]
                        if 0 <= idx < len(classes):
                            decoded_top_k.append([str(classes[idx]), item[1]])
                        else:
                            decoded_top_k.append(item)
                    else:
                        decoded_top_k.append(item)
                except (ValueError, IndexError, TypeError):
                    decoded_top_k.append(item)
            
            top_k = decoded_top_k if decoded_top_k else top_k
        
        # --- Clean vs malware (multiclass: clean + malware family types) ---
        pred_str = str(prediction).strip().lower()
        if pred_str == "clean":
            classification = "clean"
            malware_type = None
        else:
            classification = "malware"
            malware_type = pred_str

        return {
            "file": target_name,
            "status": "success",
            "message": f"✅ Classification complete",
            "hash": sha256,
            "size": size,
            "extension": ext,
            "classification": classification,
            "malware_type": malware_type,
            "confidence": confidence,
            "top_predictions": top_k,
        }
    
    except Exception as e:
        logger.error(f"❌ Classification failed: {e}")
        import traceback
        traceback.print_exc()
        
        return {
            "file": str(target),
            "status": "error",
            "message": f"❌ Error: {str(e)}",
            "classification": None,
            "malware_type": None,
        }


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS AI File Classification Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python classify_file.py C:\\Windows\\System32\\notepad.exe
  python classify_file.py data/samples/malware.bin
  python classify_file.py ~/Downloads/test.exe
        """,
    )
    
    parser.add_argument(
        "file",
        nargs="?",
        type=str,
        help="Path to the file to classify",
    )
    
    parser.add_argument(
        "--hash",
        type=str,
        help="Classify using only a SHA-256 hash",
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show detailed output",
    )
    
    args = parser.parse_args()
    
    if not args.file and not args.hash:
        parser.error("Either a file path or --hash must be provided.")
    
    if args.file and args.hash:
        parser.error("Please provide either a file or a hash, not both.")
    
    # --- Classify ---
    if args.hash:
        result = classify_file(args.hash, is_hash=True)
    else:
        result = classify_file(args.file)
    
    # --- Display results ---
    print("\n" + "=" * 80)
    print("  CLASSIFICATION RESULT")
    print("=" * 80 + "\n")
    
    if args.hash:
        print(f"[HASH_TARGET] {result['file']}")
    else:
        print(f"[FILE_TARGET] {result['file']}")
    
    if result["status"] == "error":
        print(f"[ERROR] Status")
        print(f"   Message:       {result['message']}")
        print()
        return 1
    
    print(f"[OK] Status:         SUCCESS")
    print(f"[HASH] SHA-256: {result['hash']}")
    print(f"[SIZE] Size:           {result['size']:,} bytes ({result['size']/1024/1024:.1f} MB)" if result['size'] > 1024*1024 else f"[SIZE] Size:           {result['size']:,} bytes")
    print(f"[EXT] Extension:      {result['extension']}")
    print()
    
    # --- Classification ---
    print(f"[CLASS] Classification: {result['classification'].upper()}")
    
    if result["classification"] == "malware" and result.get("malware_type"):
        print(f"[TYPE] Malware Type:   {str(result['malware_type']).upper()}")
        print(f"[CONF] Confidence:     {result['confidence']:.1%}")
        print()
        
        if result["top_predictions"]:
            print("[TOP] Top Predictions:")
            for rank, (mtype, conf) in enumerate(result["top_predictions"][:5], 1):
                bar = "#" * int(conf * 20)
                print(f"   {rank}. {str(mtype):15s} {conf:.1%}  {bar}")
    elif result["classification"] == "clean":
        print(f"[CONF] Confidence (clean): {result['confidence']:.1%}")
        print()
        if result.get("top_predictions"):
            print("[TOP] Top labels:")
            for rank, (lbl, conf) in enumerate(result["top_predictions"][:5], 1):
                bar = "#" * int(conf * 20)
                print(f"   {rank}. {str(lbl):15s} {conf:.1%}  {bar}")
    else:
        print(f"[CONF] Confidence:     {result['confidence']:.1%}")
    
    print("\n" + "=" * 80 + "\n")
    
    # --- Verbose mode ---
    if args.verbose:
        print("[JSON] Full Result (JSON):")
        import json
        print(json.dumps(result, indent=2))
        print()
    
    return 0


if __name__ == "__main__":
    sys.exit(main())

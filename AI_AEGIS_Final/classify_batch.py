#!/usr/bin/env python3
"""
AEGIS AI — Batch File Classification
====================================
Classify multiple files at once and generate a report.

Usage:
    python classify_batch.py <directory>
    python classify_batch.py --files file1.exe file2.dll file3.bin
    
Examples:
    python classify_batch.py C:\\Downloads
    python classify_batch.py data/samples/
    python classify_batch.py --files sample1.exe sample2.dll
    python classify_batch.py --hashes e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

import pandas as pd

from config import CFG, setup_logging
from classify_file import classify_file

setup_logging()
logger = logging.getLogger("batch_classify")


def classify_directory(directory: Path, recursive: bool = True) -> list[dict]:
    """Classify all files in a directory."""
    directory = Path(directory)
    
    if not directory.exists():
        logger.error(f"Directory not found: {directory}")
        return []
    
    if not directory.is_dir():
        logger.error(f"Not a directory: {directory}")
        return []
    
    # Find all files
    if recursive:
        files = list(directory.rglob("*"))
    else:
        files = list(directory.glob("*"))
    
    files = [f for f in files if f.is_file()]
    logger.info(f"Found {len(files)} files to classify")
    
    results = []
    for i, file_path in enumerate(files, 1):
        print(f"  [{i}/{len(files)}] {file_path.name}...", end=" ", flush=True)
        result = classify_file(file_path)
        results.append(result)
        
        status = "✅" if result["status"] == "success" else "❌"
        classification = result.get("classification", "unknown")
        print(f"{status} {classification}")
    
    return results


def classify_files_list(file_paths: list[str]) -> list[dict]:
    """Classify a list of specific files."""
    results = []
    for i, file_path in enumerate(file_paths, 1):
        print(f"  [{i}/{len(file_paths)}] {Path(file_path).name}...", end=" ", flush=True)
        result = classify_file(file_path)
        results.append(result)
        
        status = "✅" if result["status"] == "success" else "❌"
        classification = result.get("classification", "unknown")
        print(f"{status} {classification}")
    
    return results


def classify_hashes_list(hashes: list[str]) -> list[dict]:
    """Classify a list of specific hashes."""
    results = []
    for i, h in enumerate(hashes, 1):
        print(f"  [{i}/{len(hashes)}] {h[:16]}...", end=" ", flush=True)
        result = classify_file(h, is_hash=True)
        results.append(result)
        
        status = "✅" if result["status"] == "success" else "❌"
        classification = result.get("classification", "unknown")
        print(f"{status} {classification}")
    
    return results


def generate_report(results: list[dict]) -> None:
    """Generate and display a classification report."""
    successful = [r for r in results if r["status"] == "success"]
    
    if not successful:
        print("\n❌ No files were successfully classified.")
        return
    
    print("\n" + "=" * 80)
    print("  BATCH CLASSIFICATION REPORT")
    print("=" * 80 + "\n")
    
    # === Summary ===
    print(f"📊 Total Files:           {len(results)}")
    print(f"✅ Successfully Classified: {len(successful)}")
    print(f"❌ Failed:                 {len(results) - len(successful)}")
    print()
    
    # === Classification breakdown ===
    df = pd.DataFrame(successful)
    
    print("🔍 Classification Breakdown:")
    clean_count = (df["classification"] == "clean").sum()
    malware_count = (df["classification"] == "malware").sum()
    
    print(f"   ✅ Clean:    {clean_count}")
    print(f"   💀 Malware:  {malware_count}")
    print()
    
    # === Malware types breakdown ===
    if malware_count > 0:
        print("💀 Malware Types:")
        malware_df = df[df["classification"] == "malware"]
        type_counts = malware_df["malware_type"].value_counts()
        
        for malware_type, count in type_counts.items():
            pct = count / malware_count * 100
            bar = "█" * int(count / malware_count * 30)
            print(f"   • {malware_type:15s} : {count:4d} ({pct:5.1f}%) {bar}")
    
    print()
    
    # === Confidence statistics ===
    print("📈 Confidence Statistics:")
    confidences = df["confidence"].dropna()
    if len(confidences) > 0:
        print(f"   Mean:   {confidences.mean():.1%}")
        print(f"   Min:    {confidences.min():.1%}")
        print(f"   Max:    {confidences.max():.1%}")
        print(f"   Median: {confidences.median():.1%}")
    
    print()
    
    # === Save report ===
    report_file = Path("classification_report.json")
    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print(f"💾 Report saved to: {report_file}")
    print("=" * 80 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS AI Batch File Classification",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Classify all files in a directory
  python classify_batch.py C:\\Downloads
  
  # Classify specific files
  python classify_batch.py --files file1.exe file2.dll file3.bin
  
  # Classify specific hashes
  python classify_batch.py --hashes e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
  
  # Shallow search (no subdirectories)
  python classify_batch.py C:\\Downloads --shallow
        """,
    )
    
    parser.add_argument(
        "directory",
        type=str,
        nargs="?",
        default=None,
        help="Directory to scan for files",
    )
    
    parser.add_argument(
        "--files",
        nargs="+",
        help="Specific files to classify",
    )
    
    parser.add_argument(
        "--hashes",
        nargs="+",
        help="Specific hashes to classify",
    )
    
    parser.add_argument(
        "--shallow",
        action="store_true",
        help="Don't search subdirectories (only with directory mode)",
    )
    
    args = parser.parse_args()
    
    # --- Validate input ---
    if args.files:
        if args.directory or args.hashes:
            print("❌ Error: Use either directory, --files, or --hashes")
            return 1
        
        results = classify_files_list(args.files)
        
    elif args.hashes:
        if args.directory or args.files:
            print("❌ Error: Use either directory, --files, or --hashes")
            return 1
            
        results = classify_hashes_list(args.hashes)
    
    elif args.directory:
        results = classify_directory(args.directory, recursive=not args.shallow)
    
    else:
        parser.print_help()
        return 1
    
    # --- Generate report ---
    if results:
        generate_report(results)
        return 0
    else:
        print("❌ No files were classified")
        return 1


if __name__ == "__main__":
    sys.exit(main())

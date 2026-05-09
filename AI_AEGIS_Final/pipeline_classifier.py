#!/usr/bin/env python3
"""
AEGIS AI -- pipeline_classifier.py
=====================================
Two-stage malware detection pipeline: Antivirus-grade analysis.

Stage 1 — Detector (models/detector/)
    Binary: Clean vs Malware

Stage 2 — Classifier (models/classifier/)
    Multi-class: Trojan-like / Network / Stealth / Financial / Adware / Virus

Usage (CLI):
    python pipeline_classifier.py --file path/to/sample.exe
    python pipeline_classifier.py --hash <sha256_or_md5>
    python pipeline_classifier.py --batch hashes.txt

Usage (Python API):
    from pipeline_classifier import AEGISPipeline
    pipeline = AEGISPipeline()
    result = pipeline.scan_file("sample.exe")
    result = pipeline.scan_hash("abc123...")
    results = pipeline.scan_batch(["hash1", "hash2", ...])
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from config import CFG, setup_logging
from feature_extractor import FeatureExtractor
from model_engine import ModelEngine

setup_logging()
logger = logging.getLogger("pipeline")


# ── Verdict constants ──────────────────────────────────────────────────────
VERDICT_CLEAN   = "CLEAN"
VERDICT_MALWARE = "MALWARE"
VERDICT_UNKNOWN = "UNKNOWN"

# Risk score mapping: detection confidence -> 0-100 risk score
def _to_risk_score(confidence: float) -> int:
    """Convert 0-1 probability to 0-100 risk score."""
    return min(100, int(round(confidence * 100)))


class AEGISPipeline:
    """
    Two-stage malware detection pipeline.

    Stage 1: Detector model  (Clean vs Malware)
    Stage 2: Classifier model (malware type)

    Parameters
    ----------
    detector_version   : model version folder under models/ for Stage 1
    classifier_version : model version folder under models/ for Stage 2
    detector_threshold : minimum P(malware) to flag as malware (default 0.5)
    cfg                : AEGIS config dict (defaults to global CFG)
    """

    def __init__(
        self,
        detector_version:   str   = "detector",
        classifier_version: str   = "classifier",
        detector_threshold: float = 0.50,
        cfg: dict | None = None,
    ) -> None:
        self.cfg = cfg or CFG
        self.detector_threshold = detector_threshold
        self.fe = FeatureExtractor(self.cfg)

        # Load Detector (Stage 1)
        logger.info("Loading Detector model (models/%s/)...", detector_version)
        self.detector = ModelEngine(self.cfg, mode="classification")
        try:
            self.detector.load(version=detector_version)
            logger.info("Detector loaded: classes=%s", self.detector.label_encoder.classes_.tolist())
        except FileNotFoundError:
            logger.warning(
                "Detector model not found at models/%s/. "
                "Run: python train.py  first.",
                detector_version,
            )
            self.detector = None

        # Load Classifier (Stage 2)
        logger.info("Loading Classifier model (models/%s/)...", classifier_version)
        self.classifier = ModelEngine(self.cfg, mode="classification")
        try:
            self.classifier.load(version=classifier_version)
            logger.info("Classifier loaded: classes=%s", self.classifier.label_encoder.classes_.tolist())
        except FileNotFoundError:
            logger.warning(
                "Classifier model not found at models/%s/. "
                "Run: python train_production.py --no-clean  first.",
                classifier_version,
            )
            self.classifier = None

    # ──────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────
    def scan_file(self, file_path: str | Path) -> dict[str, Any]:
        """
        Scan a real file on disk.

        1. Computes SHA-256 hash + file metadata (size, extension)
        2. Runs Stage 1 Detector
        3. If malware: runs Stage 2 Classifier
        4. Returns structured result dict

        Parameters
        ----------
        file_path : path to the file to scan

        Returns
        -------
        Result dict (see _build_result for schema)
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        # Extract file metadata
        size = path.stat().st_size
        extension = path.suffix.lower()

        # Edge case: Empty file
        if size == 0:
            logger.warning("File %s is empty. Rejecting scan.", path.name)
            return self._build_result(
                source=str(path.name),
                verdict=VERDICT_UNKNOWN,
                malware_confidence=0.0,
                malware_type=None,
                type_confidence=0.0,
                top_types=[],
                stage1_raw={},
                stage2_raw={},
                error="File is empty (0 bytes)."
            )

        # Edge case: Browser downloads / temporary files
        if extension in {".crdownload", ".part", ".tmp"}:
            logger.info("Ignoring temporary file %s", path.name)
            return self._build_result(
                source=str(path.name),
                verdict=VERDICT_CLEAN,
                malware_confidence=0.0,
                malware_type=None,
                type_confidence=0.0,
                top_types=[],
                stage1_raw={},
                stage2_raw={},
                error=f"Ignored temporary file extension '{extension}'."
            )

        sha256 = self._sha256_file(path)

        record = {
            "sha256":    sha256,
            "size":      size,
            "extension": extension,
        }

        logger.info(
            "Scanning file: %s (sha256=%s... size=%d bytes ext=%s)",
            path.name, sha256[:16], size, extension,
        )
        return self._run_pipeline(record, source=str(path.name))

    def scan_hash(self, hash_value: str, size: int = 0, extension: str = "") -> dict[str, Any]:
        """
        Scan by hash (when you don't have the actual file).
        Features are deterministically derived from the hash.

        Parameters
        ----------
        hash_value : SHA-256 or MD5 hash string
        size       : optional file size in bytes
        extension  : optional file extension (e.g. '.exe')
        """
        # Normalise: pad MD5 to SHA-256 length for feature extractor
        sha256 = hash_value.strip().lower()
        if len(sha256) == 32:  # MD5 — extend to 64 chars
            sha256 = sha256 * 2

        record = {
            "sha256":    sha256,
            "size":      size,
            "extension": extension,
        }
        logger.info("Scanning hash: %s...", sha256[:16])
        return self._run_pipeline(record, source=hash_value[:16] + "...")

    def scan_batch(self, hashes: list[str]) -> list[dict[str, Any]]:
        """
        Scan multiple hashes at once. Returns list of result dicts.
        """
        results = []
        for i, h in enumerate(hashes, 1):
            logger.info("[%d/%d] Scanning %s...", i, len(hashes), h[:16])
            results.append(self.scan_hash(h))
        return results

    # ──────────────────────────────────────────────────────────────────────
    # Internal pipeline logic
    # ──────────────────────────────────────────────────────────────────────
    def _run_pipeline(self, record: dict, source: str = "") -> dict[str, Any]:
        """
        Execute the two-stage pipeline on a single record dict.
        """
        if self.detector is None and self.classifier is None:
            return self._build_result(
                source=source,
                verdict=VERDICT_UNKNOWN,
                malware_confidence=0.0,
                malware_type=None,
                type_confidence=0.0,
                top_types=[],
                stage1_raw={},
                stage2_raw={},
                error="No models loaded. Train models first.",
            )

        # ── Stage 1: Detect ─────────────────────────────────────────────
        df = pd.DataFrame([record])
        X = self.fe.extract(df)

        print("\n" + "="*80)
        print(f" [DEBUG] FEATURES EXTRACTED (Raw Dictionary - Count: {len(X.columns)}):")
        print(X.to_dict(orient="records")[0])
        print("\n [DEBUG] FEATURE ORDER EXPECTED:")
        print(list(X.columns))
        print("="*80 + "\n")

        stage1_raw: dict[str, Any] = {}
        malware_prob = 0.0

        if self.detector is not None:
            if hasattr(self.detector.model, "predict_proba"):
                try:
                    probs = self.detector.model.predict_proba(X)[0]
                    print(f"\n[DEBUG] PROBS (Clean vs Malware): {probs.tolist()}\n")
                except Exception as e:
                    print(f"\n[DEBUG] Could not print probs: {e}\n")

            det_preds = self.detector.predict(X)
            stage1_raw = det_preds[0]

            # Extract P(malware) robustly
            classes = self.detector.label_encoder.classes_.tolist()
            top_k   = stage1_raw.get("top_k", [])
            malware_prob = 0.0
            for label, prob in top_k:
                if str(label).lower() == "malware":
                    malware_prob = float(prob)
                    break

            # If detector doesn't have separate clean/malware, use top prediction
            if malware_prob == 0.0:
                pred = stage1_raw.get("prediction", "")
                conf = stage1_raw.get("confidence", 0.0)
                if str(pred).lower() == "malware":
                    malware_prob = float(conf)
                else:
                    malware_prob = 1.0 - float(conf)
        else:
            # No detector: assume malware for classifier-only mode
            malware_prob = 1.0

        is_malware = malware_prob >= self.detector_threshold
        verdict = VERDICT_MALWARE if is_malware else VERDICT_CLEAN

        # ── Stage 2: Classify (only if malware detected) ─────────────────
        malware_type = None
        type_confidence = 0.0
        top_types: list[list] = []
        stage2_raw: dict[str, Any] = {}

        if is_malware and self.classifier is not None:
            cls_preds = self.classifier.predict(X)
            stage2_raw = cls_preds[0]

            malware_type    = stage2_raw.get("prediction", "unknown")
            type_confidence = stage2_raw.get("confidence", 0.0)
            top_types       = stage2_raw.get("top_k", [])

        return self._build_result(
            source=source,
            verdict=verdict,
            malware_confidence=malware_prob,
            malware_type=malware_type,
            type_confidence=type_confidence,
            top_types=top_types,
            stage1_raw=stage1_raw,
            stage2_raw=stage2_raw,
        )

    @staticmethod
    def _build_result(
        source: str,
        verdict: str,
        malware_confidence: float,
        malware_type: str | None,
        type_confidence: float,
        top_types: list,
        stage1_raw: dict,
        stage2_raw: dict,
        error: str | None = None,
    ) -> dict[str, Any]:
        """
        Standard result schema includes explicit capping for non-executables.
        """
        # Calculate raw risk score
        risk_score = 0 if verdict == VERDICT_CLEAN else int(malware_confidence * 100)

        # Handle edge case: non-executable -> low risk cap
        # (Only if it's a known non-executable extension via basic inspection)
        ext = Path(source).suffix.lower()
        non_exec_ignored = {".txt", ".csv", ".json", ".xml", ".png", ".jpg", ".gif", ".mp4", ".mp3", ".log"}
        if ext in non_exec_ignored and risk_score > 20:
            logger.info("Capping risk score to 20 for non-executable file: %s", source)
            risk_score = 20
            verdict = VERDICT_CLEAN  # Force clean if it was mistakenly flagged high

        return {
            "source":             source,
            "verdict":            verdict,
            "risk_score":         risk_score,
            "malware_confidence": round(malware_confidence, 4),
            "malware_type":       malware_type,
            "type_confidence":    round(type_confidence, 4),
            "top_types":          top_types,
            "stage1_detection":   stage1_raw,
            "stage2_classification": stage2_raw,
            "error":              error,
        }

    @staticmethod
    def _sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()


# ──────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────
def _print_result(result: dict) -> None:
    """Pretty-print a pipeline result."""
    verdict = result["verdict"]
    risk    = result["risk_score"]
    source  = result["source"]

    # Verdict icon
    icon = {"CLEAN": "✅", "MALWARE": "🚨", "UNKNOWN": "❓"}.get(verdict, "?")

    print("\n" + "=" * 60)
    print(f"  {icon}  AEGIS AI Scan Result")
    print("=" * 60)
    print(f"  File/Hash      : {source}")
    print(f"  Verdict        : {verdict}")
    print(f"  Risk Score     : {risk}/100")
    print(f"  Detection prob : {result['malware_confidence']:.4f}")

    stage1 = result.get("stage1_detection", {})
    if stage1 and "top_k" in stage1:
        print("  Raw Probabilities:")
        for lbl, prob in stage1["top_k"]:
            bar = "█" * int(prob * 20)
            print(f"    {str(lbl).upper():<10} : {prob:.4f}  {bar}")

    if result["malware_type"]:
        print(f"\n  Malware type   : {result['malware_type']}")
        print(f"  Type confidence: {result['type_confidence']:.1%}")
        if result["top_types"]:
            print("  Top candidates :")
            for lbl, prob in result["top_types"][:3]:
                bar = "█" * int(prob * 20)
                print(f"    {lbl:<20} {prob:.1%}  {bar}")

    if result.get("error"):
        print(f"  Error          : {result['error']}")
    print("=" * 60 + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="AEGIS AI Pipeline — Two-stage malware detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file",  type=str, help="Path to file to scan")
    
    # ❌ Removed --hash and --batch (hash modes) to prevent fake features / shortcuts

    parser.add_argument("--threshold", type=float, default=0.50,
                        help="Detector malware threshold (default: 0.50)")
    parser.add_argument("--detector",   type=str, default="detector",
                        help="Detector model version (default: detector)")
    parser.add_argument("--classifier", type=str, default="classifier",
                        help="Classifier model version (default: classifier)")
    parser.add_argument("--json", action="store_true",
                        help="Output raw JSON instead of pretty print")
    args = parser.parse_args()

    pipeline = AEGISPipeline(
        detector_version=args.detector,
        classifier_version=args.classifier,
        detector_threshold=args.threshold,
    )

    if args.file:
        try:
            result = pipeline.scan_file(args.file)
        except FileNotFoundError as exc:
            print(f"Error: {exc}")
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_result(result)

    return 0


if __name__ == "__main__":
    sys.exit(main())

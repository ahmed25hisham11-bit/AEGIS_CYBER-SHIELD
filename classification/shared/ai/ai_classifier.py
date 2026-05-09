"""
ai_classifier.py — Unified Wrapper for the AEGIS AI malware classification module.

Provides a cached, clean interface to interact with the underlying LightGBM 
classification engine without polluting standard incident logs.
Intended to be shared across correlation_engine and incident_detection_engine.
"""

import sys
import os
import contextlib
import io
import logging
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

# --- Dynamically inject AI_AEGIS_Final path ---
_AI_DIR = Path(__file__).resolve().parent
# Navigate up: ai -> shared -> classification -> AEGIS prototybe (root)
_PROJECT_ROOT = _AI_DIR.parents[2]
_AI_MODULE_PATH = _PROJECT_ROOT / "AI_AEGIS_Final"

if str(_AI_MODULE_PATH) not in sys.path:
    sys.path.append(str(_AI_MODULE_PATH))

try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        from classify_file import classify_file
    _AI_AVAILABLE = True
except ImportError as e:
    logger.error(f"Failed to import AEGIS AI classify_file: {e}")
    _AI_AVAILABLE = False


@lru_cache(maxsize=5000)
def evaluate_artifact(file_path: str = None, file_hash: str = None) -> dict:
    """
    Evaluates a file path or hash against the AEGIS AI classification engine.
    Results are cached to avoid redundant inferences on the same artifacts.
    
    Args:
        file_path: The absolute path to the file to classify.
        file_hash: The SHA256 hash to classify.
        
    Returns:
        dict: {
            "is_malware": bool,
            "malware_type": str (or None),
            "confidence": float
        }
    """
    if not _AI_AVAILABLE:
        return {"is_malware": False, "malware_type": None, "confidence": 0.0}

    if not file_path and not file_hash:
        return {"is_malware": False, "malware_type": None, "confidence": 0.0}

    f = io.StringIO()
    with contextlib.redirect_stdout(f), contextlib.redirect_stderr(f):
        try:
            if file_hash:
                result = classify_file(file_hash, is_hash=True)
            else:
                result = classify_file(file_path, is_hash=False)
        except Exception as e:
            logger.error(f"AI Classification failed: {e}")
            return {"is_malware": False, "malware_type": None, "confidence": 0.0}

    status = result.get("status")
    if status == "error":
        return {"is_malware": False, "malware_type": None, "confidence": 0.0}

    classification = result.get("classification")
    confidence = result.get("confidence", 0.0)
    malware_type = result.get("malware_type")

    if classification == "malware" and confidence >= 0.7:
        return {
            "is_malware": True,
            "malware_type": malware_type,
            "confidence": float(confidence)
        }

    return {
        "is_malware": False,
        "malware_type": None,
        "confidence": float(confidence)
    }

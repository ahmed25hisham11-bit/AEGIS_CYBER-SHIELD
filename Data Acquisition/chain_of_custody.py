#!/usr/bin/env python3
"""
chain_of_custody.py
══════════════════════════════════════════════════════
AEGIS Data Acquisition — Chain of Custody Manager

Records every acquisition step (who, what, when, hash)
into a legally-structured Chain of Custody document.
══════════════════════════════════════════════════════
"""

import json
import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

# ─────────────────────────────────────────────────────────────────────────────
#  Paths
# ─────────────────────────────────────────────────────────────────────────────
SCRIPT_DIR  = Path(__file__).parent
REPORTS_DIR = SCRIPT_DIR / "reports"


# ─────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _sha256_file(filepath: str) -> Optional[str]:
    """Compute SHA-256 of a file. Returns None on error."""
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return None


def _file_size(filepath: str) -> Optional[int]:
    """Return file size in bytes, or None on error."""
    try:
        return os.path.getsize(filepath)
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
#  ChainOfCustody Class
# ─────────────────────────────────────────────────────────────────────────────
class ChainOfCustody:
    """
    Manages the forensic Chain of Custody for one acquisition session.

    Usage
    -----
    coc = ChainOfCustody(case_config)
    coc.start_session()

    coc.record_step(
        collector_name="Running Processes",
        phase="volatile",
        output_file="path/to/process_running.json",
        status="SUCCESS",
        duration_seconds=8.2,
        notes="",
    )

    coc.close_session()
    path = coc.save()
    """

    def __init__(self, case_config: dict):
        self.case_config = case_config
        self.case_number = case_config.get("case_number", "CASE-UNKNOWN")
        self.examiner    = case_config.get("examiner_name", "Unknown")
        self.steps: list = []
        self._step_counter = 0
        self._session_start: Optional[str] = None
        self._session_end:   Optional[str] = None

    # ── Session lifecycle ─────────────────────────────────────────────────────

    def start_session(self) -> None:
        """Mark the beginning of the acquisition session."""
        self._session_start = datetime.now().isoformat(timespec="microseconds")
        print(f"  [CoC] Session started  -> {self._session_start}")

    def close_session(self) -> None:
        """Mark the end of the acquisition session."""
        self._session_end = datetime.now().isoformat(timespec="microseconds")
        print(f"  [CoC] Session closed   -> {self._session_end}")

    # ── Step recording ────────────────────────────────────────────────────────

    def record_step(
        self,
        collector_name: str,
        phase: str,
        output_file: Optional[str],
        status: str,                  # "SUCCESS" | "FAILED" | "SKIPPED"
        evidence_type: str = "UNKNOWN",
        related_evidence: Optional[list] = None,
        duration_seconds: float = 0.0,
        notes: str = "",
        error_code: Optional[str] = None,
        exit_code: Optional[int] = None,
        importance: str = "LOW",
    ) -> dict:
        """
        Record one collector execution into the custody log.

        Parameters
        ----------
        collector_name   : Human-readable name (e.g. "Running Processes")
        phase            : "volatile" | "semi-volatile" | "non-volatile"
        output_file      : Absolute/relative path to the collector's output JSON
        status           : "SUCCESS" | "FAILED" | "SKIPPED"
        duration_seconds : How long the collector took
        notes            : Full traceback or human-readable description
        error_code       : Short machine-readable code e.g. "MISSING_BINARY", "ARGPARSE_CONFLICT"
        exit_code        : Process exit code if applicable (0 = ok, non-zero = failure)
        importance       : "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
        """
        self._step_counter += 1

        # ── Hash the output file for integrity ────────────────────────────────
        sha256   = None
        filesize = None
        if output_file and os.path.exists(output_file):
            sha256   = _sha256_file(output_file)
            filesize = _file_size(output_file)

        evidence_id = f"AEGIS-EVID-{self._step_counter:04d}"

        step = {
            "step":              self._step_counter,
            "evidence_id":       evidence_id,
            "evidence_type":     evidence_type,
            "importance":        importance,
            "collector_name":    collector_name,
            "phase":             phase,
            "status":            status,
            "related_evidence":  related_evidence or [],
            "output_file":       str(output_file) if output_file else None,
            "sha256_at_collection": sha256,
            "file_size_bytes":   filesize,
            "duration_seconds":  round(duration_seconds, 2),
            "timestamp":         datetime.now().isoformat(timespec="microseconds"),
            "notes":             notes,
        }

        # ── Structured failure block (only present when status != SUCCESS) ────
        if status in ("FAILED", "SKIPPED"):
            step["failure_reason"] = {
                "error_code": error_code or ("SKIPPED" if status == "SKIPPED" else "UNKNOWN_ERROR"),
                "exit_code":  exit_code,
                "detail":     notes or "No additional detail provided.",
            }

        self.steps.append(step)

        icon = "+" if status == "SUCCESS" else ("-" if status == "FAILED" else "~")
        suffix = f" [{error_code}]" if error_code and status == "FAILED" else ""
        print(f"  [{icon}] CoC Step {self._step_counter:>2} | {collector_name:<25} | {status}{suffix}")

        return step

    # ── Summary ───────────────────────────────────────────────────────────────

    def _build_summary(self) -> dict:
        total   = len(self.steps)
        success = sum(1 for s in self.steps if s["status"] == "SUCCESS")
        failed  = sum(1 for s in self.steps if s["status"] == "FAILED")
        skipped = sum(1 for s in self.steps if s["status"] == "SKIPPED")
        confidence = (success / total * 100) if total > 0 else 0.0

        failed_steps = [
            {
                "evidence_id":    s["evidence_id"],
                "collector_name": s["collector_name"],
                "importance":     s.get("importance", "LOW"),
                "error_code":     s.get("failure_reason", {}).get("error_code"),
                "exit_code":      s.get("failure_reason", {}).get("exit_code"),
            }
            for s in self.steps if s["status"] == "FAILED"
        ]
        critical_missing = [
            s["collector_name"] for s in self.steps
            if s["status"] == "FAILED" and s.get("importance") == "CRITICAL"
        ]

        overall = "COMPROMISED" if critical_missing else ("DEGRADED" if failed > 0 else "COMPLETE")

        return {
            "total_collectors":       total,
            "success":                success,
            "failed":                 failed,
            "skipped":                skipped,
            "acquisition_confidence": round(confidence, 2),
            "overall_status":         overall,
            "failed_collectors":      failed_steps,
            "critical_missing":       critical_missing,
        }

    # ── Build document ────────────────────────────────────────────────────────

    def build_document(self) -> dict:
        """Return the full Chain of Custody document as a dict."""
        return {
            "document_type":    "Chain of Custody",
            "aegis_version":    "AEGIS-DataAcq-1.0",
            "case_number":      self.case_number,
            "examiner_name":    self.examiner,
            "examiner_org":     self.case_config.get("examiner_org", ""),
            "acquisition_type": self.case_config.get("acquisition_type", "Live"),
            "target_system":    self.case_config.get("target_system", {}),
            "session_start":    self._session_start,
            "session_end":      self._session_end,
            "summary":          self._build_summary(),
            "custody_log":      self.steps,
        }

    # ── Save ──────────────────────────────────────────────────────────────────

    def save(self) -> Path:
        """Save the CoC document to the reports folder and return its path."""
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        safe_case = self.case_number.replace(" ", "_").replace(":", "-")
        filename  = REPORTS_DIR / f"{safe_case}_chain_of_custody.json"

        document = self.build_document()
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2, ensure_ascii=False)

        print(f"  [CoC] Saved -> {filename}")
        return filename

    # ── Integrity re-check ────────────────────────────────────────────────────

    def verify_integrity(self) -> list:
        """
        Re-hash all output files and compare against recorded hashes.
        Returns a list of verification result dicts.
        """
        results = []
        for step in self.steps:
            filepath = step.get("output_file")
            recorded = step.get("sha256_at_collection")

            if not filepath or not recorded:
                results.append({
                    "collector": step["collector_name"],
                    "status":    "SKIPPED",
                    "match":     None,
                })
                continue

            current = _sha256_file(filepath)
            match   = (current == recorded)
            results.append({
                "collector":      step["collector_name"],
                "output_file":    filepath,
                "recorded_hash":  recorded,
                "current_hash":   current,
                "match":          match,
                "integrity_status":"VERIFIED" if match else "TAMPERED",
            })

            icon = "+" if match else "!"
            print(f"  [{icon}] Integrity: {step['collector_name']:<25} -> {'VERIFIED' if match else 'TAMPERED'}")

        return results


# ─────────────────────────────────────────────────────────────────────────────
#  __main__  (quick demo)
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    demo_config = {
        "case_number":      "CASE-DEMO-001",
        "examiner_name":    "Ahmed",
        "examiner_org":     "AEGIS Lab",
        "acquisition_type": "Live",
        "target_system":    {"hostname": "DEMO-PC", "os": "Windows"},
    }
    coc = ChainOfCustody(demo_config)
    coc.start_session()
    coc.record_step(
        "Running Processes", "volatile", None, "SUCCESS",
        "VOLATILE", [], 5.1, "", importance="HIGH",
    )
    coc.record_step(
        "RAM Dump", "volatile", None, "FAILED",
        "MEMORY", [], 0.3, "WinPmem binary not found in search path.",
        error_code="MISSING_BINARY", exit_code=None, importance="CRITICAL",
    )
    coc.close_session()
    path = coc.save()
    print(f"\n[Demo] CoC saved to: {path}")

#!/usr/bin/env python3
"""
acquisition_manifest.py
══════════════════════════════════════════════════════
AEGIS Data Acquisition — Acquisition Manifest Builder

Tracks every artifact file produced during an acquisition,
records its SHA-256 hash, size, and path, then saves a
signed manifest JSON for later integrity verification.
══════════════════════════════════════════════════════
"""

import json
import hashlib
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

# Force UTF-8 on Windows console
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# ─────────────────────────────────────────────────────────────────────────────
#  Paths
# ─────────────────────────────────────────────────────────────────────────────
SCRIPT_DIR  = Path(__file__).parent
REPORTS_DIR = SCRIPT_DIR / "reports"


# ─────────────────────────────────────────────────────────────────────────────
#  Hash helper
# ─────────────────────────────────────────────────────────────────────────────
def _sha256(filepath: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return None


def _md5(filepath: str) -> Optional[str]:
    try:
        h = hashlib.md5(usedforsecurity=False)
        with open(filepath, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
#  AcquisitionManifest Class
# ─────────────────────────────────────────────────────────────────────────────
class AcquisitionManifest:
    """
    Builds and verifies an Acquisition Manifest — a tamper-evident
    list of every artifact collected during one AEGIS session.

    Usage
    -----
    manifest = AcquisitionManifest(case_config)

    # After each collector run:
    manifest.register_artifact(
        collector_name="Running Processes",
        phase="volatile",
        output_file="path/to/process_running.json",
        status="SUCCESS",
    )

    path = manifest.save()
    """

    def __init__(self, case_config: dict):
        self.case_config  = case_config
        self.case_number  = case_config.get("case_number", "CASE-UNKNOWN")
        self.artifacts: list = []
        self._created_at  = datetime.now().isoformat(timespec="microseconds")

    # ── Register artifact ─────────────────────────────────────────────────────

    def register_artifact(
        self,
        collector_name: str,
        phase: str,
        output_file: Optional[str],
        status: str,                  # "SUCCESS" | "FAILED" | "SKIPPED"
        evidence_id: Optional[str] = None,
        extra_meta: Optional[dict] = None,
        error_code: Optional[str] = None,
        exit_code: Optional[int] = None,
        importance: str = "LOW",
    ) -> dict:
        """
        Register one artifact file in the manifest.

        Parameters
        ----------
        collector_name : Human-readable collector label
        phase          : "volatile" | "semi-volatile" | "non-volatile"
        output_file    : Path to the output JSON/raw file
        status         : Acquisition status string
        evidence_id    : Tag to match with Chain of Custody
        extra_meta     : Any additional metadata dict
        error_code     : Machine-readable failure code e.g. "MISSING_BINARY"
        exit_code      : Process exit code if applicable
        importance     : "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
        """
        entry: dict = {
            "evidence_id":    evidence_id,
            "collector_name": collector_name,
            "phase":          phase,
            "status":         status,
            "importance":     importance,
            "output_file":    str(output_file) if output_file else None,
            "registered_at":  datetime.now().isoformat(timespec="microseconds"),
        }

        # ── Structured failure reason (only for non-SUCCESS) ───────────────
        if status in ("FAILED", "SKIPPED"):
            entry["failure_reason"] = {
                "error_code": error_code or ("SKIPPED" if status == "SKIPPED" else "UNKNOWN_ERROR"),
                "exit_code":  exit_code,
            }

        if output_file and os.path.exists(output_file):
            sha256 = _sha256(output_file)
            md5    = _md5(output_file)
            size   = os.path.getsize(output_file)
            mtime  = datetime.fromtimestamp(os.path.getmtime(output_file)).isoformat(timespec="microseconds")

            entry.update({
                "sha256":          sha256,
                "md5":             md5,
                "file_size_bytes": size,
                "file_size_human": _human_size(size),
                "last_modified":   mtime,
                "file_exists":     True,
            })
        else:
            entry.update({
                "sha256":          None,
                "md5":             None,
                "file_size_bytes": None,
                "file_size_human": None,
                "last_modified":   None,
                "file_exists":     False,
            })

        if extra_meta:
            entry["extra"] = extra_meta

        self.artifacts.append(entry)
        return entry

    # ── Summary stats ─────────────────────────────────────────────────────────

    def _summary(self) -> dict:
        total         = len(self.artifacts)
        success_count = sum(1 for a in self.artifacts if a["status"] == "SUCCESS")
        failed_count  = sum(1 for a in self.artifacts if a["status"] == "FAILED")
        skipped_count = sum(1 for a in self.artifacts if a["status"] == "SKIPPED")
        total_bytes   = sum(
            a["file_size_bytes"] for a in self.artifacts
            if a.get("file_size_bytes") is not None
        )
        confidence = (success_count / total * 100) if total > 0 else 0.0

        failed_artifacts = [
            {
                "evidence_id":    a["evidence_id"],
                "collector_name": a["collector_name"],
                "importance":     a.get("importance", "LOW"),
                "error_code":     a.get("failure_reason", {}).get("error_code"),
                "exit_code":      a.get("failure_reason", {}).get("exit_code"),
            }
            for a in self.artifacts if a["status"] == "FAILED"
        ]
        critical_missing = [
            a["collector_name"] for a in self.artifacts
            if a["status"] == "FAILED" and a.get("importance") == "CRITICAL"
        ]
        overall = "COMPROMISED" if critical_missing else ("DEGRADED" if failed_count > 0 else "COMPLETE")

        return {
            "total_collectors":       total,
            "success":                success_count,
            "failed":                 failed_count,
            "skipped":                skipped_count,
            "total_data_bytes":       total_bytes,
            "total_data_human":       _human_size(total_bytes),
            "acquisition_confidence": round(confidence, 2),
            "overall_status":         overall,
            "failed_artifacts":       failed_artifacts,
            "critical_missing":       critical_missing,
        }

    # ── Build document ────────────────────────────────────────────────────────

    def build(self) -> dict:
        """Return the full manifest as a dict."""
        return {
            "document_type":    "Acquisition Manifest",
            "aegis_version":    "AEGIS-DataAcq-1.0",
            "case_number":      self.case_number,
            "examiner_name":    self.case_config.get("examiner_name", ""),
            "examiner_org":     self.case_config.get("examiner_org",  ""),
            "acquisition_type": self.case_config.get("acquisition_type", "Live"),
            "target_system":    self.case_config.get("target_system",  {}),
            "created_at":       self._created_at,
            "finalized_at":     datetime.now().isoformat(timespec="microseconds"),
            "summary":          self._summary(),
            "artifacts":        self.artifacts,
        }

    # ── Save ──────────────────────────────────────────────────────────────────

    def save(self) -> Path:
        """Persist the manifest to reports/ and return the path."""
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        safe_case = self.case_number.replace(" ", "_").replace(":", "-")
        filename  = REPORTS_DIR / f"{safe_case}_manifest.json"

        document = self.build()
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2, ensure_ascii=False)

        print(f"\n  [Manifest] Saved → {filename}")
        self._print_summary(document["summary"])
        return filename

    # ── Verify ────────────────────────────────────────────────────────────────

    def verify_all(self) -> list:
        """
        Re-hash every registered artifact and compare against stored hashes.
        Returns a list of verification result dicts.
        """
        print("\n  ── Integrity Verification ─────────────────────────────")
        results = []

        for artifact in self.artifacts:
            filepath = artifact.get("output_file")
            recorded = artifact.get("sha256")

            if not filepath or not recorded:
                results.append({
                    "collector": artifact["collector_name"],
                    "integrity": "NOT_APPLICABLE",
                    "match":     None,
                })
                continue

            current = _sha256(filepath)
            match   = (current == recorded)
            integrity_label = "VERIFIED" if match else "TAMPERED"

            results.append({
                "collector":      artifact["collector_name"],
                "output_file":    filepath,
                "recorded_hash":  recorded,
                "current_hash":   current,
                "match":          match,
                "integrity_status": integrity_label,
            })

            icon = "✓" if match else "✗"
            print(f"  [{icon}] {artifact['collector_name']:<30} → {integrity_label}")

        print("  ────────────────────────────────────────────────────────")
        return results

    # ── Pretty print ──────────────────────────────────────────────────────────

    @staticmethod
    def _print_summary(summary: dict) -> None:
        overall = summary.get("overall_status", "COMPLETE")
        icon = {"COMPLETE": "✅", "DEGRADED": "⚠️", "COMPROMISED": "🚨"}.get(overall, "")
        print("\n  ┌─ Acquisition Manifest Summary ──────────────────────┐")
        print(f"  │  Overall Status   : {icon} {overall}")
        print(f"  │  Total collectors : {summary['total_collectors']}")
        print(f"  │  Success          : {summary['success']}")
        print(f"  │  Failed           : {summary['failed']}")
        print(f"  │  Skipped          : {summary['skipped']}")
        print(f"  │  Total data       : {summary['total_data_human']}")
        if summary.get("critical_missing"):
            print(f"  │  🚨 CRITICAL MISSING: {', '.join(summary['critical_missing'])}")
        for fa in summary.get("failed_artifacts", []):
            code = fa.get('error_code') or 'UNKNOWN'
            print(f"  │  ❌ {fa['collector_name']:<22} [{fa['importance']}] → {code}")
        print("  └─────────────────────────────────────────────────────┘")


# ─────────────────────────────────────────────────────────────────────────────
#  Utility
# ─────────────────────────────────────────────────────────────────────────────
def _human_size(size_bytes: int) -> str:
    """Convert bytes to a human-readable string."""
    if size_bytes is None:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} PB"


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
    m = AcquisitionManifest(demo_config)
    m.register_artifact("Running Processes", "volatile",     None, "SUCCESS")
    m.register_artifact("RAM Dump",          "volatile",     None, "FAILED")
    m.register_artifact("Event Logs",        "semi-volatile", None, "SUCCESS")
    path = m.save()
    print(f"\n[Demo] Manifest → {path}")

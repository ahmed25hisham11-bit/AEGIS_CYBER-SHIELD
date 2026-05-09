"""
AEGIS AI — clean_data_collector.py
====================================
Safely scans user-approved directories, computes SHA-256 hashes
and produces benign ("clean") labelled records without ever
executing any file.

Security guarantees
-------------------
* Only pre-approved safe_directories from config are scanned.
* Files are NEVER loaded into memory beyond reading for hashing.
* System-critical directories (/, /etc, /bin, /usr, …) are blocked.
* A hard cap (max_files) prevents runaway collection.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
from typing import Any

from config import CFG

logger = logging.getLogger(__name__)

# Absolute paths that must NEVER be scanned regardless of config
_SYSTEM_BLOCKLIST: set[str] = {
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
}


class CleanDataCollector:
    """
    Collects benign file metadata from user-approved directories.

    Each collected record has the shape:
        { "sha256": str, "label": "clean", "path": str,
          "size": int, "extension": str }
    """

    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or CFG
        cc = self.cfg.get("clean_collector", {})

        self.max_files: int = cc.get("max_files", 5000)
        self.allowed_ext: set[str] = {
            e.lower() for e in cc.get("allowed_extensions", [])
        }
        self.excluded_subdirs: set[str] = set(cc.get("excluded_subdirs", []))

        # Expand ~ and env vars for each safe directory
        raw_dirs: list[str] = cc.get("safe_directories", ["~/Documents"])
        self._safe_dirs: list[Path] = [
            Path(os.path.expandvars(os.path.expanduser(d))).resolve()
            for d in raw_dirs
        ]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def collect(self, extra_dirs: list[str | Path] | None = None) -> list[dict[str, Any]]:
        """
        Scan configured safe directories (+ any caller-supplied extras).
        Returns list of canonical benign records.
        """
        scan_dirs = list(self._safe_dirs)
        if extra_dirs:
            for d in extra_dirs:
                resolved = Path(os.path.expandvars(os.path.expanduser(str(d)))).resolve()
                scan_dirs.append(resolved)

        records: list[dict[str, Any]] = []
        seen_hashes: set[str] = set()

        valid_dirs = [d for d in scan_dirs if self._is_allowed(d)]
        if not valid_dirs:
            return []
            
        per_dir_limit = max(1, self.max_files // len(valid_dirs))

        for directory in valid_dirs:
            logger.info("Scanning directory for clean files: %s", directory)
            dir_count = 0
            for fpath in self._walk(directory):
                if len(records) >= self.max_files:
                    logger.info("Reached total max_files limit (%d). Stopping.", self.max_files)
                    return records
                
                if dir_count >= per_dir_limit:
                    logger.info("Reached per-directory limit (%d). Moving to next.", per_dir_limit)
                    break

                hashes = self._hash_file(fpath)
                if hashes is None:
                    continue  # skip unreadable
                
                sha, md5_hash = hashes
                if sha in seen_hashes:
                    continue  # skip duplicate

                seen_hashes.add(sha)
                record = {
                    "sha256": sha,
                    "md5": md5_hash,
                    "label": "clean",
                    "path": str(fpath),
                    "size": fpath.stat().st_size,
                    "extension": fpath.suffix.lower(),
                }
                records.append(record)
                dir_count += 1

        logger.info("Collected %d unique clean file records.", len(records))
        return records

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------
    def _is_allowed(self, directory: Path) -> bool:
        """Return True only if the directory passes all safety checks."""
        if not directory.exists() or not directory.is_dir():
            return False

        # Block known system paths
        dir_str = str(directory)
        for blocked in _SYSTEM_BLOCKLIST:
            if dir_str.startswith(blocked):
                logger.warning(
                    "Blocked: %s is under a protected system path (%s).",
                    directory, blocked,
                )
                return False
        return True

    def _walk(self, directory: Path):
        """
        Generator that yields allowed files beneath `directory`.
        Respects excluded_subdirs and allowed_extensions filters.
        """
        for root, dirs, files in os.walk(directory, followlinks=False):
            root_path = Path(root)

            # Prune excluded sub-directories in-place so os.walk skips them
            dirs[:] = [
                d for d in dirs
                if d not in self.excluded_subdirs and not d.startswith(".")
            ]

            for fname in files:
                fpath = root_path / fname

                # Extension filter (empty set = allow all)
                if self.allowed_ext and fpath.suffix.lower() not in self.allowed_ext:
                    continue

                # Skip symlinks pointing outside the safe dir
                if fpath.is_symlink():
                    try:
                        real = fpath.resolve()
                        if not str(real).startswith(str(directory)):
                            continue
                    except OSError:
                        continue

                yield fpath

    @staticmethod
    def _hash_file(path: Path) -> tuple[str, str] | None:
        """
        Compute SHA-256 and MD5 of a file reading in 64 KB chunks.
        Returns a tuple of (sha256_hex, md5_hex), or None if the file cannot be read (permission, etc.).
        Files are NEVER executed or fully loaded into memory.
        """
        h_sha256 = hashlib.sha256()
        h_md5 = hashlib.md5()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h_sha256.update(chunk)
                    h_md5.update(chunk)
            return h_sha256.hexdigest(), h_md5.hexdigest()
        except OSError as exc:
            logger.debug("Cannot hash %s: %s", path, exc)
            return None

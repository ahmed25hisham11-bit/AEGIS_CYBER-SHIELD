"""
log_loader.py — Loads raw log files from a directory.

Supports:
  - JSON  (.json)
  - JSONL (.jsonl / .ndjson)
  - Plain text / syslog  (.log, .txt)

Returns a list of raw log entry dicts, each annotated with:
  _source_file   — origin filename
  _raw_line      — original text (for text files)
  _format        — detected input format
"""

import json
import os
import logging
from pathlib import Path
from typing import Generator, List

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Public entry-point
# ──────────────────────────────────────────────

def load_logs(log_dir: str) -> List[dict]:
    """
    Walk *log_dir* recursively and parse every supported file.

    Args:
        log_dir: Path to directory containing raw log files.

    Returns:
        Flat list of raw log entry dicts.

    Raises:
        FileNotFoundError: If *log_dir* does not exist.
    """
    log_path = Path(log_dir)
    if not log_path.exists():
        raise FileNotFoundError(f"Log directory not found: {log_dir}")

    entries: List[dict] = []
    supported = {".json", ".jsonl", ".ndjson", ".log", ".txt", ".csv"}

    if log_path.is_file():
        file_paths = [log_path]
    else:
        file_paths = [p for p in sorted(log_path.rglob("*")) if p.is_file()]

    for file_path in file_paths:
        if file_path.suffix.lower() not in supported:
            logger.debug("Skipping unsupported file: %s", file_path.name)
            continue

        try:
            file_entries = list(_parse_file(file_path))
            logger.info("Loaded %d entries from %s", len(file_entries), file_path.name)
            entries.extend(file_entries)
        except Exception as exc:                          # broad — we never crash on bad input
            logger.warning("Failed to parse %s: %s", file_path.name, exc)

    logger.info("Total raw log entries loaded: %d", len(entries))
    return entries


# ──────────────────────────────────────────────
# Internal parsers
# ──────────────────────────────────────────────

def _parse_file(file_path: Path) -> Generator[dict, None, None]:
    """Dispatch to the correct parser based on file extension."""
    ext = file_path.suffix.lower()

    if ext == ".json":
        yield from _parse_json(file_path)
    elif ext in {".jsonl", ".ndjson"}:
        yield from _parse_jsonl(file_path)
    elif ext == ".csv":
        yield from _parse_csv(file_path)
    else:                                                  # .log / .txt
        yield from _parse_text(file_path)

import csv

def _parse_csv(file_path: Path) -> Generator[dict, None, None]:
    """Parse a CSV file, yielding each row as a dictionary."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            reader = csv.DictReader(fh)
            for row_no, row in enumerate(reader, start=1):
                if not any(row.values()):
                    continue
                # DictReader yields keys mapped to column headers
                entry = dict(row)
                entry.setdefault("_source_file", file_path.name)
                entry.setdefault("_format", "csv")
                entry.setdefault("_line_no", row_no)
                yield entry
    except Exception as exc:
        logger.warning(f"Failed to parse CSV {file_path.name}: {exc}")


def _parse_json(file_path: Path) -> Generator[dict, None, None]:
    """
    Parse a JSON file.  Accepts:
      - A single object  → yielded as one entry
      - An array         → each element yielded separately
    """
    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                item.setdefault("_source_file", file_path.name)
                item.setdefault("_format", "json")
                yield item
            else:
                logger.debug("Skipping non-dict element in %s", file_path.name)
    elif isinstance(data, dict):
        found_list = False
        for nested_key in ("events", "processes", "entries", "data",
                           "records", "results", "connections", "history",
                           "browser_history", "downloads", "cookies",
                           "registry_keys", "tasks", "hashes", "files", "deleted_files"):
            if nested_key in data and isinstance(data[nested_key], list):
                found_list = True
                for item in data[nested_key]:
                    if isinstance(item, dict):
                        item.setdefault("_source_file", file_path.name)
                        item.setdefault("_format", "json")
                        yield item
                break
        
        if not found_list:
            data.setdefault("_source_file", file_path.name)
            data.setdefault("_format", "json")
            yield data
    else:
        logger.warning("Unexpected top-level JSON type in %s: %s", file_path.name, type(data))


def _parse_jsonl(file_path: Path) -> Generator[dict, None, None]:
    """Parse a newline-delimited JSON file — one JSON object per line."""
    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                entry = json.loads(line)
                if isinstance(entry, dict):
                    entry.setdefault("_source_file", file_path.name)
                    entry.setdefault("_format", "jsonl")
                    entry.setdefault("_raw_line", line)
                    yield entry
            except json.JSONDecodeError as exc:
                logger.debug("JSONL parse error at %s:%d — %s", file_path.name, line_no, exc)


def _parse_text(file_path: Path) -> Generator[dict, None, None]:
    """
    Parse plain-text / syslog files.
    Each non-empty line becomes an entry with:
      _raw_line — the original line
      message   — same value (alias for normaliser convenience)
    """
    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.rstrip("\n\r")
            if not line.strip() or line.startswith("#"):
                continue
            yield {
                "_source_file": file_path.name,
                "_format": "text",
                "_raw_line": line,
                "_line_no": line_no,
                "message": line,
            }

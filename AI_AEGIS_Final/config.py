"""
AEGIS AI — config.py
====================
Central configuration loader. All modules import from here so
there is a single source of truth for paths, parameters, etc.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# Resolve the project root (directory that contains config.yaml)
# ---------------------------------------------------------------------------
_HERE = Path(__file__).parent
CONFIG_PATH = _HERE / "config.yaml"


def load_config(path: str | Path = CONFIG_PATH) -> dict[str, Any]:
    """Load YAML config and return as a plain dict."""
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    return cfg


# Load once at import time; modules can do `from config import CFG`
CFG: dict[str, Any] = load_config()


# ---------------------------------------------------------------------------
# Logging setup — call once from main entry points
# ---------------------------------------------------------------------------
def setup_logging(cfg: dict | None = None) -> None:
    """Configure root logger with rotating file + console handlers."""
    if cfg is None:
        cfg = CFG

    log_cfg = cfg.get("logging", {})
    level = getattr(logging, log_cfg.get("level", "INFO").upper(), logging.INFO)
    fmt = log_cfg.get(
        "format",
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    log_file = Path(log_cfg.get("file", "logs/aegis.log"))
    log_file.parent.mkdir(parents=True, exist_ok=True)

    root = logging.getLogger()
    root.setLevel(level)

    # Avoid duplicate handlers on repeated calls
    if root.handlers:
        return

    formatter = logging.Formatter(fmt)

    # Console
    ch = logging.StreamHandler()
    ch.setFormatter(formatter)
    root.addHandler(ch)

    # Rotating file
    fh = logging.handlers.RotatingFileHandler(
        log_file,
        maxBytes=log_cfg.get("max_bytes", 10_485_760),
        backupCount=log_cfg.get("backup_count", 5),
        encoding="utf-8",
    )
    fh.setFormatter(formatter)
    root.addHandler(fh)


# ---------------------------------------------------------------------------
# Path helpers — guarantee directories exist
# ---------------------------------------------------------------------------
def get_path(key: str, cfg: dict | None = None) -> Path:
    """Return a Path from cfg['paths'][key], creating the directory."""
    if cfg is None:
        cfg = CFG
    p = Path(cfg["paths"][key])
    p.mkdir(parents=True, exist_ok=True)
    return p

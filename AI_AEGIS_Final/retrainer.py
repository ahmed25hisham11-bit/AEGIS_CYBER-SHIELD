"""
AEGIS AI — retrainer.py
========================
Watches for new datasets, orchestrates the full re-training
pipeline and manages model versioning.

Detection logic
---------------
On each check(), the watcher scans cfg['retrainer']['watch_dir']
for files/directories. It stores a manifest (JSON) of already-
processed entries; anything new triggers a retrain.

Version management
------------------
Models are saved as model_v1, model_v2, … with the latest
symlinked to models/latest/. Old versions beyond keep_versions
are pruned.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Any

from config import CFG, get_path
from dataset_manager import DatasetManager
from clean_data_collector import CleanDataCollector
from balancer import Balancer
from feature_extractor import FeatureExtractor
from model_engine import ModelEngine

logger = logging.getLogger(__name__)

_MANIFEST_NAME = ".aegis_manifest.json"


class Retrainer:
    """
    Monitors a directory for new datasets and triggers retraining.

    Usage
    -----
    r = Retrainer()
    r.check()               # one-shot: retrain if new data found
    r.watch(interval=60)    # polling loop (blocking)
    r.retrain_now()         # force unconditional retrain
    """

    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or CFG
        rt_cfg = self.cfg.get("retrainer", {})

        self.watch_dir = Path(rt_cfg.get("watch_dir", "data/datasets"))
        self.watch_dir.mkdir(parents=True, exist_ok=True)

        self.auto_retrain: bool = rt_cfg.get("auto_retrain", True)
        self.version_prefix: str = rt_cfg.get("version_prefix", "model_v")
        self.keep_versions: int = int(rt_cfg.get("keep_versions", 5))

        self._manifest_path = self.watch_dir / _MANIFEST_NAME

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def check(self) -> bool:
        """
        Check for new datasets. Trigger retraining if found and
        auto_retrain=True.

        Returns True if retraining was triggered.
        """
        new_entries = self._detect_new()
        if not new_entries:
            logger.info("No new datasets detected in %s.", self.watch_dir)
            return False

        logger.info("Detected %d new dataset(s): %s", len(new_entries), new_entries)

        if self.auto_retrain:
            self.retrain_now()
            self._update_manifest()
            return True

        logger.info("auto_retrain=False — skipping automatic retraining.")
        return False

    def watch(self, interval: int = 60) -> None:
        """
        Blocking polling loop. Checks every `interval` seconds.
        Interrupt with Ctrl-C.
        """
        logger.info(
            "Starting dataset watcher on %s (interval=%ds). Press Ctrl-C to stop.",
            self.watch_dir, interval,
        )
        try:
            while True:
                self.check()
                time.sleep(interval)
        except KeyboardInterrupt:
            logger.info("Watcher stopped by user.")

    def retrain_now(self) -> str:
        """
        Force a full pipeline run regardless of change detection.

        Returns the new model version string (e.g. "model_v3").
        """
        version = self._next_version()
        logger.info("=== Starting retraining pipeline → %s ===", version)

        # 1. Build merged dataset
        dm = DatasetManager(self.cfg)
        dm.load_primary()

        for extra in self._list_watch_entries():
            try:
                dm.load_extra(extra)
            except Exception as exc:
                logger.warning("Could not load extra dataset %s: %s", extra, exc)

        # 2. Collect clean files
        collector = CleanDataCollector(self.cfg)
        clean_records = collector.collect()
        dm.merge_clean(clean_records)

        # 3. Build DataFrame
        df = dm.to_dataframe()
        if df.empty:
            logger.error("Dataset is empty — aborting retraining.")
            return ""

        # 4. Balance
        balancer = Balancer(self.cfg)
        df_balanced = balancer.balance(df, label_col="label")

        # 5. Extract features
        fe = FeatureExtractor(self.cfg)
        X = fe.extract(df_balanced)
        y = df_balanced["label"]

        # 6. Compute class weights (used when strategy=class_weight)
        class_weights = None
        if self.cfg.get("balancer", {}).get("strategy") == "class_weight":
            class_weights = balancer.compute_class_weights(df_balanced)

        # 7. Train
        engine = ModelEngine(self.cfg)
        meta = engine.train(X, y, class_weights=class_weights)
        engine.save(version=version)

        # 8. Update 'latest' symlink / copy
        self._point_latest(version)

        # 9. Prune old versions
        self._prune_old_versions()

        logger.info(
            "=== Retraining complete → %s | acc=%.3f ===",
            version, meta.get("accuracy", 0),
        )
        return version

    # ------------------------------------------------------------------
    # Manifest helpers
    # ------------------------------------------------------------------
    def _detect_new(self) -> list[str]:
        """Return entries in watch_dir not present in the manifest."""
        current = set(self._list_watch_entries(as_str=True))
        known = self._load_manifest()
        return sorted(current - known)

    def _list_watch_entries(self, as_str: bool = False):
        """
        List all files/dirs in watch_dir (excluding hidden and manifest).
        """
        entries = []
        for item in self.watch_dir.iterdir():
            if item.name.startswith("."):
                continue
            entries.append(str(item) if as_str else item)
        return entries

    def _load_manifest(self) -> set[str]:
        if not self._manifest_path.exists():
            return set()
        try:
            with open(self._manifest_path, encoding="utf-8") as fh:
                data = json.load(fh)
            return set(data.get("processed", []))
        except (json.JSONDecodeError, OSError):
            return set()

    def _update_manifest(self) -> None:
        current = sorted(self._list_watch_entries(as_str=True))
        manifest = {"processed": current, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        with open(self._manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)
        logger.debug("Manifest updated: %d entries.", len(current))

    # ------------------------------------------------------------------
    # Version management
    # ------------------------------------------------------------------
    def _next_version(self) -> str:
        """Determine the next model version number."""
        models_dir = get_path("models_dir")
        existing = sorted(
            [
                d.name
                for d in models_dir.iterdir()
                if d.is_dir() and d.name.startswith(self.version_prefix)
            ]
        )

        if not existing:
            return f"{self.version_prefix}1"

        # Extract the highest version number
        nums = []
        for name in existing:
            try:
                nums.append(int(name[len(self.version_prefix):]))
            except ValueError:
                pass
        next_num = max(nums) + 1 if nums else 1
        return f"{self.version_prefix}{next_num}"

    def _point_latest(self, version: str) -> None:
        """
        Create / update a 'latest' directory (copy, not symlink,
        for cross-platform compatibility).
        """
        models_dir = get_path("models_dir")
        src = models_dir / version
        latest = models_dir / "latest"

        if latest.exists():
            shutil.rmtree(latest)
        shutil.copytree(src, latest)
        logger.info("'latest' pointer updated → %s", version)

    def _prune_old_versions(self) -> None:
        """Remove oldest model versions beyond keep_versions."""
        models_dir = get_path("models_dir")
        versioned = sorted(
            [
                d
                for d in models_dir.iterdir()
                if d.is_dir()
                and d.name.startswith(self.version_prefix)
                and d.name != "latest"
            ],
            key=lambda d: int(d.name[len(self.version_prefix):] or 0),
        )

        while len(versioned) > self.keep_versions:
            oldest = versioned.pop(0)
            shutil.rmtree(oldest)
            logger.info("Pruned old model version: %s", oldest.name)

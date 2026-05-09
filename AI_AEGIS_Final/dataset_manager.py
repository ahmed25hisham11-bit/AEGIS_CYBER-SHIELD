"""
AEGIS AI — dataset_manager.py  [FIXED v2]
==========================================
الإصلاحات:
1. ✅ يقرأ حقل `ranking` في MalDICT (مش بس `behavior`)
2. ✅ Fuzzy label matching — يتعرف على التصنيفات حتى لو مش موجودة في القاموس
3. ✅ min_samples_per_class = 1 افتراضياً (توقف عن رمي كل حاجة)
4. ✅ يطبع تشخيص واضح لو الـ labels كلها unknown
5. ✅ يدعم hash_field = md5 بشكل صحيح
"""

from __future__ import annotations

import csv
import json
import logging
import os
import re
from pathlib import Path
from typing import Any

import pandas as pd

from config import CFG, get_path

logger = logging.getLogger(__name__)

Record = dict[str, Any]

# ─── Fuzzy fallback patterns ────────────────────────────────────────────────
# لو التسمية مش موجودة في config → نحاول نتعرف عليها بالكلمات الدلالية
_FUZZY_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"ransom",        re.I), "ransomware"),
    (re.compile(r"trojan|rat\b",  re.I), "trojan"),
    (re.compile(r"worm",          re.I), "worm"),
    (re.compile(r"adware",        re.I), "adware"),
    (re.compile(r"spyware|keylog|passwordstealer|infostealer",re.I), "spyware"),
    (re.compile(r"rootkit",       re.I), "rootkit"),
    (re.compile(r"dropper",       re.I), "dropper"),
    (re.compile(r"miner|crypto|coinminer",  re.I), "miner"),
    (re.compile(r"botnet|bot\b",  re.I), "botnet"),
    (re.compile(r"backdoor|backd00r",      re.I), "backdoor"),
    (re.compile(r"downloader",    re.I), "trojan"),
    (re.compile(r"virus",         re.I), "virus"),
    (re.compile(r"clean|benign|legit|safe", re.I), "clean"),
    # Additional patterns from actual MalDICT data
    (re.compile(r"blocker|popup|pup",  re.I), "adware"),
    (re.compile(r"proxy|tunnler",  re.I), "trojan"),
    (re.compile(r"packed|packer|sfx", re.I), "trojan"),
    (re.compile(r"loader",  re.I), "trojan"),
    (re.compile(r"generic|suspicious", re.I), "trojan"),  # Default to trojan for suspicious/generic
]


def _fuzzy_normalise(raw: str) -> str | None:
    """محاولة تصنيف التسمية بالـ patterns لو مش في القاموس."""
    for pattern, canonical in _FUZZY_PATTERNS:
        if pattern.search(raw):
            return canonical
    return None


class DatasetManager:
    """
    Unified dataset loading, normalisation and merging layer.

    Usage
    -----
    >>> dm = DatasetManager()
    >>> dm.load_primary()
    >>> df = dm.to_dataframe()
    """

    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or CFG
        self.ds_cfg = self.cfg["dataset"]
        self.mode: str = self.ds_cfg.get("mode", "single_label")
        self._records: list[Record] = []

        self._norm: dict[str, str] = {
            k.lower(): v.lower()
            for k, v in self.ds_cfg.get("label_normalization", {}).items()
        }
        self._unknown = self.ds_cfg.get("unknown_label", "unknown")
        # ✅ FIX: default=1 بدل 10 — لا ترمي classes صغيرة بدون سبب
        self._min_samples = self.ds_cfg.get("min_samples_per_class", 1)

    # ──────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────
    def load_primary(self) -> "DatasetManager":
        """Load the primary MalDICT dataset (JSONL)."""
        path = Path(self.ds_cfg.get("maldict_path", "data/raw/maldict.jsonl"))
        if not path.exists():
            logger.warning("MalDICT file not found at %s — skipping.", path)
            return self
        records = self._load_jsonl(path)
        logger.info("MalDICT: loaded %d records from %s", len(records), path)
        self._records.extend(records)
        return self

    def load_extra(self, source: str | Path) -> "DatasetManager":
        source = Path(source)
        if not source.exists():
            raise FileNotFoundError(f"Dataset source not found: {source}")

        if source.is_dir():
            records = self._load_folder(source)
        elif source.suffix.lower() == ".jsonl":
            records = self._load_jsonl(source)
        elif source.suffix.lower() == ".json":
            records = self._load_json(source)
        elif source.suffix.lower() == ".csv":
            records = self._load_csv(source)
        else:
            raise ValueError(f"Unsupported dataset format: {source.suffix}")

        logger.info("Extra dataset: loaded %d records from %s", len(records), source)
        self._records.extend(records)
        return self

    def merge_clean(self, clean_records: list[Record]) -> "DatasetManager":
        logger.info("Merging %d clean records.", len(clean_records))
        self._records.extend(clean_records)
        return self

    def to_dataframe(self, drop_unknown: bool = True) -> pd.DataFrame:
        """
        Convert internal records to a tidy DataFrame.
        drop_unknown=True بيشيل الـ unknown تلقائيًا (افتراضي True).
        """
        if not self._records:
            logger.warning("No records loaded — returning empty DataFrame.")
            return pd.DataFrame()

        df = pd.DataFrame(self._records)

        if self.mode == "single_label":
            df["label"] = df["label"].apply(self._normalise_single)

            # ✅ FIX: تشخيص مبكر لو كل حاجة unknown
            unknown_pct = (df["label"] == self._unknown).mean()
            if unknown_pct > 0.5:
                logger.warning(
                    "⚠️  %.1f%% of records are 'unknown'! "
                    "Check label_field in config.yaml. "
                    "Current label_field='%s', hash_field='%s'.",
                    unknown_pct * 100,
                    self.ds_cfg.get("label_field", "behavior"),
                    self.ds_cfg.get("hash_field", "sha256"),
                )

            if drop_unknown:
                before = len(df)
                df = df[df["label"] != self._unknown]
                removed = before - len(df)
                if removed:
                    logger.info("Removed %d unknown records.", removed)
        else:
            df["labels"] = df["labels"].apply(
                lambda ls: [self._normalise_single(l) for l in ls]
            )

        # Dedup by hash (try sha256 first, then md5)
        hash_col = "sha256" if "sha256" in df.columns else "md5"
        if hash_col in df.columns:
            df = df.drop_duplicates(subset=[hash_col], keep="first").reset_index(drop=True)

        # 🟢 Keep original multi-class labels (NO binary conversion)
        # The data is malware classification, not clean vs malware
        if self.mode == "single_label":
            dist = df["label"].value_counts().to_dict()
        else:
            dist = "multi-label"

        logger.info("Dataset ready: %d records, distribution=%s", len(df), dist)
        return df

    def apply_grouping(self, df: pd.DataFrame, label_col: str = "label") -> pd.DataFrame:
        """
        Remap fine-grained malware labels to broader groups using config.yaml
        malware_groups.mapping.

        Example: trojan -> Trojan-like, worm -> Network, rootkit -> Stealth

        Parameters
        ----------
        df       : DataFrame with a label column
        label_col: name of the column containing class labels

        Returns
        -------
        New DataFrame with grouped labels (does not modify original)
        """
        groups_cfg = self.cfg.get("malware_groups", {})
        if not groups_cfg.get("enabled", False):
            logger.info("Malware grouping disabled in config -- labels unchanged.")
            return df.copy()

        mapping = groups_cfg.get("mapping", {})
        if not mapping:
            logger.warning("malware_groups.mapping is empty -- labels unchanged.")
            return df.copy()

        # Build reverse lookup: fine_label -> group_name
        reverse_map: dict[str, str] = {}
        for group_name, members in mapping.items():
            for m in members:
                reverse_map[str(m).lower()] = group_name

        out = df.copy()
        original_dist = out[label_col].value_counts().to_dict()

        out[label_col] = out[label_col].apply(
            lambda lbl: reverse_map.get(str(lbl).lower(), lbl)
        )

        new_dist = out[label_col].value_counts().to_dict()
        logger.info(
            "Grouping applied: %d fine classes -> %d groups\nBefore: %s\nAfter:  %s",
            len(original_dist), len(new_dist), original_dist, new_dist,
        )
        return out

    def validate(self, df: pd.DataFrame | None = None) -> dict[str, Any]:
        if df is None:
            df = self.to_dataframe()

        if df.empty:
            return {"status": "empty", "records": 0}

        report: dict[str, Any] = {
            "status": "ok",
            "records": len(df),
            "missing_sha256": int(df.get("sha256", pd.Series()).isna().sum()),
        }

        if self.mode == "single_label":
            vc = df["label"].value_counts().to_dict()
            report["class_distribution"] = vc
            report["num_classes"] = len(vc)
        else:
            from itertools import chain
            from collections import Counter
            all_labels = list(chain.from_iterable(df["labels"]))
            report["class_distribution"] = dict(Counter(all_labels))
            report["num_classes"] = len(report["class_distribution"])

        return report

    # ──────────────────────────────────────────────────────────────────
    # Private loaders
    # ──────────────────────────────────────────────────────────────────
    def _load_jsonl(self, path: Path) -> list[Record]:
        """
        ✅ FIX: يقرأ كل الحقول الممكنة للـ label في MalDICT:
           - behavior  (القديم)
           - ranking   (الجديد — list of [tag, count])
           - tags, category, type, label, family
        """
        hash_field  = self.ds_cfg.get("hash_field", "md5")  # MalDICT uses md5
        label_field = self.ds_cfg.get("label_field", "ranking")  # MalDICT uses ranking

        # الحقول البديلة اللي ممكن تكون فيها الـ labels
        FALLBACK_FIELDS = [
            "ranking", "behavior", "tags",
            "category", "type", "label", "family", "labels",
        ]

        records: list[Record] = []
        unknown_count = 0
        sample_unknown: list[dict] = []  # عينة للتشخيص

        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue

                # ── استخراج الـ hash ──────────────────────────────
                sha = (obj.get(hash_field) or obj.get("md5") or 
                       obj.get("sha256") or obj.get("sha1") or "").strip()
                if not sha:
                    continue

                # ── استخراج الـ labels ────────────────────────────
                raw_labels: list[str] = []
                for field in FALLBACK_FIELDS:
                    val = obj.get(field)
                    if val is None:
                        continue
                    
                    # ranking → [[tag, count], ...] → extract first (highest score)
                    if isinstance(val, list) and val:
                        first_item = val[0]
                        
                        # Check if it's [tag, count] format
                        if isinstance(first_item, (list, tuple)) and len(first_item) >= 1:
                            # Extract all tags from ranking for better coverage
                            raw_labels = [str(item[0]) for item in val if item and len(item) >= 1]
                        else:
                            # Just a simple list
                            raw_labels = [str(v) for v in val if v]
                        
                        if raw_labels:
                            break
                    elif isinstance(val, str) and val:
                        raw_labels = [val]
                        break

                record = self._make_record(sha, raw_labels)
                records.append(record)

                if record.get("label") == self._unknown:
                    unknown_count += 1
                    if len(sample_unknown) < 3:
                        sample_unknown.append({k: obj.get(k) for k in list(obj.keys())[:8]})

        # ── تشخيص لو في مشكلة ─────────────────────────────────────
        if unknown_count > 0 and records:
            pct = unknown_count / len(records) * 100
            logger.info("Unknown/Unmapped labels: %d/%d (%.1f%%)", unknown_count, len(records), pct)
            if pct > 30 and sample_unknown:
                logger.info(
                    "Sample records with unmapped labels:\n%s",
                    json.dumps(sample_unknown, indent=2, ensure_ascii=False)[:800],
                )

        return records

    def _load_json(self, path: Path) -> list[Record]:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        if isinstance(data, dict):
            for envelope_key in ("samples", "data", "records", "entries"):
                if envelope_key in data:
                    data = data[envelope_key]
                    break
            else:
                data = list(data.values()) if data else []

        hash_field  = self.ds_cfg.get("hash_field", "sha256")
        label_field = self.ds_cfg.get("label_field", "behavior")
        records: list[Record] = []
        for obj in data:
            sha = str(obj.get(hash_field, "") or obj.get("sha256", "") or obj.get("md5", "")).strip()
            raw = obj.get(label_field) or obj.get("label") or obj.get("labels") or []
            if isinstance(raw, str):
                raw = [raw]
            if sha:
                records.append(self._make_record(sha, raw))
        return records

    def _load_csv(self, path: Path) -> list[Record]:
        hash_field  = self.ds_cfg.get("hash_field", "sha256")
        label_field = self.ds_cfg.get("label_field", "label")
        records: list[Record] = []

        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames is None:
                return records
            hash_col  = self._find_column(list(reader.fieldnames), [hash_field, "sha256", "hash", "md5"])
            label_col = self._find_column(list(reader.fieldnames), [label_field, "label", "class", "behavior", "type", "family"])

            if not hash_col or not label_col:
                logger.warning("CSV %s missing required columns — skip.", path)
                return records

            for row in reader:
                sha = row[hash_col].strip()
                raw_label = row[label_col].strip()
                raw_labels = [l.strip() for l in raw_label.split("|") if l.strip()]
                if sha and raw_labels:
                    records.append(self._make_record(sha, raw_labels))

        return records

    def _load_folder(self, folder: Path) -> list[Record]:
        records: list[Record] = []
        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for fname in files:
                fpath = Path(root) / fname
                label = fpath.parent.name if fpath.parent != folder else folder.name
                try:
                    sha = self._sha256_file(fpath)
                    records.append(self._make_record(sha, [label]))
                except OSError as exc:
                    logger.debug("Cannot hash %s: %s", fpath, exc)
        return records

    # ──────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────
    def _make_record(self, sha256: str, raw_labels: list[str]) -> Record:
        if self.mode == "single_label":
            label = self._unknown
            for rl in raw_labels:
                normed = self._normalise_single(rl)
                if normed != self._unknown:
                    label = normed
                    break
            return {"sha256": sha256, "label": label}
        else:
            labels = list({self._normalise_single(l) for l in raw_labels})
            return {"sha256": sha256, "labels": labels}

    def _normalise_single(self, raw: str) -> str:
        """
        ✅ FIX: بيجرب 3 طرق:
        1. مطابقة مباشرة في القاموس
        2. Fuzzy pattern matching
        3. Fallback → unknown
        """
        key = raw.strip().lower()
        if not key:
            return self._unknown

        # 1. قاموس مباشر
        if key in self._norm:
            return self._norm[key]

        # 2. Partial match في القاموس (مثلاً "trojandownloader.win32.x" → trojan)
        for norm_key, norm_val in self._norm.items():
            if norm_key in key or key in norm_key:
                return norm_val

        # 3. Fuzzy patterns
        fuzzy = _fuzzy_normalise(key)
        if fuzzy:
            return fuzzy

        # 4. Pass-through known identifier formats (like CVEs)
        if key.startswith("cve_"):
            return key

        # 5. Fallback: Keep unmapped labels for custom datasets (e.g., Packers, Installers)
        # This prevents dropping valuable labels just because they aren't in the generic dictionary.
        if self.ds_cfg.get("keep_unmapped", True):
            return key

        return self._unknown

    @staticmethod
    def _sha256_file(path: Path) -> str:
        import hashlib
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _find_column(fieldnames: list[str], candidates: list[str]) -> str | None:
        lower_map = {f.lower(): f for f in fieldnames}
        for c in candidates:
            if c.lower() in lower_map:
                return lower_map[c.lower()]
        return None

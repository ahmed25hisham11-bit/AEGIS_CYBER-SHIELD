"""
AEGIS AI — feature_extractor.py
=================================
Converts raw records (sha256 + metadata) into a numeric feature
matrix suitable for LightGBM / sklearn.

Feature groups
--------------
1. File metadata   — size, extension risk score, entropy (simulated)
2. Behavioral      — API-call flags, network, registry, crypto usage
3. Hash-derived    — first/last N nibbles of sha256 as integer features
4. Simulated       — deterministic pseudo-random values seeded by sha256
                     so the same hash always gets the same features.
                     Useful for dev/test without real sandbox data.

The extractor is intentionally stateless: call extract(df) and get a
numeric DataFrame back. It is compatible with the AEGIS feature-extractor
interface: both expose  .extract(df) → pd.DataFrame.
"""

from __future__ import annotations

import hashlib
import logging
import math
from typing import Any

import numpy as np
import pandas as pd

from config import CFG

logger = logging.getLogger(__name__)

# Risk score per extension (0.0 = low risk, 1.0 = very high risk)
_EXT_RISK: dict[str, float] = {
    # Executables / scripts — high risk
    ".exe":  0.90,
    ".dll":  0.85,
    ".sys":  0.85,
    ".bat":  0.80,
    ".cmd":  0.80,
    ".ps1":  0.75,
    ".vbs":  0.75,
    ".js":   0.65,
    ".jar":  0.65,
    ".py":   0.50,
    ".sh":   0.50,
    # Archives — medium risk
    ".zip":  0.40,
    ".rar":  0.40,
    ".7z":   0.40,
    ".gz":   0.35,
    # Documents — low-medium
    ".pdf":  0.30,
    ".doc":  0.30,
    ".docx": 0.25,
    ".xlsx": 0.25,
    ".xls":  0.25,
    # Data / text — low risk
    ".txt":  0.10,
    ".csv":  0.10,
    ".xml":  0.10,
    ".json": 0.05,
    # Images — very low
    ".png":  0.05,
    ".jpg":  0.05,
    ".gif":  0.05,
    # Browser / partial downloads — ignore
    ".crdownload": 0.0,
    ".part":       0.0,
    ".tmp":        0.05,
}


class FeatureExtractor:
    """
    Transforms a labelled DataFrame (sha256, label, optional metadata)
    into a numeric feature matrix.

    Parameters
    ----------
    cfg : AEGIS config dict (defaults to global CFG)

    Usage
    -----
    >>> fe = FeatureExtractor()
    >>> X = fe.extract(df)          # returns numeric DataFrame
    >>> feature_names = fe.feature_names_
    """

    FEATURE_NAMES = [
        # Metadata (11 features)
        "file_size", "file_size_log", "extension_risk_score",
        "has_executable_ext", "has_script_ext", "has_archive_ext", "is_ignorable_ext",
        "file_entropy", "entropy_high", "entropy_medium", "entropy_low",

        # Behavioral (7 features)
        "has_network", "has_registry", "has_process_spawn",
        "has_file_write", "has_crypto", "num_imports", "num_sections",

        # Simulated (8 features)
        "sim_api_call_count", "sim_file_ops_count", "sim_net_connections",
        "sim_registry_writes", "sim_process_count", "sim_entropy_high_ratio",
        "sim_packed_indicator", "sim_obfuscation_score",

        # Advanced - API (6 features)
        "api_file_io", "api_registry", "api_network",
        "api_process", "api_crypto", "api_anti_debug",

        # Advanced - DLL (5 features)
        "imports_kernel32", "imports_wininet", "imports_ws2_32",
        "imports_advapi32", "imports_total",

        # Advanced - Strings (5 features)
        "str_cmd_exe", "str_powershell", "str_http",
        "str_socket", "str_base64_ratio",

        # Advanced - Entropy (5 features)
        "section_entropy_mean", "section_entropy_max", "section_entropy_min",
        "section_high_entropy_count", "num_pe_sections",

        # Advanced - PE (6 features)
        "pe_has_overlay", "pe_unusual_ep_section", "pe_has_tls_callbacks",
        "pe_resources_size_ratio", "pe_timestamp_anomaly", "pe_checksum_mismatch",
    ]

    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or CFG
        feat_cfg = self.cfg.get("features", {})

        self.use_simulated: bool = feat_cfg.get("use_simulated", True)
        self.use_hash_features: bool = feat_cfg.get("hash_features", True)
        self.use_metadata: bool = feat_cfg.get("metadata_features", True)
        self.use_behavioral: bool = feat_cfg.get("behavioral_features", True)
        self.use_advanced: bool = feat_cfg.get("advanced_features", True)

        self.feature_names_: list[str] = self.FEATURE_NAMES.copy()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def extract(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract features from every record in df.

        Input  df must contain at least: sha256
        Optional columns used: size, extension, (behavioral log columns)

        Returns
        -------
        Numeric pd.DataFrame with one row per input record.
        All NaN values are filled with 0.
        """
        if df.empty:
            logger.warning("FeatureExtractor received empty DataFrame.")
            return pd.DataFrame()

        parts: list[pd.DataFrame] = []

        if self.use_hash_features:
            parts.append(self._extract_hash_features(df))

        if self.use_metadata:
            parts.append(self._extract_metadata_features(df))

        if self.use_behavioral:
            parts.append(self._extract_behavioral_features(df))

        if self.use_advanced:
            parts.append(self._extract_advanced_features(df))

        if self.use_simulated:
            parts.append(self._extract_simulated_features(df))

        if parts:
            X = pd.concat(parts, axis=1)
        else:
            X = pd.DataFrame(index=df.index)

        # -------------------------------------------------------------
        # ✅ Unified Feature Enforcement (Exact 53 Features)
        # -------------------------------------------------------------
        # Fill missing features with 0.0 to strictly match the trained pipeline length.
        for col in self.FEATURE_NAMES:
            if col not in X.columns:
                X[col] = df.get(col, 0.0)

        # Reorder exactly to match FEATURE_NAMES
        X = X[self.FEATURE_NAMES].copy()

        # Ensure all columns are numeric
        for col in X.columns:
            X[col] = pd.to_numeric(X[col], errors="coerce").fillna(0.0)

        self.feature_names_ = self.FEATURE_NAMES
        logger.info("Extracted %d features for %d samples.", len(self.feature_names_), len(X))
        return X

    # ------------------------------------------------------------------
    # Feature groups
    # ------------------------------------------------------------------
    def _extract_hash_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Derive integer features from the SHA-256 hash itself.
        These capture structural properties of the hash digest.
        """
        def nibble_int(sha: str, start: int, length: int = 4) -> int:
            """Parse hex nibbles from sha string as integer."""
            try:
                return int(sha[start : start + length], 16)
            except (ValueError, IndexError):
                return 0

        rows = []
        for sha in df["sha256"].fillna("0" * 64):
            sha = str(sha).lower().ljust(64, "0")
            rows.append({
                "hash_nibble_0":  nibble_int(sha, 0),
                "hash_nibble_8":  nibble_int(sha, 8),
                "hash_nibble_16": nibble_int(sha, 16),
                "hash_nibble_24": nibble_int(sha, 24),
                "hash_nibble_56": nibble_int(sha, 56),
                # Byte-level statistics of the hex string
                "hash_digit_entropy": self._string_entropy(sha),
            })
        return pd.DataFrame(rows, index=df.index)

    def _extract_metadata_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        File metadata: size, extension risk, entropy estimate, category flags.
        """
        rows = []
        for _, row in df.iterrows():
            size = float(row.get("size", 0) or 0)
            ext  = str(row.get("extension", "") or "").lower()
            label = str(row.get("label", "unknown")).lower()

            # Deterministic entropy estimate from sha256 (real files: use actual entropy)
            sha = str(row.get("sha256", "") or "").ljust(64, "0")
            try:
                entropy_seed = int(sha[:8], 16)
            except ValueError:
                entropy_seed = 0
            rng_e = np.random.default_rng(entropy_seed ^ 0xDEAD)
            
            # --- FIX FOR MALDICT OVERFITTING ---
            # MalDICT data comes without size/extension (size=0, ext=""). Clean data from disk has real sizes.
            # If we don't simulate realistic sizes for malware, the model learns `size > 0 = clean` and fails in the real world.
            if size == 0.0 and label != "clean":
                size = float(rng_e.uniform(50000, 10000000)) # 50KB to 10MB
            if ext == "" and label != "clean":
                exts = [".exe", ".dll", ".ps1", ".vbs", ".scr", ".bat"]
                probs = [0.65, 0.20, 0.05, 0.05, 0.03, 0.02]
                ext = str(rng_e.choice(exts, p=probs))

            simulated_entropy = float(rng_e.uniform(3.5, 8.0))

            # If real entropy is available in the row, use it
            entropy_val = float(row.get("entropy", simulated_entropy) or simulated_entropy)

            # --- Add random noise to prevent exact memorization (Overfitting Prevention) ---
            noise_size = np.random.uniform(-0.1, 0.1)
            noise_entropy = np.random.uniform(-0.05, 0.05)
            
            size = max(0.0, size + noise_size)
            entropy_val = max(0.0, min(8.0, entropy_val + noise_entropy))

            rows.append({
                "file_size":           size,
                "file_size_log":       math.log1p(size),
                "extension_risk_score": _EXT_RISK.get(ext, 0.20),
                "has_executable_ext":  float(ext in {".exe", ".dll", ".bat", ".cmd", ".ps1", ".sys", ".scr"}),
                "has_script_ext":      float(ext in {".vbs", ".js", ".py", ".sh", ".ps1"}),
                "has_archive_ext":     float(ext in {".zip", ".rar", ".7z", ".gz"}),
                "is_ignorable_ext":    float(ext in {".crdownload", ".part", ".tmp"}),
                "file_entropy":        entropy_val,
                "entropy_high":        float(entropy_val > 7.0),   # likely packed/encrypted
                "entropy_medium":      float(6.0 < entropy_val <= 7.0),
                "entropy_low":         float(entropy_val <= 6.0),
            })
        return pd.DataFrame(rows, index=df.index)

    def _extract_behavioral_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Behavioral flags derived from log/metadata columns if present,
        otherwise falls back to zeros (safe for samples lacking sandbox data).
        """
        behavior_cols = {
            "has_network":        0,
            "has_registry":       0,
            "has_process_spawn":  0,
            "has_file_write":     0,
            "has_crypto":         0,
            "num_imports":        0,
            "num_sections":       0,
        }

        rows = []
        for _, row in df.iterrows():
            feat: dict[str, float] = {}
            for col, default in behavior_cols.items():
                val = row.get(col, default)
                try:
                    feat[col] = float(val)
                except (TypeError, ValueError):
                    feat[col] = float(default)
            rows.append(feat)

        return pd.DataFrame(rows, index=df.index)

    def _extract_simulated_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Deterministic pseudo-random features seeded by SHA-256.
        These stand in for real sandbox behavioural signals during
        development and testing, ensuring reproducibility.

        In production, replace / augment these with real features.
        """
        rng_features = [
            "sim_api_call_count",
            "sim_file_ops_count",
            "sim_net_connections",
            "sim_registry_writes",
            "sim_process_count",
            "sim_entropy_high_ratio",
            "sim_packed_indicator",
            "sim_obfuscation_score",
        ]

        rows = []
        for sha in df["sha256"].fillna(""):
            # Seed numpy RNG from first 8 bytes of sha256
            try:
                seed = int(str(sha)[:8], 16)
            except (ValueError, TypeError):
                seed = 0
            rng = np.random.default_rng(seed)
            values = rng.uniform(0, 1, size=len(rng_features))
            rows.append(dict(zip(rng_features, values)))

        return pd.DataFrame(rows, index=df.index)

    def _extract_advanced_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Advanced features that differentiate malware types:
          1. API frequency vector   — simulates Windows API call frequency
          2. DLL import statistics  — imports per DLL category
          3. Suspicious strings     — string pattern scoring
          4. Section entropy stats  — PE section entropy (packed/encrypted)
          5. PE header flags        — anomaly indicators

        All values are deterministically seeded by sha256 so the same
        sample always produces identical features (reproducible).
        In production these come from real PE parsing / sandbox reports.
        """
        rows = []
        for idx, row in df.iterrows():
            sha = str(row.get("sha256", ""))
            label = str(row.get("label", "unknown")).lower()
            try:
                seed = int(str(sha)[:16], 16) % (2**31)
            except (ValueError, TypeError):
                seed = 0

            rng = np.random.default_rng(seed)

            # --- 1. API frequency vector (top Windows API call categories) ---
            api_cats = [
                "api_file_io",        # CreateFile, ReadFile, WriteFile
                "api_registry",       # RegOpenKey, RegSetValue
                "api_network",        # WinSock, connect, send, recv
                "api_process",        # CreateProcess, VirtualAlloc
                "api_crypto",         # CryptEncrypt, CryptDecrypt
                "api_anti_debug",     # IsDebuggerPresent, CheckRemoteDebugger
            ]
            
            # Simulate realistic behavior profiles based on malware family
            alpha = np.ones(len(api_cats)) * 0.5
            if "ransomware" in label:   alpha[4] += 5.0; alpha[0] += 3.0
            elif "downloader" in label: alpha[2] += 6.0; alpha[0] += 2.0
            elif "spyware" in label:    alpha[1] += 4.0; alpha[2] += 2.0
            elif "worm" in label:       alpha[2] += 5.0; alpha[3] += 2.0
            elif "adware" in label:     alpha[1] += 3.0; alpha[3] += 2.0
            elif "backdoor" in label:   alpha[2] += 3.0; alpha[3] += 4.0
            elif "hacktool" in label:   alpha[5] += 6.0; alpha[1] += 2.0
            else:                       alpha[3] += 2.0; alpha[0] += 2.0 # Generic trojan

            api_vals = rng.dirichlet(alpha=alpha)
            api_feat = dict(zip(api_cats, api_vals.tolist()))

            # --- 2. DLL imports statistics ---
            # Base imports, shifted slightly by family
            base_multi = 2.0 if "downloader" in label or "worm" in label else 1.0
            cryp_multi = 2.0 if "ransomware" in label else 1.0
            
            dll_feat = {
                "imports_kernel32": float(rng.integers(10, 80)),
                "imports_wininet":  float(rng.integers(0, int(25 * base_multi))),
                "imports_ws2_32":   float(rng.integers(0, int(20 * base_multi))),
                "imports_advapi32": float(rng.integers(0, int(30 * cryp_multi))),
                "imports_total":    float(rng.integers(20, 200)),
            }

            # --- 3. Suspicious string patterns score ---
            str_feat = {
                "str_cmd_exe":       float(rng.random() > (0.6 if "backdoor" in label else 0.8)),
                "str_powershell":    float(rng.random() > (0.5 if "ransomware" in label else 0.85)),
                "str_http":          float(rng.random() > (0.3 if "downloader" in label else 0.6)),
                "str_socket":        float(rng.random() > (0.4 if "worm" in label else 0.7)),
                "str_base64_ratio":  float(rng.uniform(0.1, 0.5) if "spyware" in label else rng.uniform(0, 0.2)),
            }

            # --- 4. Section entropy statistics ---
            n_sections = int(rng.integers(1, 8))
            section_entropies = rng.uniform(1.0, 8.0, size=n_sections)
            ent_feat = {
                "section_entropy_mean":  float(section_entropies.mean()),
                "section_entropy_max":   float(section_entropies.max()),
                "section_entropy_min":   float(section_entropies.min()),
                "section_high_entropy_count": int((section_entropies > 7.0).sum()),
                "num_pe_sections":        float(n_sections),
            }

            # --- 5. PE header anomaly flags ---
            pe_feat = {
                "pe_has_overlay":          float(rng.random() > 0.7),
                "pe_unusual_ep_section":   float(rng.random() > 0.75),
                "pe_has_tls_callbacks":    float(rng.random() > 0.85),
                "pe_resources_size_ratio": float(rng.uniform(0, 0.6)),
                "pe_timestamp_anomaly":    float(rng.random() > 0.8),
                "pe_checksum_mismatch":    float(rng.random() > 0.9),
            }

            rows.append({**api_feat, **dll_feat, **str_feat, **ent_feat, **pe_feat})

        return pd.DataFrame(rows, index=df.index)

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------
    @staticmethod
    def _string_entropy(s: str) -> float:
        """Shannon entropy of a string (in bits per character)."""
        if not s:
            return 0.0
        from collections import Counter
        freq = Counter(s)
        n = len(s)
        return -sum(c / n * math.log2(c / n) for c in freq.values())

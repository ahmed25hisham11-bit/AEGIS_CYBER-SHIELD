"""
AEGIS AI — balancer.py
=======================
Balances malware vs. clean (and inter-class) sample counts
before model training.

Supported strategies
--------------------
undersample  — randomly reduce the majority class(es) to match the minority
oversample   — repeat minority-class rows (or use SMOTE on numeric features)
class_weight — pass sklearn/lgbm 'class_weight' hint (no row changes)
none         — pass the dataset through unchanged

All strategies are reproducible via random_state.
"""

from __future__ import annotations

import logging
from typing import Literal

import numpy as np
import pandas as pd

from config import CFG

logger = logging.getLogger(__name__)

Strategy = Literal["undersample", "oversample", "class_weight", "smart_undersample", "none"]


class Balancer:
    """
    Balances a labelled DataFrame prior to feature extraction / training.

    Parameters
    ----------
    strategy : one of undersample | oversample | class_weight | none
    target_ratio : float
        Desired ratio of the minority class relative to the majority.
        1.0 → fully balanced. 0.5 → minority gets half the majority count.
    random_state : int
    """

    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or CFG
        bal = self.cfg.get("balancer", {})
        self.strategy: Strategy = bal.get("strategy", "undersample")
        self.target_ratio: float = float(bal.get("target_ratio", 1.0))
        self.random_state: int = int(bal.get("random_state", 42))
        self._oversample_method: str = bal.get("oversample_method", "repeat")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def balance(self, df: pd.DataFrame, label_col: str = "label") -> pd.DataFrame:
        """
        Apply the configured balancing strategy.

        Parameters
        ----------
        df : DataFrame with at least a `label_col` column.
        label_col : name of the class label column.

        Returns
        -------
        Balanced (or annotated) DataFrame.
        """
        if df.empty or label_col not in df.columns:
            logger.warning("Balancer received empty or unlabelled DataFrame — skipping.")
            return df

        counts = df[label_col].value_counts()
        logger.info("Class distribution before balancing:\n%s", counts.to_string())

        if self.strategy == "none":
            logger.info("Balancing strategy=none — dataset unchanged.")
            return df.copy()

        if self.strategy == "class_weight":
            # No row manipulation; caller should use class_weight='balanced'
            # We just log and return unchanged.
            logger.info(
                "Strategy=class_weight — returning unchanged df. "
                "Ensure the model uses class_weight='balanced'."
            )
            return df.copy()

        if self.strategy == "undersample":
            result = self._undersample(df, label_col, counts)
        elif self.strategy == "oversample":
            result = self._oversample(df, label_col, counts)
        elif self.strategy == "smart_undersample":
            result = self._smart_undersample(df, label_col, counts)
        else:
            raise ValueError(f"Unknown balancing strategy: {self.strategy!r}")

        new_counts = result[label_col].value_counts()
        logger.info("Class distribution after balancing:\n%s", new_counts.to_string())
        return result

    def compute_class_weights(self, df: pd.DataFrame, label_col: str = "label") -> dict[str, float]:
        """
        Compute per-class weights (inverse frequency) for use with
        LightGBM / sklearn when strategy='class_weight'.

        Returns dict: { class_label → weight }
        """
        counts = df[label_col].value_counts()
        total = len(df)
        n_classes = len(counts)
        weights = {
            cls: total / (n_classes * cnt)
            for cls, cnt in counts.items()
        }
        logger.info("Computed class weights: %s", weights)
        return weights

    # ------------------------------------------------------------------
    # Strategy implementations
    # ------------------------------------------------------------------
    def _undersample(
        self,
        df: pd.DataFrame,
        label_col: str,
        counts: pd.Series,
    ) -> pd.DataFrame:
        """
        Randomly remove rows from majority classes so that every class
        has at most  ⌊minority_count / target_ratio⌋  samples.
        """
        rng = np.random.default_rng(self.random_state)
        minority_count = counts.min()
        target_count = max(1, int(minority_count / self.target_ratio))

        sampled_parts: list[pd.DataFrame] = []
        for cls, cnt in counts.items():
            subset = df[df[label_col] == cls]
            if cnt > target_count:
                idx = rng.choice(len(subset), size=target_count, replace=False)
                subset = subset.iloc[idx]
                logger.debug("Undersampled '%s': %d → %d", cls, cnt, target_count)
            sampled_parts.append(subset)

        return pd.concat(sampled_parts, ignore_index=True).sample(
            frac=1, random_state=self.random_state
        )

    def _smart_undersample(
        self,
        df: pd.DataFrame,
        label_col: str,
        counts: pd.Series,
    ) -> pd.DataFrame:
        """
        Capped downsampling: each class is reduced to at most its configured cap.
        Classes without a cap are left untouched (unlike regular undersample).
        Caps are read from config  balancer.max_samples_per_class.

        Example config:
            balancer:
              max_samples_per_class:
                trojan-like: 200000
                trojan: 200000
        """
        bal_cfg = self.cfg.get("balancer", {})
        caps: dict[str, int] = {
            str(k).lower(): int(v)
            for k, v in bal_cfg.get("max_samples_per_class", {}).items()
            if int(v) > 0  # -1 means unlimited
        }

        rng = np.random.default_rng(self.random_state)
        sampled_parts: list[pd.DataFrame] = []

        for cls, cnt in counts.items():
            subset = df[df[label_col] == cls]
            cap = caps.get(str(cls).lower(), -1)

            if cap > 0 and cnt > cap:
                idx = rng.choice(len(subset), size=cap, replace=False)
                subset = subset.iloc[idx]
                logger.info(
                    "Smart undersample '%s': %d -> %d (cap=%d)", cls, cnt, cap, cap
                )
            else:
                logger.debug("Smart undersample '%s': kept all %d samples.", cls, cnt)

            sampled_parts.append(subset)

        result = pd.concat(sampled_parts, ignore_index=True).sample(
            frac=1, random_state=self.random_state
        )
        return result

    def _oversample(
        self,
        df: pd.DataFrame,
        label_col: str,
        counts: pd.Series,
    ) -> pd.DataFrame:
        """
        Duplicate (or SMOTE-synthesise) rows in minority classes so
        every class reaches  ⌈majority_count * target_ratio⌉  samples.
        """
        majority_count = counts.max()
        target_count = max(1, int(majority_count * self.target_ratio))

        if self._oversample_method == "smote":
            return self._smote_oversample(df, label_col, target_count)

        # Default: simple repeat sampling
        rng = np.random.default_rng(self.random_state)
        sampled_parts: list[pd.DataFrame] = []
        for cls, cnt in counts.items():
            subset = df[df[label_col] == cls]
            if cnt < target_count:
                n_extra = target_count - cnt
                # Sample with replacement to fill up to target
                extra_idx = rng.choice(len(subset), size=n_extra, replace=True)
                extra = subset.iloc[extra_idx]
                subset = pd.concat([subset, extra], ignore_index=True)
                logger.debug("Oversampled '%s': %d → %d", cls, cnt, target_count)
            sampled_parts.append(subset)

        return pd.concat(sampled_parts, ignore_index=True).sample(
            frac=1, random_state=self.random_state
        )

    def _smote_oversample(
        self,
        df: pd.DataFrame,
        label_col: str,
        target_count: int,
    ) -> pd.DataFrame:
        """
        SMOTE-based oversampling using imbalanced-learn.
        Falls back to repeat-sampling if not installed.
        """
        try:
            from imblearn.over_sampling import SMOTE  # type: ignore
        except ImportError:
            logger.warning(
                "imbalanced-learn not installed — falling back to repeat oversampling."
            )
            counts = df[label_col].value_counts()
            return self._oversample(df, label_col, counts)

        numeric_cols = df.select_dtypes(include="number").columns.tolist()
        if not numeric_cols:
            logger.warning("No numeric columns for SMOTE — using repeat oversampling.")
            counts = df[label_col].value_counts()
            return self._oversample(df, label_col, counts)

        X = df[numeric_cols].fillna(0).values
        y = df[label_col].values

        counts = pd.Series(y).value_counts()
        sampling_strategy = {
            cls: target_count
            for cls, cnt in counts.items()
            if cnt < target_count
        }

        sm = SMOTE(
            sampling_strategy=sampling_strategy,
            random_state=self.random_state,
        )
        X_res, y_res = sm.fit_resample(X, y)

        result = pd.DataFrame(X_res, columns=numeric_cols)
        result[label_col] = y_res
        logger.info("SMOTE oversampling complete: %d → %d rows", len(df), len(result))
        return result

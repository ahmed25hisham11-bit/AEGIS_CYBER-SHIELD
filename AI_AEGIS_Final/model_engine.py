"""
AEGIS AI — model_engine.py
===========================
Trains, evaluates, serialises and loads the malware classification model.

Supported algorithms
--------------------
lightgbm     — gradient-boosted trees (default, best speed/accuracy)
random_forest — sklearn RandomForestClassifier
xgboost      — XGBoost (requires xgboost package)

The engine supports:
  * multi-class  classification (single label per sample)
  * multi-label  classification (multiple labels per sample, one-vs-rest)

Prediction returns a structured JSON-serialisable dict:
  {
    "prediction":  "ransomware",
    "confidence":  0.92,
    "top_k":       [["ransomware", 0.92], ["trojan", 0.05], ["worm", 0.02]]
  }
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report

from config import CFG, get_path

logger = logging.getLogger(__name__)


class ModelEngine:
    """
    Wraps model training, evaluation, persistence and inference.

    Parameters
    ----------
    cfg : AEGIS config dict
    mode : "classification" (single-label) or "multilabel"
    """

    def __init__(self, cfg: dict | None = None, mode: str = "classification") -> None:
        self.cfg = cfg or CFG
        self.mode = mode
        self.model_cfg = self.cfg.get("model", {})
        self.top_k: int = int(self.model_cfg.get("top_k", 3))

        # Set after training
        self.model: Any = None
        self.label_encoder: LabelEncoder | None = None
        self.feature_names: list[str] = []
        self.metadata: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def train(
        self,
        X: pd.DataFrame,
        y: pd.Series,
        class_weights: dict | None = None,
    ) -> dict[str, Any]:
        """
        Fit the model on (X, y).

        Parameters
        ----------
        X : numeric feature DataFrame
        y : Series of string labels
        class_weights : optional { label → weight } dict

        Returns
        -------
        Training metadata dict (also stored in self.metadata)
        """
        if X.empty or y.empty:
            raise ValueError("Cannot train on empty dataset.")

        # Encode string labels → integers
        self.label_encoder = LabelEncoder()
        y_enc = self.label_encoder.fit_transform(y)
        self.feature_names = X.columns.tolist()

        test_size = float(self.model_cfg.get("test_size", 0.2))
        random_state = int(self.model_cfg.get("random_state", 42))

        _, counts = np.unique(y_enc, return_counts=True)
        use_stratify = bool(counts.min() >= 2)
        if not use_stratify:
            logger.warning(
                "train_test_split: stratify disabled (at least one class has < 2 samples)."
            )

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y_enc,
            test_size=test_size,
            random_state=random_state,
            stratify=y_enc if use_stratify else None,
        )

        algorithm = self.model_cfg.get("algorithm", "lightgbm")
        logger.info(
            "Training %s on %d samples (%d features, %d classes).",
            algorithm, len(X_train), X.shape[1], len(self.label_encoder.classes_),
        )

        # --- ✅ 1. اطبع توزيع الداتا في training ---
        from collections import Counter
        dist = Counter(self.label_encoder.inverse_transform(y_train))
        print(f"\n✅ [1] Training Data Distribution: {dist}\n")

        t0 = time.time()
        self.model = self._build_model(algorithm, y, class_weights)
        self.model.fit(X_train, y_train)
        elapsed = time.time() - t0

        # --- ✅ 6.3 اطبع Feature Importance ---
        if hasattr(self.model, "feature_importances_"):
            import pandas as pd
            importances = self.model.feature_importances_
            feature_imp = pd.Series(importances, index=self.feature_names).sort_values(ascending=False)
            logger.info("🔥 Top Feature Importances:\n%s", feature_imp.head(10).to_string())
            print(f"\n🔥 [Debug] Top 10 Features:\n{feature_imp.head(10).to_string()}\n")

        classes_arr = np.asarray(self.label_encoder.classes_)
        cls_lower = {str(c).lower() for c in classes_arr}
        is_binary_clean_malware = len(classes_arr) == 2 and cls_lower == {"clean", "malware"}

        # Evaluation: optional malware-vs-clean threshold only for strict binary setup
        if hasattr(self.model, "predict_proba") and is_binary_clean_malware:
            proba = self.model.predict_proba(X_test)
            malware_idx = int(np.where(classes_arr == "malware")[0][0])
            clean_idx = int(np.where(classes_arr == "clean")[0][0])
            y_pred = np.where(proba[:, malware_idx] >= 0.7, malware_idx, clean_idx)
            logger.info("Evaluation: threshold 0.7 on P(malware) for binary clean/malware model.")
        else:
            y_pred = self.model.predict(X_test)

        # --- ✅ 2. اتأكد من mapping ---
        sample_preds = self.label_encoder.inverse_transform(y_pred[:15])
        print(f"\n✅ [2] Sample Predictions: {sample_preds}\n")

        labels_str = [str(c) for c in self.label_encoder.classes_]

        from sklearn.metrics import confusion_matrix

        if is_binary_clean_malware:
            malware_idx = int(np.where(classes_arr == "malware")[0][0])
            clean_idx = int(np.where(classes_arr == "clean")[0][0])
            cm = confusion_matrix(y_test, y_pred, labels=[clean_idx, malware_idx])
            tn, fp, fn, tp = cm.ravel()
            logger.info("")
            logger.info("=== Confusion (clean vs malware) ===")
            logger.info("TN (clean→clean): %d | FP (clean→malware): %d", tn, fp)
            logger.info("FN (malware→clean): %d | TP (malware→malware): %d", fn, tp)
            logger.info("=====================================\n")

        report = classification_report(
            y_test, y_pred,
            target_names=labels_str,
            output_dict=True,
            zero_division=0,
        )
        logger.info(
            "Training complete in %.1fs. Test accuracy=%.3f.",
            elapsed, report.get("accuracy", 0),
        )

        # ── Rich per-class evaluation ─────────────────────────────────────
        logger.info("\n" + "=" * 65)
        logger.info("  CLASSIFICATION REPORT")
        logger.info("=" * 65)
        logger.info(
            classification_report(
                y_test, y_pred, target_names=labels_str, zero_division=0
            )
        )

        # Highlight classes with low recall
        logger.info("  Per-class RECALL summary:")
        for cls in labels_str:
            r = report.get(cls, {}).get("recall", 0)
            f = report.get(cls, {}).get("f1-score", 0)
            p = report.get(cls, {}).get("precision", 0)
            flag = "  ⚠️ " if r < 0.50 else "  ✅"
            logger.info("    %-20s recall=%.2f  f1=%.2f  prec=%.2f%s", cls, r, f, p, flag)
        logger.info("=" * 65 + "\n")

        # ── Confusion matrix (text) ───────────────────────────────────────
        from sklearn.metrics import confusion_matrix as _cm
        cm = _cm(y_test, y_pred)
        logger.info("Confusion matrix (rows=actual, cols=predicted):")
        header = "  " + "  ".join(f"{c[:6]:>6}" for c in labels_str)
        logger.info(header)
        for i, row_vals in enumerate(cm):
            row_str = f"{labels_str[i][:6]:>6}  " + "  ".join(f"{v:>6}" for v in row_vals)
            logger.info(row_str)

        self.metadata = {
            "algorithm": algorithm,
            "n_samples_train": int(len(X_train)),
            "n_samples_test": int(len(X_test)),
            "n_features": int(X.shape[1]),
            "num_classes": len(labels_str),
            "classes": labels_str,
            "accuracy": float(report.get("accuracy", 0)),
            "training_seconds": round(elapsed, 2),
            "feature_names": self.feature_names,
            "per_class_metrics": {
                cls: {
                    "precision": round(report.get(cls, {}).get("precision", 0), 4),
                    "recall": round(report.get(cls, {}).get("recall", 0), 4),
                    "f1_score": round(report.get(cls, {}).get("f1-score", 0), 4),
                    "support": int(report.get(cls, {}).get("support", 0)),
                }
                for cls in labels_str
            },
            "macro_avg": {
                "precision": round(report.get("macro avg", {}).get("precision", 0), 4),
                "recall": round(report.get("macro avg", {}).get("recall", 0), 4),
                "f1_score": round(report.get("macro avg", {}).get("f1-score", 0), 4),
            },
        }
        return self.metadata


    # ------------------------------------------------------------------
    # Prediction
    # ------------------------------------------------------------------
    def predict(self, X: pd.DataFrame) -> list[dict[str, Any]]:
        """
        Predict for one or more samples.

        Returns
        -------
        List of prediction dicts (one per row in X):
        {
            "prediction": "ransomware",
            "confidence": 0.92,
            "top_k": [["ransomware", 0.92], ["trojan", 0.05], ...]
        }
        """
        self._assert_ready()
        X = self._align_features(X)

        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(X)
        else:
            # Fallback: one-hot from hard prediction
            preds = self.model.predict(X)
            n_cls = len(self.label_encoder.classes_)
            proba = np.zeros((len(X), n_cls))
            for i, p in enumerate(preds):
                proba[i, p] = 1.0

        results: list[dict[str, Any]] = []
        k = min(self.top_k, len(self.label_encoder.classes_))

        classes_arr = np.asarray(self.label_encoder.classes_)
        cls_lower = {str(c).lower() for c in classes_arr}
        is_binary_clean_malware = len(classes_arr) == 2 and cls_lower == {"clean", "malware"}

        for row_proba in proba:
            top_idx = np.argsort(row_proba)[::-1][:k]

            if is_binary_clean_malware:
                malware_idx = int(np.where(classes_arr == "malware")[0][0])
                clean_idx = int(np.where(classes_arr == "clean")[0][0])
                pred_idx = malware_idx if row_proba[malware_idx] >= 0.7 else clean_idx
                pred_label = str(classes_arr[pred_idx])
                pred_score = float(row_proba[pred_idx])
            else:
                pred_label = str(classes_arr[top_idx[0]])
                pred_score = float(row_proba[top_idx[0]])

            results.append({
                "prediction": pred_label,
                "confidence": round(float(pred_score), 4),
                "top_k": [
                    [str(classes_arr[i]), round(float(row_proba[i]), 4)]
                    for i in top_idx
                ],
            })
        return results

    def predict_single(self, features: dict[str, Any]) -> dict[str, Any]:
        """Convenience wrapper for a single sample dict."""
        df = pd.DataFrame([features])
        return self.predict(df)[0]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save(self, version: str = "model_v1") -> Path:
        """
        Save model, label encoder and metadata to models/<version>/.

        Returns the directory path.
        """
        self._assert_ready()
        models_dir = get_path("models_dir")
        out_dir = models_dir / version
        out_dir.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.model, out_dir / "model.joblib")
        joblib.dump(self.label_encoder, out_dir / "label_encoder.joblib")

        meta_path = out_dir / "metadata.json"
        with open(meta_path, "w", encoding="utf-8") as fh:
            json.dump(self.metadata, fh, indent=2)

        # Save feature list for inference-time alignment
        features_path = out_dir / "features.json"
        with open(features_path, "w", encoding="utf-8") as fh:
            json.dump(self.feature_names, fh, indent=2)

        # Save detailed classification report if available
        if self.metadata.get("per_class_metrics"):
            report_path = out_dir / "classification_report.json"
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "accuracy": self.metadata.get("accuracy"),
                        "macro_avg": self.metadata.get("macro_avg", {}),
                        "per_class": self.metadata.get("per_class_metrics", {}),
                    },
                    fh, indent=2,
                )
            logger.info("Classification report saved to %s", report_path)

        logger.info("Model saved to %s", out_dir)
        return out_dir

    def load(self, version: str = "model_v1") -> "ModelEngine":
        """Load a previously saved model version."""
        models_dir = get_path("models_dir")
        out_dir = models_dir / version

        model_path = out_dir / "model.joblib"
        enc_path = out_dir / "label_encoder.joblib"
        meta_path = out_dir / "metadata.json"
        feat_path = out_dir / "features.json"

        for p in (model_path, enc_path):
            if not p.exists():
                raise FileNotFoundError(f"Model file not found: {p}")

        self.model = joblib.load(model_path)
        self.label_encoder = joblib.load(enc_path)

        if meta_path.exists():
            with open(meta_path, encoding="utf-8") as fh:
                self.metadata = json.load(fh)

        if feat_path.exists():
            with open(feat_path, encoding="utf-8") as fh:
                self.feature_names = json.load(fh)

        logger.info("Loaded model from %s", out_dir)
        return self

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _build_model(
        self,
        algorithm: str,
        y: pd.Series,
        class_weights: dict | None,
    ) -> Any:
        """Instantiate and return the selected sklearn-compatible model."""

        if algorithm == "lightgbm":
            try:
                import lightgbm as lgb  # type: ignore
            except ImportError:
                raise ImportError("lightgbm not installed. Run: pip install lightgbm")
            params = dict(self.model_cfg.get("lightgbm_params", {}))
            # class_weight kwarg accepts 'balanced' or dict {class_idx: weight}
            if class_weights:
                # LightGBM uses sample_weight during fit, not class_weight param
                params.pop("class_weight", None)
            return lgb.LGBMClassifier(**params)

        if algorithm == "random_forest":
            from sklearn.ensemble import RandomForestClassifier
            return RandomForestClassifier(
                n_estimators=300,
                class_weight="balanced" if not class_weights else class_weights,
                random_state=int(self.model_cfg.get("random_state", 42)),
                n_jobs=-1,
            )

        if algorithm == "xgboost":
            try:
                from xgboost import XGBClassifier  # type: ignore
            except ImportError:
                raise ImportError("xgboost not installed. Run: pip install xgboost")
            return XGBClassifier(
                n_estimators=300,
                use_label_encoder=False,
                eval_metric="mlogloss",
                random_state=int(self.model_cfg.get("random_state", 42)),
                n_jobs=-1,
            )

        raise ValueError(f"Unsupported algorithm: {algorithm!r}")

    def _align_features(self, X: pd.DataFrame) -> pd.DataFrame:
        """
        Ensure X has exactly the columns seen during training,
        in the correct order, filling missing columns with 0.
        """
        if not self.feature_names:
            return X
        for col in self.feature_names:
            if col not in X.columns:
                X = X.copy()
                X[col] = 0.0
        return X[self.feature_names]

    def _assert_ready(self) -> None:
        if self.model is None or self.label_encoder is None:
            raise RuntimeError(
                "Model not trained or loaded. Call train() or load() first."
            )

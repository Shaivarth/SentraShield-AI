"""Real-time URL classification and SHAP feature attribution explainer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import shap

from ml_pipeline.feature_extraction import (
    FEATURE_LABELS,
    FEATURE_NAMES,
    extract_url_features,
)
from ml_pipeline.train import ARTIFACTS_DIR, train_and_evaluate


class URLThreatPredictor:
    """Loads the best trained URL model and provides SHAP explanations per scan."""

    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR) -> None:
        self.artifacts_dir = artifacts_dir
        self.model_path = artifacts_dir / "best_model.joblib"
        self.metrics_path = artifacts_dir / "model_metrics.json"
        self.model_name: str = ""
        self.model: Any = None
        self.feature_names: List[str] = FEATURE_NAMES
        self.explainer: Any = None
        self.metrics_summary: Dict[str, Any] = {}
        self._load_or_train()

    def _load_or_train(self) -> None:
        if not self.model_path.exists() or not self.metrics_path.exists():
            train_and_evaluate()

        bundle = joblib.load(self.model_path)
        self.model_name = bundle["model_name"]
        self.model = bundle["model"]
        self.feature_names = bundle.get("feature_names", FEATURE_NAMES)
        background_records = bundle.get("background_sample", [])
        background_df = pd.DataFrame(background_records, columns=self.feature_names)
        self.metrics_summary = json.loads(self.metrics_path.read_text(encoding="utf-8"))
        self.explainer = self._build_explainer(background_df)

    def _build_explainer(self, background_df: pd.DataFrame) -> Any:
        try:
            if self.model_name in {"XGBoost", "Random Forest"}:
                return shap.TreeExplainer(self.model)
            if self.model_name == "Logistic Regression" and hasattr(self.model, "named_steps"):
                scaler = self.model.named_steps["scaler"]
                clf = self.model.named_steps["clf"]
                scaled_bg = scaler.transform(background_df)
                return shap.LinearExplainer(clf, scaled_bg)
        except Exception:
            return None
        return None

    def _compute_shap_values(self, features_df: pd.DataFrame) -> np.ndarray:
        """Return 1D SHAP array aligned with self.feature_names for class 1 (malicious)."""
        if self.explainer is not None:
            try:
                if self.model_name == "Logistic Regression" and hasattr(self.model, "named_steps"):
                    scaled = self.model.named_steps["scaler"].transform(features_df)
                    raw_shap = self.explainer.shap_values(scaled)
                else:
                    raw_shap = self.explainer.shap_values(features_df)

                # Handle different SHAP output shapes across tree/linear/sklearn versions
                if isinstance(raw_shap, list):
                    arr = np.asarray(raw_shap[1] if len(raw_shap) > 1 else raw_shap[0])
                else:
                    arr = np.asarray(raw_shap)

                if arr.ndim == 3:
                    # (n_samples, n_features, n_classes)
                    return arr[0, :, 1]
                if arr.ndim == 2:
                    return arr[0]
                if arr.ndim == 1:
                    return arr
            except Exception:
                pass

        # Deterministic fallback: feature importance / coefficient magnitude
        if hasattr(self.model, "feature_importances_"):
            importances = np.asarray(self.model.feature_importances_, dtype=float)
            vals = features_df.iloc[0].to_numpy(dtype=float)
            return importances * np.sign(vals + 1e-9)
        if hasattr(self.model, "named_steps") and hasattr(self.model.named_steps.get("clf"), "coef_"):
            coef = self.model.named_steps["clf"].coef_[0]
            scaled = self.model.named_steps["scaler"].transform(features_df)[0]
            return coef * scaled
        return np.zeros(len(self.feature_names), dtype=float)

    def predict(self, url: str, top_k: int = 6) -> Dict[str, Any]:
        """Classify URL and return confidence, raw features, and top SHAP contributors."""
        features = extract_url_features(url)
        df = pd.DataFrame([features], columns=self.feature_names)

        probs = self.model.predict_proba(df)[0]
        malicious_prob = float(probs[1])
        benign_prob = float(probs[0])
        is_malicious = malicious_prob >= 0.5
        predicted_class = "malicious" if is_malicious else "benign"
        confidence_score = malicious_prob if is_malicious else benign_prob

        shap_vals = self._compute_shap_values(df)
        contributions = []
        for idx, name in enumerate(self.feature_names):
            sv = float(shap_vals[idx])
            contributions.append(
                {
                    "feature": name,
                    "label": FEATURE_LABELS.get(name, name),
                    "value": round(float(features[name]), 4),
                    "shap_value": round(sv, 4),
                    "impact": "increases_risk" if sv >= 0 else "reduces_risk",
                }
            )

        contributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)

        return {
            "url": url,
            "predicted_class": predicted_class,
            "confidence_score": round(confidence_score, 4),
            "malicious_probability": round(malicious_prob, 4),
            "model_used": self.model_name,
            "features": {k: round(float(v), 4) for k, v in features.items()},
            "shap_explanations": contributions[:top_k],
        }

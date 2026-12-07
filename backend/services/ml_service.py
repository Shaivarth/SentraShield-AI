"""ML service wrapping the ml_pipeline URLThreatPredictor for FastAPI inference."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Dict

from ml_pipeline.predictor import URLThreatPredictor


@lru_cache(maxsize=1)
def get_predictor() -> URLThreatPredictor:
    """Lazily initialize and cache the trained URLThreatPredictor singleton."""
    return URLThreatPredictor()


def scan_url_with_xai(url: str, top_k: int = 6) -> Dict[str, Any]:
    """Run ML prediction and SHAP feature explanation for a URL."""
    predictor = get_predictor()
    return predictor.predict(url=url, top_k=top_k)


def get_trained_model_metrics() -> Dict[str, Any]:
    """Return comparison metrics for all evaluated ML models."""
    predictor = get_predictor()
    return predictor.metrics_summary

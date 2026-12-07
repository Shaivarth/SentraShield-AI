"""Schemas for live URL scanning and SHAP feature attribution."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List

from pydantic import BaseModel, ConfigDict, Field


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class ShapContribution(BaseModel):
    feature: str
    label: str
    value: float
    shap_value: float
    impact: str


class URLScanResponse(BaseModel):
    id: int
    url: str
    domain: str
    predicted_class: str
    confidence_score: float
    malicious_probability: float
    risk_score: float
    risk_level: str
    recommended_action: str
    model_used: str
    features: Dict[str, float]
    shap_explanations: List[ShapContribution]
    created_at: datetime


class URLHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    domain: str
    predicted_class: str
    confidence_score: float
    risk_score: float
    risk_level: str
    recommended_action: str
    model_used: str
    created_at: datetime

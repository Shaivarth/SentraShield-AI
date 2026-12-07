"""Schemas for SOC dashboard KPIs, Recharts series, ML models, and system logs."""

from __future__ import annotations

from datetime import datetime
from typing import List

from pydantic import BaseModel, ConfigDict

from backend.schemas.events import CorrelatedIncidentOut, SecurityEventOut, ThreatAlertOut


class KPISummary(BaseModel):
    total_analysed_events: int
    detected_threats: int
    correlated_incidents: int
    model_accuracy: float
    best_model_name: str
    active_db_backend: str


class ThreatDistributionItem(BaseModel):
    name: str
    value: int


class RiskLevelCountItem(BaseModel):
    level: str
    count: int


class TrendPointItem(BaseModel):
    date: str
    analysed_events: int
    detected_threats: int


class ModelResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    model_name: str
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    roc_auc: float
    is_best: bool
    dataset_name: str
    trained_at: datetime


class SystemLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    actor: str
    action: str
    category: str
    level: str
    details: str
    created_at: datetime


class DashboardOverviewResponse(BaseModel):
    kpis: KPISummary
    threat_distribution: List[ThreatDistributionItem]
    risk_level_overview: List[RiskLevelCountItem]
    seven_day_trend: List[TrendPointItem]
    recent_events: List[SecurityEventOut]
    correlated_incidents: List[CorrelatedIncidentOut]
    recent_alerts: List[ThreatAlertOut]
    system_logs: List[SystemLogOut]

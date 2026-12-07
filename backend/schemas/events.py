"""Schemas for security event ingestion, correlation incidents, alerts, and simulator."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "phishing_message",
    "malicious_url",
    "suspicious_login",
    "unusual_transaction",
]


class EventIngestRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=128)
    event_type: EventType
    source_ip: Optional[str] = Field(default=None, max_length=64)
    domain: Optional[str] = Field(default=None, max_length=255)
    url: Optional[str] = Field(default=None, max_length=2048)
    confidence_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    payload: Dict[str, Any] = Field(default_factory=dict)
    timestamp: Optional[datetime] = None


class SecurityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: str
    event_type: str
    source_ip: Optional[str]
    domain: Optional[str]
    url: Optional[str]
    payload_json: Dict[str, Any]
    confidence_score: float
    base_severity: float
    risk_score: float
    risk_level: str
    recommended_action: str
    timestamp: datetime
    incident_id: Optional[int]


class RiskBreakdownOut(BaseModel):
    confidence_component: float
    severity_component: float
    sequence_multiplier: float
    final_risk_score: float
    risk_level: str
    recommended_action: str
    rationale: str


class CorrelatedIncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    subject_user_id: str
    chain_summary: str
    attack_stages_json: List[str]
    shared_indicators_json: List[str]
    event_count: int
    combined_risk_score: float
    risk_level: str
    recommended_action: str
    window_start: datetime
    window_end: datetime
    status: str
    created_at: datetime
    updated_at: datetime
    events: List[SecurityEventOut] = Field(default_factory=list)


class EventIngestResponse(BaseModel):
    event: SecurityEventOut
    risk_assessment: RiskBreakdownOut
    incident: Optional[CorrelatedIncidentOut] = None
    alert_created: bool


class ThreatAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    severity: str
    status: str
    risk_score: float
    recommended_action: str
    event_id: Optional[int]
    incident_id: Optional[int]
    created_at: datetime


class IncidentStatusUpdateRequest(BaseModel):
    status: Literal["open", "investigating", "resolved"]


class SimulationStageResult(BaseModel):
    stage_number: int
    event_type: str
    event_id: int
    event_risk_score: float
    incident_risk_score: float
    risk_level: str
    recommended_action: str


class AttackSimulationResponse(BaseModel):
    target_user_id: str
    incident: CorrelatedIncidentOut
    stages: List[SimulationStageResult]
    message: str

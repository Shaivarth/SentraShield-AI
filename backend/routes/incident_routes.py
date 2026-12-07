"""Correlated incidents and threat alert triage endpoints."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, joinedload

from backend.auth.dependencies import get_current_user, require_roles
from backend.database import get_db
from backend.models.correlated_incident import CorrelatedIncident
from backend.models.system_log import SystemLog
from backend.models.threat_alert import ThreatAlert
from backend.models.user import User
from backend.schemas.events import (
    CorrelatedIncidentOut,
    IncidentStatusUpdateRequest,
    ThreatAlertOut,
)

router = APIRouter(prefix="/api", tags=["Incidents & Threat Alerts"])


@router.get("/incidents", response_model=List[CorrelatedIncidentOut])
def list_incidents(
    limit: int = 30,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[CorrelatedIncidentOut]:
    rows = (
        db.query(CorrelatedIncident)
        .options(joinedload(CorrelatedIncident.events))
        .order_by(CorrelatedIncident.updated_at.desc())
        .limit(min(limit, 100))
        .all()
    )
    return [CorrelatedIncidentOut.model_validate(r) for r in rows]


@router.patch("/incidents/{incident_id}/status", response_model=CorrelatedIncidentOut)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
) -> CorrelatedIncidentOut:
    incident = (
        db.query(CorrelatedIncident)
        .options(joinedload(CorrelatedIncident.events))
        .filter(CorrelatedIncident.id == incident_id)
        .first()
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found.",
        )
    incident.status = payload.status
    db.add(
        SystemLog(
            actor=current_user.username,
            action="Incident Status Updated",
            category="correlation",
            level="INFO",
            details=f"Incident #{incident.id} status changed to '{payload.status}'.",
        )
    )
    db.commit()
    db.refresh(incident)
    return CorrelatedIncidentOut.model_validate(incident)


@router.get("/alerts", response_model=List[ThreatAlertOut])
def list_alerts(
    limit: int = 40,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[ThreatAlertOut]:
    rows = (
        db.query(ThreatAlert)
        .order_by(ThreatAlert.created_at.desc())
        .limit(min(limit, 100))
        .all()
    )
    return [ThreatAlertOut.model_validate(r) for r in rows]


@router.patch("/alerts/{alert_id}/status", response_model=ThreatAlertOut)
def update_alert_status(
    alert_id: int,
    payload: IncidentStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
) -> ThreatAlertOut:
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found.",
        )
    alert.status = payload.status
    db.add(
        SystemLog(
            actor=current_user.username,
            action="Alert Status Updated",
            category="risk_engine",
            level="INFO",
            details=f"Alert #{alert.id} status changed to '{payload.status}'.",
        )
    )
    db.commit()
    db.refresh(alert)
    return ThreatAlertOut.model_validate(alert)

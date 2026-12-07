"""Security event ingestion and multi-stage attack simulator endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.auth.dependencies import get_current_user, require_roles
from backend.database import get_db
from backend.models.security_event import SecurityEvent
from backend.models.user import User
from backend.schemas.events import (
    AttackSimulationResponse,
    EventIngestRequest,
    EventIngestResponse,
    SecurityEventOut,
)
from backend.services.event_service import (
    ingest_security_event,
    simulate_multi_stage_attack,
)

router = APIRouter(prefix="/api/events", tags=["Security Events & Simulator"])


@router.post("/ingest", response_model=EventIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: EventIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
) -> EventIngestResponse:
    return ingest_security_event(
        db=db,
        req=payload,
        actor=current_user.username,
        analyzed_by_user_id=current_user.id,
    )


@router.get("", response_model=List[SecurityEventOut])
def list_events(
    limit: int = 50,
    user_id: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[SecurityEventOut]:
    query = db.query(SecurityEvent)
    if user_id:
        query = query.filter(SecurityEvent.user_id == user_id)
    rows = query.order_by(SecurityEvent.timestamp.desc()).limit(min(limit, 200)).all()
    return [SecurityEventOut.model_validate(r) for r in rows]


@router.post("/simulate-attack", response_model=AttackSimulationResponse)
def run_attack_simulation(
    target_user_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
) -> AttackSimulationResponse:
    return simulate_multi_stage_attack(
        db=db,
        actor=current_user.username,
        target_user_id=target_user_id,
        analyzed_by_user_id=current_user.id,
    )

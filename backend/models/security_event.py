"""SecurityEvent ORM model representing ingested telemetry events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    payload_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    base_severity: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), default="Low", nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), default="Allow", nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("correlated_incidents.id", ondelete="SET NULL"), nullable=True
    )

    incident = relationship("CorrelatedIncident", back_populates="events")


SecurityEvents = SecurityEvent

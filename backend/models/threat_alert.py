"""ThreatAlert ORM model for generated SOC alerts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.database import Base


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("correlated_incidents.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


ThreatAlerts = ThreatAlert

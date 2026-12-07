"""CorrelatedIncident ORM model linking multi-stage attack chains."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


class CorrelatedIncident(Base):
    __tablename__ = "correlated_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    subject_user_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    chain_summary: Mapped[str] = mapped_column(Text, nullable=False)
    attack_stages_json: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    shared_indicators_json: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    combined_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), default="Low", nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), default="Allow", nullable=False)
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    events = relationship(
        "SecurityEvent",
        back_populates="incident",
        order_by="SecurityEvent.timestamp",
    )


CorrelatedIncidents = CorrelatedIncident

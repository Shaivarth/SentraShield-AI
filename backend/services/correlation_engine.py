"""Threat Correlation Engine grouping user_id events and linking shared indicators."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional, Set
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from backend.config import settings
from backend.models.correlated_incident import CorrelatedIncident
from backend.models.risk_assessment import RiskAssessment
from backend.models.security_event import SecurityEvent
from backend.models.system_log import SystemLog
from backend.services.risk_engine import (
    STAGE_DISPLAY_NAMES,
    RiskScoreResult,
    score_correlated_incident,
)


def as_utc(dt: datetime) -> datetime:
    """Normalize naive/aware datetimes to UTC for safe SQLite & PostgreSQL comparisons."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_domain_from_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    target = url if "://" in url else f"http://{url}"
    host = urlparse(target).netloc.lower().split("@")[-1].split(":")[0]
    return host or None


def _collect_shared_indicators(events: List[SecurityEvent]) -> List[str]:
    """Identify indicators (IPs/domains) appearing across multiple events or shared context."""
    ip_counts: dict[str, int] = {}
    domain_counts: dict[str, int] = {}
    all_indicators: Set[str] = set()

    for ev in events:
        if ev.source_ip:
            ip_counts[ev.source_ip] = ip_counts.get(ev.source_ip, 0) + 1
        dom = ev.domain or extract_domain_from_url(ev.url)
        if dom:
            domain_counts[dom] = domain_counts.get(dom, 0) + 1

    for ip, cnt in ip_counts.items():
        if cnt >= 2:
            all_indicators.add(f"ip:{ip}")
    for dom, cnt in domain_counts.items():
        if cnt >= 2:
            all_indicators.add(f"domain:{dom}")

    if not all_indicators:
        # Include primary observed indicators when chain spans same user within time window
        for ev in events:
            if ev.source_ip:
                all_indicators.add(f"ip:{ev.source_ip}")
            dom = ev.domain or extract_domain_from_url(ev.url)
            if dom:
                all_indicators.add(f"domain:{dom}")

    return sorted(all_indicators)


def correlate_event(
    db: Session,
    new_event: SecurityEvent,
    window_minutes: Optional[int] = None,
) -> tuple[Optional[CorrelatedIncident], Optional[RiskScoreResult]]:
    """Group events sharing user_id within the configured window and link indicators."""
    win_mins = window_minutes or settings.CORRELATION_WINDOW_MINUTES
    event_ts = as_utc(new_event.timestamp)
    window_cutoff = event_ts - timedelta(minutes=win_mins)
    window_upper = event_ts + timedelta(minutes=win_mins)

    # Fetch candidate events for the same user_id inside the correlation window
    candidates = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.user_id == new_event.user_id)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    window_events = [
        ev
        for ev in candidates
        if window_cutoff <= as_utc(ev.timestamp) <= window_upper
    ]

    if len(window_events) < 2:
        return None, None

    # Reuse existing incident if any event in this window is already linked
    existing_incident: Optional[CorrelatedIncident] = None
    for ev in window_events:
        if ev.incident_id is not None:
            existing_incident = (
                db.query(CorrelatedIncident)
                .filter(CorrelatedIncident.id == ev.incident_id)
                .first()
            )
            if existing_incident is not None:
                break

    stages = [STAGE_DISPLAY_NAMES.get(ev.event_type, ev.event_type) for ev in window_events]
    chain_summary = " -> ".join(stages)
    shared_indicators = _collect_shared_indicators(window_events)

    risk_result = score_correlated_incident(
        event_risks=[ev.risk_score for ev in window_events],
        event_confidences=[ev.confidence_score for ev in window_events],
        event_types=[ev.event_type for ev in window_events],
        shared_indicators=shared_indicators,
    )

    win_start = min(as_utc(ev.timestamp) for ev in window_events)
    win_end = max(as_utc(ev.timestamp) for ev in window_events)

    if existing_incident is None:
        incident = CorrelatedIncident(
            subject_user_id=new_event.user_id,
            chain_summary=chain_summary,
            attack_stages_json=stages,
            shared_indicators_json=shared_indicators,
            event_count=len(window_events),
            combined_risk_score=risk_result.final_risk_score,
            risk_level=risk_result.risk_level,
            recommended_action=risk_result.recommended_action,
            window_start=win_start,
            window_end=win_end,
            status="open",
        )
        db.add(incident)
        db.flush()
    else:
        incident = existing_incident
        incident.chain_summary = chain_summary
        incident.attack_stages_json = stages
        incident.shared_indicators_json = shared_indicators
        incident.event_count = len(window_events)
        incident.combined_risk_score = risk_result.final_risk_score
        incident.risk_level = risk_result.risk_level
        incident.recommended_action = risk_result.recommended_action
        incident.window_start = win_start
        incident.window_end = win_end
        incident.updated_at = datetime.now(timezone.utc)

    for ev in window_events:
        ev.incident_id = incident.id

    db.add(
        RiskAssessment(
            target_type="incident",
            target_id=incident.id,
            confidence_component=risk_result.confidence_component,
            severity_component=risk_result.severity_component,
            sequence_multiplier=risk_result.sequence_multiplier,
            final_risk_score=risk_result.final_risk_score,
            risk_level=risk_result.risk_level,
            recommended_action=risk_result.recommended_action,
            rationale=risk_result.rationale,
        )
    )

    db.add(
        SystemLog(
            actor="correlation_engine",
            action="Incident Correlated" if existing_incident is None else "Incident Escalated",
            category="correlation",
            level="CRITICAL" if risk_result.risk_level == "Critical" else "WARNING",
            details=(
                f"Incident #{incident.id} for {new_event.user_id}: {chain_summary} | "
                f"Risk={risk_result.final_risk_score:.2f} ({risk_result.recommended_action})"
            ),
        )
    )

    return incident, risk_result

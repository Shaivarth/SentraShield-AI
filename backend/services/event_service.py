"""End-to-end event ingestion, alert generation, and multi-stage attack simulator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from backend.models.correlated_incident import CorrelatedIncident
from backend.models.risk_assessment import RiskAssessment
from backend.models.security_event import SecurityEvent
from backend.models.system_log import SystemLog
from backend.models.threat_alert import ThreatAlert
from backend.schemas.events import (
    AttackSimulationResponse,
    EventIngestRequest,
    EventIngestResponse,
    RiskBreakdownOut,
    SimulationStageResult,
)
from backend.services.correlation_engine import (
    correlate_event,
    extract_domain_from_url,
)
from backend.services.ml_service import scan_url_with_xai
from backend.services.risk_engine import (
    EVENT_SEVERITY_WEIGHTS,
    STAGE_DISPLAY_NAMES,
    score_security_event,
)

DEFAULT_CONFIDENCE_BY_TYPE: dict[str, float] = {
    "phishing_message": 0.72,
    "malicious_url": 0.82,
    "suspicious_login": 0.85,
    "unusual_transaction": 0.92,
}


def ingest_security_event(
    db: Session,
    req: EventIngestRequest,
    actor: str = "api",
    analyzed_by_user_id: Optional[int] = None,
) -> EventIngestResponse:
    """Ingest a security event, run ML URL scoring if applicable, correlate, and score risk."""
    resolved_domain = req.domain or extract_domain_from_url(req.url)
    confidence = req.confidence_score
    enriched_payload = dict(req.payload or {})

    if req.event_type == "malicious_url" and req.url and confidence is None:
        ml_res = scan_url_with_xai(req.url)
        confidence = ml_res["malicious_probability"]
        enriched_payload["ml_predicted_class"] = ml_res["predicted_class"]
        enriched_payload["model_used"] = ml_res["model_used"]
        enriched_payload["shap_explanations"] = ml_res["shap_explanations"]

    if confidence is None:
        confidence = DEFAULT_CONFIDENCE_BY_TYPE.get(req.event_type, 0.70)

    event_risk = score_security_event(req.event_type, confidence)
    event_ts = req.timestamp or datetime.now(timezone.utc)

    event = SecurityEvent(
        user_id=req.user_id,
        event_type=req.event_type,
        source_ip=req.source_ip,
        domain=resolved_domain,
        url=req.url,
        payload_json=enriched_payload,
        confidence_score=round(confidence, 4),
        base_severity=EVENT_SEVERITY_WEIGHTS.get(req.event_type, 0.5),
        risk_score=event_risk.final_risk_score,
        risk_level=event_risk.risk_level,
        recommended_action=event_risk.recommended_action,
        timestamp=event_ts,
    )
    db.add(event)
    db.flush()

    db.add(
        RiskAssessment(
            target_type="event",
            target_id=event.id,
            confidence_component=event_risk.confidence_component,
            severity_component=event_risk.severity_component,
            sequence_multiplier=event_risk.sequence_multiplier,
            final_risk_score=event_risk.final_risk_score,
            risk_level=event_risk.risk_level,
            recommended_action=event_risk.recommended_action,
            rationale=event_risk.rationale,
        )
    )

    incident, incident_risk = correlate_event(db, event)

    effective_risk = incident_risk or event_risk
    alert_created = False
    if effective_risk.risk_level in {"Medium", "High", "Critical"}:
        stage_label = STAGE_DISPLAY_NAMES.get(event.event_type, event.event_type)
        alert = ThreatAlert(
            title=(
                f"{effective_risk.risk_level} Threat: {incident.chain_summary}"
                if incident
                else f"{effective_risk.risk_level} {stage_label} Detected"
            ),
            description=(
                f"Subject '{event.user_id}' triggered {stage_label} "
                f"(IP: {event.source_ip or 'N/A'}, Domain: {event.domain or 'N/A'}). "
                f"{effective_risk.rationale}"
            ),
            severity=effective_risk.risk_level,
            status="open",
            risk_score=effective_risk.final_risk_score,
            recommended_action=effective_risk.recommended_action,
            event_id=event.id,
            incident_id=incident.id if incident else None,
        )
        db.add(alert)
        alert_created = True

    db.add(
        SystemLog(
            actor=actor,
            action="Event Ingested",
            category="risk_engine",
            level="WARNING" if event_risk.risk_level in {"High", "Critical"} else "INFO",
            details=(
                f"Event #{event.id} [{event.event_type}] for {event.user_id} | "
                f"Risk={event_risk.final_risk_score:.2f} ({event_risk.recommended_action})"
            ),
        )
    )

    db.commit()
    db.refresh(event)
    if incident is not None:
        db.refresh(incident)

    return EventIngestResponse(
        event=event,
        risk_assessment=RiskBreakdownOut(
            confidence_component=event_risk.confidence_component,
            severity_component=event_risk.severity_component,
            sequence_multiplier=event_risk.sequence_multiplier,
            final_risk_score=event_risk.final_risk_score,
            risk_level=event_risk.risk_level,
            recommended_action=event_risk.recommended_action,
            rationale=event_risk.rationale,
        ),
        incident=incident,
        alert_created=alert_created,
    )


def simulate_multi_stage_attack(
    db: Session,
    actor: str = "simulator",
    target_user_id: Optional[str] = None,
    analyzed_by_user_id: Optional[int] = None,
) -> AttackSimulationResponse:
    """Fire a 4-stage correlated attack sequence demonstrating live risk escalation."""
    now = datetime.now(timezone.utc)
    suffix = now.strftime("%H%M%S")
    user_id = target_user_id or f"alex.mercer.{suffix}@corp.local"
    shared_ip = "185.220.101.42"
    shared_domain = "secure-sso-corp-verify.tk"

    sequence: List[EventIngestRequest] = [
        EventIngestRequest(
            user_id=user_id,
            event_type="phishing_message",
            source_ip=shared_ip,
            domain=shared_domain,
            confidence_score=0.68,
            payload={
                "subject": "URGENT: Corporate SSO Password Expiry",
                "sender": f"it-helpdesk@{shared_domain}",
                "stage": 1,
            },
            timestamp=now - timedelta(minutes=12),
        ),
        EventIngestRequest(
            user_id=user_id,
            event_type="malicious_url",
            source_ip=shared_ip,
            domain=shared_domain,
            url=f"http://{shared_domain}/auth/login/verify.php?token=99481a&session=x82k&confirm=1",
            payload={
                "clicked_from": "corporate_webmail",
                "stage": 2,
            },
            timestamp=now - timedelta(minutes=8),
        ),
        EventIngestRequest(
            user_id=user_id,
            event_type="suspicious_login",
            source_ip=shared_ip,
            domain=shared_domain,
            confidence_score=0.86,
            payload={
                "geo": "Bucharest, RO (Impossible Travel)",
                "mfa_bypass_attempt": True,
                "stage": 3,
            },
            timestamp=now - timedelta(minutes=4),
        ),
        EventIngestRequest(
            user_id=user_id,
            event_type="unusual_transaction",
            source_ip=shared_ip,
            domain=shared_domain,
            confidence_score=0.94,
            payload={
                "amount_usd": 48500,
                "destination_account": "OFFSHORE-ESCROW-8841",
                "stage": 4,
            },
            timestamp=now,
        ),
    ]

    stage_results: List[SimulationStageResult] = []
    final_incident: Optional[CorrelatedIncident] = None

    for idx, req in enumerate(sequence, start=1):
        res = ingest_security_event(
            db,
            req,
            actor=actor,
            analyzed_by_user_id=analyzed_by_user_id,
        )
        inc = res.incident
        final_incident = inc
        stage_results.append(
            SimulationStageResult(
                stage_number=idx,
                event_type=res.event.event_type,
                event_id=res.event.id,
                event_risk_score=res.event.risk_score,
                incident_risk_score=inc.combined_risk_score if inc else res.event.risk_score,
                risk_level=inc.risk_level if inc else res.event.risk_level,
                recommended_action=inc.recommended_action if inc else res.event.recommended_action,
            )
        )

    db.add(
        SystemLog(
            actor=actor,
            action="Multi-Stage Attack Simulated",
            category="simulator",
            level="CRITICAL",
            details=(
                f"Simulated 4 correlated attack stages for {user_id}. "
                f"Final Risk={final_incident.combined_risk_score:.2f} -> {final_incident.recommended_action}"
                if final_incident
                else f"Simulated 4 attack stages for {user_id}."
            ),
        )
    )
    db.commit()
    refreshed_incident = (
        db.query(CorrelatedIncident)
        .filter(CorrelatedIncident.id == final_incident.id)
        .first()
        if final_incident is not None
        else None
    )

    return AttackSimulationResponse(
        target_user_id=user_id,
        incident=refreshed_incident,
        stages=stage_results,
        message=(
            f"Simulated 4 correlated events for {user_id}; risk escalated to "
            f"{refreshed_incident.combined_risk_score:.2f} ({refreshed_incident.risk_level} -> {refreshed_incident.recommended_action})."
        ),
    )

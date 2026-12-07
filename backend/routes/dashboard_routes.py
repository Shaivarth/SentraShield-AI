"""SOC Dashboard aggregation, ML model metrics, and system activity log endpoints."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session, joinedload

from backend.auth.dependencies import get_current_user
from backend.database import ACTIVE_DB_BACKEND, get_db
from backend.models.correlated_incident import CorrelatedIncident
from backend.models.model_result import ModelResult
from backend.models.security_event import SecurityEvent
from backend.models.system_log import SystemLog
from backend.models.threat_alert import ThreatAlert
from backend.models.url_analysis import URLAnalysisRecord
from backend.models.user import User
from backend.schemas.dashboard import (
    DashboardOverviewResponse,
    KPISummary,
    ModelResultOut,
    RiskLevelCountItem,
    SystemLogOut,
    ThreatDistributionItem,
    TrendPointItem,
)
from backend.schemas.events import CorrelatedIncidentOut, SecurityEventOut, ThreatAlertOut
from backend.services.correlation_engine import as_utc
from backend.services.risk_engine import STAGE_DISPLAY_NAMES

router = APIRouter(prefix="/api/dashboard", tags=["SOC Dashboard"])


@router.get("/overview", response_model=DashboardOverviewResponse)
def dashboard_overview(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DashboardOverviewResponse:
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    url_scans = db.query(URLAnalysisRecord).order_by(URLAnalysisRecord.created_at.desc()).all()
    incidents = (
        db.query(CorrelatedIncident)
        .options(joinedload(CorrelatedIncident.events))
        .order_by(CorrelatedIncident.updated_at.desc())
        .all()
    )
    alerts = db.query(ThreatAlert).order_by(ThreatAlert.created_at.desc()).limit(15).all()
    logs = db.query(SystemLog).order_by(SystemLog.created_at.desc()).limit(20).all()
    best_model = db.query(ModelResult).filter(ModelResult.is_best.is_(True)).first()

    # Count standalone URL scans that weren't auto-logged as SecurityEvents
    total_analysed = len(events) + len(url_scans)
    threat_events = [e for e in events if e.risk_level in {"Medium", "High", "Critical"}]
    threat_urls = [u for u in url_scans if u.predicted_class == "malicious"]
    detected_threats = len(threat_events) + len(threat_urls)

    # Threat distribution by category
    dist_counter: Counter[str] = Counter()
    for ev in events:
        label = STAGE_DISPLAY_NAMES.get(ev.event_type, ev.event_type)
        dist_counter[label] += 1
    if url_scans:
        dist_counter["URL Scanner"] += len(url_scans)

    threat_distribution = [
        ThreatDistributionItem(name=name, value=count)
        for name, count in dist_counter.items()
    ]

    # Risk level overview across Low / Medium / High / Critical
    risk_counter: Counter[str] = Counter()
    for ev in events:
        risk_counter[ev.risk_level] += 1
    for u in url_scans:
        risk_counter[u.risk_level] += 1

    risk_level_overview = [
        RiskLevelCountItem(level=lvl, count=risk_counter.get(lvl, 0))
        for lvl in ("Low", "Medium", "High", "Critical")
    ]

    # 7-day trend buckets
    today_utc = datetime.now(timezone.utc).date()
    day_keys = [(today_utc - timedelta(days=offset)) for offset in range(6, -1, -1)]
    analysed_by_day: Counter[str] = Counter()
    threats_by_day: Counter[str] = Counter()

    for ev in events:
        d_key = as_utc(ev.timestamp).date().isoformat()
        analysed_by_day[d_key] += 1
        if ev.risk_level in {"Medium", "High", "Critical"}:
            threats_by_day[d_key] += 1
    for u in url_scans:
        d_key = as_utc(u.created_at).date().isoformat()
        analysed_by_day[d_key] += 1
        if u.predicted_class == "malicious":
            threats_by_day[d_key] += 1

    seven_day_trend = [
        TrendPointItem(
            date=d.strftime("%b %d"),
            analysed_events=analysed_by_day.get(d.isoformat(), 0),
            detected_threats=threats_by_day.get(d.isoformat(), 0),
        )
        for d in day_keys
    ]

    return DashboardOverviewResponse(
        kpis=KPISummary(
            total_analysed_events=total_analysed,
            detected_threats=detected_threats,
            correlated_incidents=len(incidents),
            model_accuracy=round(best_model.accuracy * 100, 2) if best_model else 0.0,
            best_model_name=best_model.model_name if best_model else "N/A",
            active_db_backend=ACTIVE_DB_BACKEND,
        ),
        threat_distribution=threat_distribution,
        risk_level_overview=risk_level_overview,
        seven_day_trend=seven_day_trend,
        recent_events=[SecurityEventOut.model_validate(e) for e in events[:12]],
        correlated_incidents=[CorrelatedIncidentOut.model_validate(i) for i in incidents[:8]],
        recent_alerts=[ThreatAlertOut.model_validate(a) for a in alerts],
        system_logs=[SystemLogOut.model_validate(l) for l in logs],
    )


@router.get("/models", response_model=List[ModelResultOut])
def get_model_results(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[ModelResultOut]:
    rows = db.query(ModelResult).order_by(ModelResult.f1_score.desc()).all()
    return [ModelResultOut.model_validate(r) for r in rows]


@router.get("/logs", response_model=List[SystemLogOut])
def get_system_logs(
    limit: int = 50,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[SystemLogOut]:
    rows = (
        db.query(SystemLog)
        .order_by(SystemLog.created_at.desc())
        .limit(min(limit, 200))
        .all()
    )
    return [SystemLogOut.model_validate(r) for r in rows]

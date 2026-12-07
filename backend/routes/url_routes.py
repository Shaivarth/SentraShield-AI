"""Live Malicious URL Scanner and XAI (SHAP) endpoints."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.auth.dependencies import get_current_user, require_roles
from backend.database import get_db
from backend.models.risk_assessment import RiskAssessment
from backend.models.system_log import SystemLog
from backend.models.threat_alert import ThreatAlert
from backend.models.url_analysis import URLAnalysisRecord
from backend.models.user import User
from backend.schemas.url_scan import URLHistoryItem, URLScanRequest, URLScanResponse
from backend.services.correlation_engine import extract_domain_from_url
from backend.services.ml_service import scan_url_with_xai
from backend.services.risk_engine import score_url_scan

router = APIRouter(prefix="/api/url", tags=["URL Scanner & XAI"])


@router.post("/scan", response_model=URLScanResponse)
def scan_url(
    payload: URLScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
) -> URLScanResponse:
    ml_res = scan_url_with_xai(payload.url, top_k=6)
    risk = score_url_scan(ml_res["malicious_probability"])
    domain = extract_domain_from_url(payload.url) or "unknown"

    record = URLAnalysisRecord(
        url=payload.url,
        domain=domain,
        predicted_class=ml_res["predicted_class"],
        confidence_score=ml_res["confidence_score"],
        malicious_probability=ml_res["malicious_probability"],
        risk_score=risk.final_risk_score,
        risk_level=risk.risk_level,
        recommended_action=risk.recommended_action,
        model_used=ml_res["model_used"],
        features_json=ml_res["features"],
        shap_explanations_json=ml_res["shap_explanations"],
        analyzed_by_user_id=current_user.id,
    )
    db.add(record)
    db.flush()

    db.add(
        RiskAssessment(
            target_type="url",
            target_id=record.id,
            confidence_component=risk.confidence_component,
            severity_component=risk.severity_component,
            sequence_multiplier=risk.sequence_multiplier,
            final_risk_score=risk.final_risk_score,
            risk_level=risk.risk_level,
            recommended_action=risk.recommended_action,
            rationale=risk.rationale,
        )
    )

    if risk.risk_level in {"Medium", "High", "Critical"}:
        db.add(
            ThreatAlert(
                title=f"{risk.risk_level} Malicious URL Flagged ({domain})",
                description=(
                    f"Live URL scan classified '{payload.url}' as {ml_res['predicted_class']} "
                    f"(malicious probability {ml_res['malicious_probability']:.2f}). {risk.rationale}"
                ),
                severity=risk.risk_level,
                status="open",
                risk_score=risk.final_risk_score,
                recommended_action=risk.recommended_action,
            )
        )

    db.add(
        SystemLog(
            actor=current_user.username,
            action="Live URL Scanned",
            category="ml_scan",
            level="WARNING" if ml_res["predicted_class"] == "malicious" else "INFO",
            details=(
                f"URL '{payload.url}' -> {ml_res['predicted_class'].upper()} "
                f"(conf={ml_res['confidence_score']:.2f}, risk={risk.final_risk_score:.2f}, "
                f"action={risk.recommended_action})"
            ),
        )
    )
    db.commit()
    db.refresh(record)

    return URLScanResponse(
        id=record.id,
        url=record.url,
        domain=record.domain,
        predicted_class=record.predicted_class,
        confidence_score=record.confidence_score,
        malicious_probability=record.malicious_probability,
        risk_score=record.risk_score,
        risk_level=record.risk_level,
        recommended_action=record.recommended_action,
        model_used=record.model_used,
        features=record.features_json,
        shap_explanations=record.shap_explanations_json,
        created_at=record.created_at,
    )


@router.get("/history", response_model=List[URLHistoryItem])
def url_scan_history(
    limit: int = 20,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[URLHistoryItem]:
    rows = (
        db.query(URLAnalysisRecord)
        .order_by(URLAnalysisRecord.created_at.desc())
        .limit(min(limit, 100))
        .all()
    )
    return [URLHistoryItem.model_validate(r) for r in rows]

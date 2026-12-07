"""Startup seeding for demo RBAC users, ML model metrics, and baseline SOC telemetry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.auth.security import hash_password
from backend.models.model_result import ModelResult
from backend.models.security_event import SecurityEvent
from backend.models.system_log import SystemLog
from backend.models.url_analysis import URLAnalysisRecord
from backend.models.user import User
from backend.schemas.events import EventIngestRequest
from backend.services.event_service import ingest_security_event
from backend.services.ml_service import get_trained_model_metrics, scan_url_with_xai
from backend.services.risk_engine import score_url_scan


def seed_database(db: Session) -> None:
    """Idempotently populate initial RBAC users, model results, and baseline SOC activity."""
    _seed_users(db)
    _sync_model_results(db)
    _seed_baseline_telemetry(db)


def _seed_users(db: Session) -> None:
    defaults = [
        ("admin", "admin@sentrashield.ai", "Admin@123", "admin"),
        ("analyst", "analyst@sentrashield.ai", "Analyst@123", "analyst"),
        ("viewer", "viewer@sentrashield.ai", "Viewer@123", "viewer"),
    ]
    created_any = False
    for username, email, password, role in defaults:
        exists = db.query(User).filter(User.username == username).first()
        if exists is None:
            db.add(
                User(
                    username=username,
                    email=email,
                    hashed_password=hash_password(password),
                    role=role,
                    is_active=True,
                )
            )
            created_any = True
    if created_any:
        db.commit()


def _sync_model_results(db: Session) -> None:
    summary = get_trained_model_metrics()
    dataset_name = summary.get("dataset_name", "sample_urls.csv")
    models = summary.get("models", [])
    if not models:
        return

    existing_count = db.query(ModelResult).count()
    if existing_count == 0:
        for row in models:
            db.add(
                ModelResult(
                    model_name=row["model_name"],
                    accuracy=row["accuracy"],
                    precision=row["precision"],
                    recall=row["recall"],
                    f1_score=row["f1_score"],
                    roc_auc=row["roc_auc"],
                    is_best=bool(row.get("is_best", False)),
                    dataset_name=dataset_name,
                )
            )
        db.commit()


def _seed_baseline_telemetry(db: Session) -> None:
    if db.query(SecurityEvent).count() > 0:
        return

    now = datetime.now(timezone.utc)
    baseline_events = [
        EventIngestRequest(
            user_id="priya.nair@corp.local",
            event_type="phishing_message",
            source_ip="45.134.26.19",
            domain="payroll-update-portal.xyz",
            confidence_score=0.58,
            payload={"subject": "Q4 Bonus Verification"},
            timestamp=now - timedelta(days=5, hours=3),
        ),
        EventIngestRequest(
            user_id="dev.ops@corp.local",
            event_type="malicious_url",
            source_ip="104.244.42.1",
            domain="github.com",
            url="https://github.com/fastapi/fastapi/releases",
            confidence_score=0.04,
            payload={"source": "web_proxy"},
            timestamp=now - timedelta(days=4, hours=6),
        ),
        EventIngestRequest(
            user_id="marcus.vance@corp.local",
            event_type="suspicious_login",
            source_ip="91.215.85.14",
            domain="vpn.corp.local",
            confidence_score=0.64,
            payload={"geo": "Prague, CZ", "device": "Unknown Linux"},
            timestamp=now - timedelta(days=3, hours=2),
        ),
        EventIngestRequest(
            user_id="elena.rostova@corp.local",
            event_type="phishing_message",
            source_ip="193.142.146.33",
            domain="microsoft-auth-verify.tk",
            confidence_score=0.71,
            payload={"subject": "MFA Token Reset Required"},
            timestamp=now - timedelta(days=2, hours=1, minutes=20),
        ),
        EventIngestRequest(
            user_id="elena.rostova@corp.local",
            event_type="malicious_url",
            source_ip="193.142.146.33",
            domain="microsoft-auth-verify.tk",
            url="http://microsoft-auth-verify.tk/login/confirm?token=4928a1&user=elena",
            payload={"source": "email_gateway"},
            timestamp=now - timedelta(days=2, hours=1, minutes=12),
        ),
        EventIngestRequest(
            user_id="elena.rostova@corp.local",
            event_type="suspicious_login",
            source_ip="193.142.146.33",
            domain="microsoft-auth-verify.tk",
            confidence_score=0.84,
            payload={"geo": "Moscow, RU"},
            timestamp=now - timedelta(days=2, hours=1, minutes=4),
        ),
        EventIngestRequest(
            user_id="finance.bot@corp.local",
            event_type="unusual_transaction",
            source_ip="10.20.4.18",
            domain="erp.corp.local",
            confidence_score=0.45,
            payload={"amount_usd": 4200, "note": "Vendor invoice batch"},
            timestamp=now - timedelta(days=1, hours=5),
        ),
        EventIngestRequest(
            user_id="sarah.chen@corp.local",
            event_type="malicious_url",
            source_ip="198.51.100.77",
            domain="docs.python.org",
            url="https://docs.python.org/3/library/urllib.parse.html",
            confidence_score=0.03,
            payload={"source": "browser_guard"},
            timestamp=now - timedelta(hours=6),
        ),
    ]

    for item in baseline_events:
        ingest_security_event(db, item, actor="seed_service")

    # Seed one benign URL scan record if none exists yet
    if db.query(URLAnalysisRecord).count() == 0:
        sample_url = "https://developer.mozilla.org/en-US/docs/Web/Security"
        ml_res = scan_url_with_xai(sample_url)
        risk = score_url_scan(ml_res["malicious_probability"])
        db.add(
            URLAnalysisRecord(
                url=sample_url,
                domain="developer.mozilla.org",
                predicted_class=ml_res["predicted_class"],
                confidence_score=ml_res["confidence_score"],
                malicious_probability=ml_res["malicious_probability"],
                risk_score=risk.final_risk_score,
                risk_level=risk.risk_level,
                recommended_action=risk.recommended_action,
                model_used=ml_res["model_used"],
                features_json=ml_res["features"],
                shap_explanations_json=ml_res["shap_explanations"],
            )
        )

    db.add(
        SystemLog(
            actor="system",
            action="SentraShield Initialized",
            category="system",
            level="INFO",
            details="ML pipeline loaded and baseline SOC telemetry seeded.",
        )
    )
    db.commit()

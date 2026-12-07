"""Dynamic Risk Scoring Engine mapping event & incident signals to [0.00, 1.00] actions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence, Tuple

EVENT_SEVERITY_WEIGHTS: dict[str, float] = {
    "phishing_message": 0.48,
    "malicious_url": 0.64,
    "suspicious_login": 0.76,
    "unusual_transaction": 0.88,
}

STAGE_DISPLAY_NAMES: dict[str, str] = {
    "phishing_message": "Phishing Email",
    "malicious_url": "Malicious URL",
    "suspicious_login": "Suspicious Login",
    "unusual_transaction": "Unusual Transaction",
}


@dataclass(frozen=True)
class RiskScoreResult:
    confidence_component: float
    severity_component: float
    sequence_multiplier: float
    final_risk_score: float
    risk_level: str
    recommended_action: str
    rationale: str


def classify_risk_tier(score: float) -> Tuple[str, str]:
    """Map normalized risk score (0.00-1.00) to (risk_level, recommended_action)."""
    bounded = round(max(0.0, min(1.0, score)), 2)
    if bounded <= 0.25:
        return "Low", "Allow"
    if bounded <= 0.50:
        return "Medium", "Monitor / Warning"
    if bounded <= 0.75:
        return "High", "Flag / Investigate"
    return "Critical", "Block"


def score_url_scan(malicious_probability: float) -> RiskScoreResult:
    """Compute risk score and action for a standalone URL scan."""
    prob = max(0.0, min(1.0, float(malicious_probability)))
    severity = 0.80 if prob >= 0.5 else 0.18
    raw = 0.78 * prob + 0.22 * severity if prob >= 0.5 else prob * 0.75
    final_score = round(max(0.0, min(1.0, raw)), 2)
    level, action = classify_risk_tier(final_score)
    return RiskScoreResult(
        confidence_component=round(prob, 4),
        severity_component=round(severity, 4),
        sequence_multiplier=1.0,
        final_risk_score=final_score,
        risk_level=level,
        recommended_action=action,
        rationale=(
            f"URL malicious probability {prob:.2f} combined with URL severity weight {severity:.2f} "
            f"yields {final_score:.2f} ({level} -> {action})."
        ),
    )


def score_security_event(event_type: str, threat_confidence: float) -> RiskScoreResult:
    """Compute individual security event risk score combining confidence and event severity."""
    conf = max(0.0, min(1.0, float(threat_confidence)))
    severity = EVENT_SEVERITY_WEIGHTS.get(event_type, 0.50)

    # Low threat confidence stays low; high threat confidence scales with event severity.
    if conf < 0.25:
        raw = conf * 0.85
    else:
        raw = 0.45 * conf + 0.55 * severity * (0.65 + 0.35 * conf)

    final_score = round(max(0.0, min(1.0, raw)), 2)
    level, action = classify_risk_tier(final_score)
    return RiskScoreResult(
        confidence_component=round(conf, 4),
        severity_component=round(severity, 4),
        sequence_multiplier=1.0,
        final_risk_score=final_score,
        risk_level=level,
        recommended_action=action,
        rationale=(
            f"Event '{event_type}' threat confidence {conf:.2f} and severity {severity:.2f} "
            f"scored {final_score:.2f} ({level} -> {action})."
        ),
    )


def score_correlated_incident(
    event_risks: Sequence[float],
    event_confidences: Sequence[float],
    event_types: Sequence[str],
    shared_indicators: Iterable[str],
) -> RiskScoreResult:
    """Escalate risk across correlated multi-stage events using sequence multipliers."""
    count = max(len(event_risks), 1)
    unique_stages = len(set(event_types))
    indicator_count = len(list(shared_indicators))

    peak_risk = max(event_risks) if event_risks else 0.0
    avg_risk = sum(event_risks) / count if event_risks else 0.0
    avg_conf = sum(event_confidences) / count if event_confidences else 0.0
    max_sev = max((EVENT_SEVERITY_WEIGHTS.get(et, 0.5) for et in event_types), default=0.5)

    # Sequence multiplier grows with chained stages & overlapping indicators
    if count == 1:
        seq_mult = 1.00
    elif count == 2:
        seq_mult = 1.15
    elif count == 3:
        seq_mult = 1.32
    else:
        seq_mult = 1.48

    if unique_stages >= 3:
        seq_mult += 0.06
    if indicator_count >= 1:
        seq_mult += min(0.12, 0.06 * indicator_count)

    base_combined = 0.65 * peak_risk + 0.35 * avg_risk
    final_score = round(max(0.0, min(1.0, base_combined * seq_mult)), 2)
    level, action = classify_risk_tier(final_score)

    return RiskScoreResult(
        confidence_component=round(avg_conf, 4),
        severity_component=round(max_sev, 4),
        sequence_multiplier=round(seq_mult, 2),
        final_risk_score=final_score,
        risk_level=level,
        recommended_action=action,
        rationale=(
            f"Correlated {count} events across {unique_stages} distinct stage(s) "
            f"with {indicator_count} shared indicator(s); sequence multiplier {seq_mult:.2f}x "
            f"escalated risk to {final_score:.2f} ({level} -> {action})."
        ),
    )

"""Alert severity scoring, deduplication, and case correlation engine."""
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from backend.database import Alert, Case


def compute_severity(threat_type: str, confidence: float, anomaly_score: float) -> str:
    score = max(confidence, anomaly_score)
    if threat_type in ("DoS_Hulk", "Botnet_C2") and score >= 0.80:
        return "critical"
    if score >= 0.72 or threat_type in ("DoS_Hulk", "BruteForce", "Botnet_C2"):
        return "high"
    if score >= 0.50 or threat_type == "PortScan":
        return "medium"
    return "low"


def process_anomaly_to_alert_and_case(
    db: Session,
    event_data: dict,
    prediction: dict,
    dedup_window_minutes: int = 30,
) -> tuple[Alert, bool]:
    """
    Create or deduplicate an alert and correlate it with an open SOC Case.
    Returns (Alert, is_new_alert).
    """
    threat_type = prediction["predicted_label"]
    src_ip = event_data["src_ip"]
    dst_ip = event_data["dst_ip"]
    dst_port = int(event_data["dst_port"])
    protocol = event_data.get("protocol", "TCP")
    confidence = float(prediction["model_confidence"])
    anomaly_score = float(prediction["anomaly_score"])
    severity = compute_severity(threat_type, confidence, anomaly_score)

    dedup_key = f"{src_ip}:{dst_ip}:{dst_port}:{threat_type}"
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=dedup_window_minutes)

    existing = (
        db.query(Alert)
        .filter(
            Alert.dedup_key == dedup_key,
            Alert.status.in_(["open", "acknowledged"]),
            Alert.last_seen >= cutoff,
        )
        .first()
    )
    if existing:
        existing.hit_count += 1
        existing.last_seen = now
        existing.confidence = max(existing.confidence, confidence)
        db.commit()
        db.refresh(existing)
        return existing, False

    # Correlate with an existing active Case from the same src_ip or same threat_type
    case = (
        db.query(Case)
        .join(Alert, Alert.case_id == Case.id)
        .filter(
            Case.status != "closed",
            (Alert.src_ip == src_ip) | (Alert.threat_type == threat_type),
        )
        .first()
    )
    if not case:
        case = Case(
            title=f"[{severity.upper()}] {threat_type} from {src_ip}",
            status="new",
            severity=severity,
            summary=f"Avtomatik korrelyatsiya: {src_ip} -> {dst_ip}:{dst_port} ({threat_type})",
        )
        db.add(case)
        db.flush()
    else:
        # Escalate case severity if needed
        rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if rank.get(severity, 1) > rank.get(case.severity, 1):
            case.severity = severity

    alert = Alert(
        dedup_key=dedup_key,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        threat_type=threat_type,
        severity=severity,
        confidence=confidence,
        hit_count=1,
        status="open",
        case_id=case.id,
        first_seen=now,
        last_seen=now,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert, True

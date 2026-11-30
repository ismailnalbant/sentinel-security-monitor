from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entities import Alert, DetectionRule, SecurityEvent

DEFAULT_RULES = [
    {
        "rule_key": "brute-force-001",
        "name": "Repeated Failed Logins",
        "description": "Detect repeated authentication failures from one source IP.",
        "event_type": "authentication_failure",
        "threshold": 5,
        "window_seconds": 300,
        "severity": "high",
    },
    {
        "rule_key": "password-spray-001",
        "name": "Password Spraying",
        "description": "Detect authentication failures against multiple distinct accounts from one source IP.",
        "event_type": "authentication_failure",
        "threshold": 5,
        "window_seconds": 300,
        "severity": "critical",
    },
]


def seed_rules(db: Session) -> None:
    for item in DEFAULT_RULES:
        if not db.scalar(select(DetectionRule).where(DetectionRule.rule_key == item["rule_key"])):
            db.add(DetectionRule(**item))
    db.commit()


def evaluate_event(db: Session, event: SecurityEvent) -> list[Alert]:
    created: list[Alert] = []
    if not event.source_ip:
        return created

    rules = db.scalars(
        select(DetectionRule).where(
            DetectionRule.enabled.is_(True),
            DetectionRule.event_type == event.event_type,
        )
    ).all()

    for rule in rules:
        since = event.event_timestamp - timedelta(seconds=rule.window_seconds)
        filters = (
            SecurityEvent.event_type == rule.event_type,
            SecurityEvent.source_ip == event.source_ip,
            SecurityEvent.event_timestamp >= since,
            SecurityEvent.event_timestamp <= event.event_timestamp,
        )
        if rule.rule_key == "password-spray-001":
            count = db.scalar(
                select(func.count(func.distinct(SecurityEvent.username))).where(
                    *filters,
                    SecurityEvent.username.is_not(None),
                )
            ) or 0
        else:
            count = db.scalar(select(func.count(SecurityEvent.id)).where(*filters)) or 0

        if count < rule.threshold:
            continue

        existing = db.scalar(
            select(Alert).where(
                Alert.rule_key == rule.rule_key,
                Alert.source_ip == event.source_ip,
                Alert.status.in_(["new", "acknowledged", "investigating"]),
            )
        )
        if existing:
            existing.event_count = count
            continue

        score = min(100, 45 + count * 5 + (15 if rule.severity == "critical" else 0))
        alert = Alert(
            title=rule.name,
            description=(
                f"{count} distinct accounts targeted from {event.source_ip} "
                f"within {rule.window_seconds} seconds."
                if rule.rule_key == "password-spray-001"
                else f"{count} matching events from {event.source_ip} within {rule.window_seconds} seconds."
            ),
            severity=rule.severity,
            source_ip=event.source_ip,
            rule_key=rule.rule_key,
            risk_score=score,
            event_count=count,
        )
        db.add(alert)
        created.append(alert)

    db.commit()
    return created

import hashlib
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session
from app.api.deps import current_user, require_roles
from app.core.security import create_access_token, verify_password
from app.db.session import get_db
from app.detection.engine import evaluate_event
from app.models.entities import Alert, AuditLog, DetectionRule, SecurityEvent, User
from app.schemas.events import AlertStatusIn, EventIn, EventOut, LoginIn, TokenOut

router = APIRouter()

@router.post("/auth/login", response_model=TokenOut)
def login(payload: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect email or password")
    db.add(AuditLog(actor=user.email, action="auth.login", resource_type="user", resource_id=str(user.id)))
    db.commit()
    return TokenOut(access_token=create_access_token(user.email, user.role))

@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "role": user.role}

@router.post("/events/ingest", response_model=EventOut, status_code=201)
def ingest_event(payload: EventIn, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    canonical = payload.model_dump(mode="json")
    fingerprint = hashlib.sha256(json.dumps(canonical, sort_keys=True, default=str).encode()).hexdigest()
    existing = db.scalar(select(SecurityEvent).where(SecurityEvent.fingerprint == fingerprint))
    if existing:
        return existing
    event = SecurityEvent(**payload.model_dump(), fingerprint=fingerprint)
    db.add(event)
    db.commit()
    db.refresh(event)
    evaluate_event(db, event)
    return event

@router.get("/events", response_model=list[EventOut])
def list_events(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), event_type: str | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    query = select(SecurityEvent).order_by(desc(SecurityEvent.event_timestamp)).limit(limit).offset(offset)
    if event_type:
        query = query.where(SecurityEvent.event_type == event_type)
    return db.scalars(query).all()

@router.get("/alerts")
def list_alerts(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), _: User = Depends(current_user)):
    alerts = db.scalars(select(Alert).order_by(desc(Alert.created_at)).limit(limit)).all()
    return [{"id":a.id,"title":a.title,"description":a.description,"severity":a.severity,"status":a.status,"source_ip":a.source_ip,"risk_score":a.risk_score,"event_count":a.event_count,"created_at":a.created_at} for a in alerts]

@router.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, payload: AlertStatusIn, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = payload.status
    db.add(AuditLog(actor=user.email, action="alert.status_changed", resource_type="alert", resource_id=str(alert.id), details={"status":payload.status}))
    db.commit()
    return {"id":alert.id,"status":alert.status}

@router.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), _: User = Depends(current_user)):
    event_count = db.scalar(select(func.count(SecurityEvent.id))) or 0
    alert_count = db.scalar(select(func.count(Alert.id))) or 0
    open_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.status.in_(["new","acknowledged","investigating"]))) or 0
    critical = db.scalar(select(func.count(Alert.id)).where(Alert.severity == "critical", Alert.status != "resolved")) or 0
    return {"total_events":event_count,"total_alerts":alert_count,"open_alerts":open_alerts,"critical_alerts":critical,"platform":"operational","generated_at":datetime.now(timezone.utc)}

@router.get("/health")
def health():
    return {"status":"ok","service":"sentinel-api"}


@router.get("/rules")
def list_rules(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rules = db.scalars(select(DetectionRule).order_by(DetectionRule.rule_key)).all()
    return [
        {
            "id": rule.id,
            "rule_key": rule.rule_key,
            "name": rule.name,
            "description": rule.description,
            "event_type": rule.event_type,
            "threshold": rule.threshold,
            "window_seconds": rule.window_seconds,
            "severity": rule.severity,
            "enabled": rule.enabled,
        }
        for rule in rules
    ]


@router.patch("/rules/{rule_id}")
def set_rule_enabled(
    rule_id: int,
    enabled: bool,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
):
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    rule.enabled = enabled
    db.add(AuditLog(
        actor=user.email,
        action="detection_rule.enabled_changed",
        resource_type="detection_rule",
        resource_id=str(rule.id),
        details={"enabled": enabled},
    ))
    db.commit()
    return {"id": rule.id, "enabled": rule.enabled}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "auditor")),
):
    rows = db.scalars(
        select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit).offset(offset)
    ).all()
    return rows

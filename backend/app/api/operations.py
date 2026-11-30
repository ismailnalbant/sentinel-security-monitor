from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import current_user, require_roles
from app.db.session import get_db
from app.models.entities import Alert, Asset, AuditLog, Incident, User
from app.schemas.operations import AssetCreate, IncidentCreate, IncidentUpdate

router = APIRouter()


@router.get("/assets")
def list_assets(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    rows = db.scalars(select(Asset).order_by(desc(Asset.updated_at)).limit(limit).offset(offset)).all()
    return rows


@router.post("/assets", status_code=201)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    if db.scalar(select(Asset).where(Asset.hostname == payload.hostname)):
        raise HTTPException(status_code=409, detail="An asset with this hostname already exists")
    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.flush()
    db.add(AuditLog(actor=user.email, action="asset.created", resource_type="asset", resource_id=str(asset.id)))
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/incidents")
def list_incidents(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    return db.scalars(select(Incident).order_by(desc(Incident.updated_at)).limit(limit).offset(offset)).all()


@router.post("/incidents", status_code=201)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    if payload.alert_ids:
        found = db.scalars(select(Alert.id).where(Alert.id.in_(payload.alert_ids))).all()
        if set(found) != set(payload.alert_ids):
            raise HTTPException(status_code=422, detail="One or more alert IDs do not exist")
    incident = Incident(**payload.model_dump(), created_by=user.email)
    db.add(incident)
    db.flush()
    db.add(AuditLog(actor=user.email, action="incident.created", resource_type="incident", resource_id=str(incident.id)))
    db.commit()
    db.refresh(incident)
    return incident


@router.patch("/incidents/{incident_id}")
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(incident, key, value)
    db.add(AuditLog(actor=user.email, action="incident.updated", resource_type="incident",
                    resource_id=str(incident.id), details=changes))
    db.commit()
    db.refresh(incident)
    return incident

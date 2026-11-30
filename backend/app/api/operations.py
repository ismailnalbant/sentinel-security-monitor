from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import current_user, require_roles
from app.db.session import get_db
from app.core.security import hash_password
from app.models.entities import Alert, Asset, AuditLog, Incident, User
from app.schemas.operations import AssetCreate, AssetUpdate, IncidentCreate, IncidentUpdate, UserCreate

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


@router.patch("/assets/{asset_id}")
def update_asset(
    asset_id: int,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    changes = payload.model_dump(exclude_unset=True)
    if "hostname" in changes:
        duplicate = db.scalar(
            select(Asset).where(Asset.hostname == changes["hostname"], Asset.id != asset_id)
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="An asset with this hostname already exists")
    for key, value in changes.items():
        setattr(asset, key, value)
    db.add(AuditLog(
        actor=user.email,
        action="asset.updated",
        resource_type="asset",
        resource_id=str(asset.id),
        details=changes,
    ))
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


@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
):
    users = db.scalars(select(User).order_by(User.email)).all()
    return [
        {"id": user.id, "email": user.email, "role": user.role,
         "is_active": user.is_active, "created_at": user.created_at}
        for user in users
    ]


@router.post("/users", status_code=201)
def create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("admin")),
):
    if db.scalar(select(User).where(User.email == payload.email)):
        raise HTTPException(status_code=409, detail="A user with this email already exists")
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(user)
    db.flush()
    db.add(AuditLog(
        actor=actor.email,
        action="user.created",
        resource_type="user",
        resource_id=str(user.id),
        details={"email": user.email, "role": user.role},
    ))
    db.commit()
    return {"id": user.id, "email": user.email, "role": user.role, "is_active": user.is_active}

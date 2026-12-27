from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.api.deps import get_current_user, require_roles
from app.db.base import get_db
from app.db.models import Incident, InvestigationSession, ResponseRecommendation, SecurityEvent, User
from app.schemas.incidents import (
    IncidentCreate,
    IncidentDetailOut,
    IncidentListResponse,
    IncidentOut,
    IncidentStatusUpdate,
)
from app.services.audit import write_audit_log
from app.services.detection import _next_incident_code, calculate_risk_score
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/incidents", tags=["Incidents"])


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = None,
    rule_id: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(Incident)
    if severity:
        q = q.filter(Incident.severity == severity.lower())
    if status_filter:
        q = q.filter(Incident.status == status_filter.lower())
    if rule_id:
        q = q.filter(Incident.detection_rule_id == rule_id)
    if search:
        term = f"%{search}%"
        q = q.filter(
            or_(
                Incident.incident_code.ilike(term),
                Incident.title.ilike(term),
                Incident.description.ilike(term),
                Incident.source_ip.ilike(term),
                Incident.detection_rule_name.ilike(term),
            )
        )
    total = q.count()
    items = (
        q.order_by(Incident.risk_score.desc(), Incident.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return IncidentListResponse(items=items, total=total, page=page, page_size=page_size)


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    score, breakdown = calculate_risk_score(
        severity=payload.severity,
        event_count=max(1, len(payload.event_ids)),
        confidence=0.8,
        affected_user_count=max(1, len(payload.affected_users)),
    )
    now = datetime.now(timezone.utc)
    inc = Incident(
        incident_code=_next_incident_code(db),
        title=payload.title.strip(),
        description=payload.description.strip(),
        severity=payload.severity,
        status="open",
        risk_score=score,
        risk_breakdown=breakdown,
        confidence=0.8,
        detection_rule_id=payload.detection_rule_id,
        detection_rule_name=payload.detection_rule_name,
        detection_explanation="Manually created by SOC analyst.",
        source_ip=payload.source_ip,
        affected_users=payload.affected_users,
        affected_hosts=payload.affected_hosts,
        event_count=len(payload.event_ids),
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(inc)
    db.flush()

    if payload.event_ids:
        linked = db.query(SecurityEvent).filter(SecurityEvent.id.in_(payload.event_ids)).all()
        for ev in linked:
            ev.incident_id = inc.id
        inc.event_count = len(linked)
        inc.evidence = [
            {
                "event_id": ev.id,
                "timestamp": ev.timestamp.isoformat(),
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
                "username": ev.username,
                "hostname": ev.hostname,
                "status": ev.status,
                "message": ev.message[:240],
            }
            for ev in linked
        ]

    db.commit()
    db.refresh(inc)

    write_audit_log(
        db,
        action="incident.create",
        resource_type="incident",
        resource_id=inc.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={"incident_code": inc.incident_code, "severity": inc.severity},
    )
    await ws_manager.broadcast("incident_created", {"id": inc.id, "incident_code": inc.incident_code, "title": inc.title})
    return inc


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    inc = db.query(Incident).filter(or_(Incident.id == incident_id, Incident.incident_code == incident_id)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.incident_id == inc.id)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    rec_count = db.query(ResponseRecommendation).filter(ResponseRecommendation.incident_id == inc.id).count()
    inv_count = db.query(InvestigationSession).filter(InvestigationSession.incident_id == inc.id).count()
    data = IncidentOut.model_validate(inc).model_dump()
    return IncidentDetailOut(
        **data,
        events=events,
        recommendation_count=rec_count,
        investigation_count=inv_count,
    )


@router.patch("/{incident_id}/status", response_model=IncidentOut)
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    inc = db.query(Incident).filter(or_(Incident.id == incident_id, Incident.incident_code == incident_id)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    old_status = inc.status
    inc.status = payload.status
    db.commit()
    db.refresh(inc)

    write_audit_log(
        db,
        action="incident.status_update",
        resource_type="incident",
        resource_id=inc.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={"incident_code": inc.incident_code, "from": old_status, "to": payload.status, "note": payload.note},
    )
    await ws_manager.broadcast(
        "incident_updated",
        {"id": inc.id, "incident_code": inc.incident_code, "status": inc.status},
    )
    return inc

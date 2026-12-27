from typing import List, Optional
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.api.deps import get_current_user, require_roles
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import SecurityEvent, User
from app.schemas.events import EventIn, EventListResponse, EventOut, IngestResult
from app.services.audit import write_audit_log
from app.services.detection import run_detection_engine
from app.services.ingestion import ingest_events, parse_csv_upload, parse_json_upload
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/events", tags=["Security Events"])


@router.get("", response_model=EventListResponse)
def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    search: Optional[str] = None,
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(SecurityEvent)
    if severity:
        q = q.filter(SecurityEvent.severity == severity.lower())
    if event_type:
        q = q.filter(SecurityEvent.event_type.ilike(f"%{event_type}%"))
    if source_ip:
        q = q.filter(SecurityEvent.source_ip.ilike(f"%{source_ip}%"))
    if status_filter:
        q = q.filter(SecurityEvent.status.ilike(f"%{status_filter}%"))
    if search:
        term = f"%{search}%"
        q = q.filter(
            or_(
                SecurityEvent.message.ilike(term),
                SecurityEvent.source_ip.ilike(term),
                SecurityEvent.username.ilike(term),
                SecurityEvent.hostname.ilike(term),
                SecurityEvent.event_type.ilike(term),
                SecurityEvent.command_line.ilike(term),
            )
        )
    total = q.count()
    items = (
        q.order_by(SecurityEvent.timestamp.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return EventListResponse(items=items, total=total, page=page, page_size=page_size)


@router.post("/ingest", response_model=IngestResult, status_code=status.HTTP_201_CREATED)
async def ingest_single_or_batch(
    payload: List[EventIn] | EventIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    items = payload if isinstance(payload, list) else [payload]
    raw_items = [item.model_dump() for item in items]
    result = ingest_events(db, raw_items, ingested_by=user.id, default_source="api", run_detection=True)

    write_audit_log(
        db,
        action="events.ingest_api",
        resource_type="security_event",
        user=user,
        ip_address=request.client.host if request.client else None,
        details={
            "ingested": result["ingested_count"],
            "duplicates": result["duplicate_count"],
            "incidents_created": result["incidents_created"],
        },
    )
    await ws_manager.broadcast("events_ingested", result)
    return IngestResult(**result)


@router.post("/upload", response_model=IngestResult, status_code=status.HTTP_201_CREATED)
async def upload_events_file(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    settings = get_settings()
    filename = (file.filename or "").lower()
    if not (filename.endswith(".csv") or filename.endswith(".json")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv and .json files are accepted for event ingestion.",
        )

    content = await file.read()
    if len(content) > settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit.",
        )
    if not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")

    if filename.endswith(".csv"):
        rows, err = parse_csv_upload(content)
        source_label = "csv_upload"
    else:
        rows, err = parse_json_upload(content)
        source_label = "json_upload"

    if err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)

    result = ingest_events(db, rows, ingested_by=user.id, default_source=source_label, run_detection=True)
    write_audit_log(
        db,
        action="events.upload_file",
        resource_type="security_event",
        user=user,
        ip_address=request.client.host if request.client else None,
        details={
            "filename": file.filename,
            "ingested": result["ingested_count"],
            "duplicates": result["duplicate_count"],
            "rejected": result["rejected_count"],
            "incidents_created": result["incidents_created"],
        },
    )
    await ws_manager.broadcast("events_ingested", result)
    return IngestResult(**result)


@router.post("/detect", tags=["Detection"])
async def trigger_detection_scan(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    result = run_detection_engine(db)
    write_audit_log(
        db,
        action="detection.manual_scan",
        resource_type="incident",
        user=user,
        ip_address=request.client.host if request.client else None,
        details=result,
    )
    await ws_manager.broadcast("detection_completed", result)
    return result


@router.get("/{event_id}", response_model=EventOut)
def get_event(
    event_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    ev = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Security event not found.")
    return ev

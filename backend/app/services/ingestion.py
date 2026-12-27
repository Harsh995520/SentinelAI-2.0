"""Safe ingestion service for CSV, JSON, and API security events."""
import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from pydantic import ValidationError
from sqlalchemy.orm import Session
from app.db.models import SecurityEvent
from app.schemas.events import EventIn
from app.services.detection import run_detection_engine


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        v = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(v)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                try:
                    return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
    return datetime.now(timezone.utc)


def _compute_event_hash(ev: EventIn, ts: datetime) -> str:
    key = "|".join(
        [
            ts.isoformat(),
            ev.source,
            ev.event_type,
            ev.source_ip or "",
            ev.username or "",
            ev.hostname or "",
            ev.status or "",
            ev.action or "",
            ev.command_line or "",
            ev.message[:160],
        ]
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _normalize_row(raw: Dict[str, Any], default_source: str = "upload") -> Dict[str, Any]:
    lowered = {str(k).strip().lower(): v for k, v in raw.items() if k is not None}

    def pick(*keys, default=None):
        for k in keys:
            if k in lowered and lowered[k] not in (None, ""):
                return lowered[k]
        return default

    sev = str(pick("severity", "level", default="low")).strip().lower()
    if sev not in ("low", "medium", "high", "critical"):
        sev = {"warn": "medium", "warning": "medium", "error": "high", "info": "low", "informational": "low"}.get(sev, "low")

    return {
        "timestamp": _parse_timestamp(pick("timestamp", "time", "created_at", "event_time")),
        "source": str(pick("source", "log_source", "system", default=default_source))[:100],
        "event_type": str(pick("event_type", "type", "category", "event", default="security_event"))[:100],
        "severity": sev,
        "source_ip": str(pick("source_ip", "src_ip", "client_ip", "ip"))[:64] if pick("source_ip", "src_ip", "client_ip", "ip") else None,
        "dest_ip": str(pick("dest_ip", "dst_ip", "target_ip"))[:64] if pick("dest_ip", "dst_ip", "target_ip") else None,
        "username": str(pick("username", "user", "account"))[:120] if pick("username", "user", "account") else None,
        "hostname": str(pick("hostname", "host", "device", "computer"))[:120] if pick("hostname", "host", "device", "computer") else None,
        "action": str(pick("action", "activity"))[:100] if pick("action", "activity") else None,
        "status": str(pick("status", "outcome", "result"))[:50] if pick("status", "outcome", "result") else None,
        "process_name": str(pick("process_name", "process"))[:255] if pick("process_name", "process") else None,
        "command_line": str(pick("command_line", "cmd", "command")) if pick("command_line", "cmd", "command") else None,
        "geo_country": str(pick("geo_country", "country", "geo"))[:64] if pick("geo_country", "country", "geo") else None,
        "resource": str(pick("resource", "path", "url", "endpoint"))[:255] if pick("resource", "path", "url", "endpoint") else None,
        "message": str(pick("message", "msg", "description", default="")),
        "raw_payload": {str(k): v for k, v in raw.items()},
    }


def ingest_events(
    db: Session,
    raw_items: List[Dict[str, Any]],
    ingested_by: Optional[str] = None,
    default_source: str = "api",
    run_detection: bool = True,
) -> Dict[str, Any]:
    ingested: List[SecurityEvent] = []
    duplicates = 0
    rejected = 0
    errors: List[str] = []

    seen_hashes = set()
    for idx, raw in enumerate(raw_items):
        if not isinstance(raw, dict):
            rejected += 1
            errors.append(f"Row {idx + 1}: expected JSON object.")
            continue
        try:
            normalized = _normalize_row(raw, default_source=default_source)
            validated = EventIn.model_validate(normalized)
        except ValidationError as exc:
            rejected += 1
            errors.append(f"Row {idx + 1}: {exc.errors()[0].get('msg', 'validation failed')}")
            continue

        ts = _parse_timestamp(validated.timestamp)
        ev_hash = _compute_event_hash(validated, ts)
        if ev_hash in seen_hashes or db.query(SecurityEvent.id).filter(SecurityEvent.dedup_hash == ev_hash).first():
            duplicates += 1
            continue
        seen_hashes.add(ev_hash)

        ev = SecurityEvent(
            timestamp=ts,
            source=validated.source,
            event_type=validated.event_type,
            severity=validated.severity,
            source_ip=validated.source_ip,
            dest_ip=validated.dest_ip,
            username=validated.username,
            hostname=validated.hostname,
            action=validated.action,
            status=validated.status,
            process_name=validated.process_name,
            command_line=validated.command_line,
            geo_country=validated.geo_country,
            resource=validated.resource,
            message=validated.message,
            raw_payload=validated.raw_payload,
            ingested_by=ingested_by,
            dedup_hash=ev_hash,
        )
        db.add(ev)
        ingested.append(ev)

    if ingested:
        db.commit()
        for ev in ingested:
            db.refresh(ev)

    det_summary = {"incidents_created": 0, "incidents_updated": 0, "incident_ids": []}
    if run_detection and ingested:
        det_summary = run_detection_engine(db, events_scope=ingested)

    return {
        "ingested_count": len(ingested),
        "duplicate_count": duplicates,
        "rejected_count": rejected,
        "errors": errors[:20],
        "incidents_created": det_summary["incidents_created"],
        "incidents_updated": det_summary["incidents_updated"],
        "incident_ids": det_summary["incident_ids"],
    }


def parse_csv_upload(content_bytes: bytes) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    try:
        text = content_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return [], "CSV file must be UTF-8 encoded."
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return [], "CSV file contains no header row."
    rows = [dict(row) for row in reader if any(v and str(v).strip() for v in row.values())]
    if len(rows) > 5000:
        return [], "CSV upload exceeds the maximum of 5,000 events per batch."
    return rows, None


def parse_json_upload(content_bytes: bytes) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    try:
        data = json.loads(content_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], f"Invalid JSON upload: {exc}"
    if isinstance(data, dict):
        if "events" in data and isinstance(data["events"], list):
            items = data["events"]
        else:
            items = [data]
    elif isinstance(data, list):
        items = data
    else:
        return [], "JSON payload must be an object, an array of event objects, or {'events': [...]}."
    if len(items) > 5000:
        return [], "JSON upload exceeds the maximum of 5,000 events per batch."
    return items, None

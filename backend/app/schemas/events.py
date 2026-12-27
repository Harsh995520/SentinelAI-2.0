from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EventIn(BaseModel):
    timestamp: Optional[datetime] = None
    source: str = Field(default="api", min_length=1, max_length=100)
    event_type: str = Field(..., min_length=1, max_length=100)
    severity: str = Field(default="low", pattern="^(low|medium|high|critical)$")
    source_ip: Optional[str] = Field(default=None, max_length=64)
    dest_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=120)
    hostname: Optional[str] = Field(default=None, max_length=120)
    action: Optional[str] = Field(default=None, max_length=100)
    status: Optional[str] = Field(default=None, max_length=50)
    process_name: Optional[str] = Field(default=None, max_length=255)
    command_line: Optional[str] = None
    geo_country: Optional[str] = Field(default=None, max_length=64)
    resource: Optional[str] = Field(default=None, max_length=255)
    message: str = Field(default="")
    raw_payload: Dict[str, Any] = Field(default_factory=dict)


class EventOut(BaseModel):
    id: str
    timestamp: datetime
    source: str
    event_type: str
    severity: str
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    geo_country: Optional[str] = None
    resource: Optional[str] = None
    message: str
    incident_id: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class EventListResponse(BaseModel):
    items: List[EventOut]
    total: int
    page: int
    page_size: int


class IngestResult(BaseModel):
    ingested_count: int
    duplicate_count: int
    rejected_count: int
    errors: List[str] = Field(default_factory=list)
    incidents_created: int
    incidents_updated: int
    incident_ids: List[str] = Field(default_factory=list)

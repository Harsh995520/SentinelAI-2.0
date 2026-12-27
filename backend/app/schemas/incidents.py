from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from app.schemas.events import EventOut


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    description: str = Field(default="")
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    source_ip: Optional[str] = Field(default=None, max_length=64)
    affected_users: List[str] = Field(default_factory=list)
    affected_hosts: List[str] = Field(default_factory=list)
    detection_rule_id: Optional[str] = Field(default="MANUAL-001", max_length=32)
    detection_rule_name: Optional[str] = Field(default="Manual Analyst Escalation", max_length=150)
    event_ids: List[str] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(open|investigating|contained|resolved|closed|false_positive)$")
    note: Optional[str] = Field(default="", max_length=500)


class MitreMappingOut(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str
    url: str
    reason: str
    confidence: str = "medium"


class IncidentOut(BaseModel):
    id: str
    incident_code: str
    title: str
    description: str
    severity: str
    status: str
    risk_score: float
    risk_breakdown: Dict[str, Any]
    confidence: float
    detection_rule_id: Optional[str] = None
    detection_rule_name: Optional[str] = None
    detection_explanation: str
    source_ip: Optional[str] = None
    affected_users: List[str]
    affected_hosts: List[str]
    evidence: List[Dict[str, Any]]
    mitre_mappings: List[Dict[str, Any]]
    latest_report: Optional[Dict[str, Any]] = None
    event_count: int
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class IncidentDetailOut(IncidentOut):
    events: List[EventOut] = Field(default_factory=list)
    recommendation_count: int = 0
    investigation_count: int = 0


class IncidentListResponse(BaseModel):
    items: List[IncidentOut]
    total: int
    page: int
    page_size: int

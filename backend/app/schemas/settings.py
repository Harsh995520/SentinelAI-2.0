from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DetectionRuleOut(BaseModel):
    id: str
    name: str
    description: str
    enabled: bool
    severity: str
    threshold: int
    window_minutes: int
    mitre_techniques: List[str]
    parameters: Dict[str, Any]
    updated_at: datetime

    model_config = {"from_attributes": True}


class DetectionRuleUpdate(BaseModel):
    enabled: Optional[bool] = None
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    threshold: Optional[int] = Field(default=None, ge=1, le=500)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)


class LLMStatusOut(BaseModel):
    provider: str
    base_url: str
    model: str
    configured: bool
    api_key_masked: str
    timeout_seconds: float
    max_retries: int
    mode: str  # llm_ready | deterministic_fallback


class LLMTestRequest(BaseModel):
    provider: Optional[str] = None
    base_url: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None


class LLMTestResponse(BaseModel):
    success: bool
    provider: str
    base_url: str
    model: str
    status_code: Optional[int] = None
    latency_ms: int
    message: str
    sample_response: Optional[str] = None


class AnalyticsOverviewOut(BaseModel):
    total_events: int
    active_incidents: int
    critical_incidents: int
    resolved_incidents: int
    pending_approvals: int
    average_risk_score: float
    knowledge_documents: int
    total_investigations: int
    severity_distribution: List[Dict[str, Any]]
    status_distribution: List[Dict[str, Any]]
    risk_distribution: List[Dict[str, Any]]
    incident_trends: List[Dict[str, Any]]
    rule_hits: List[Dict[str, Any]]
    top_source_ips: List[Dict[str, Any]]
    recent_activity: List[Dict[str, Any]]
    agent_status_summary: List[Dict[str, Any]]

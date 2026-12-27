from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class ApprovalRecordOut(BaseModel):
    id: str
    recommendation_id: str
    incident_id: str
    decided_by_email: str
    decision: str
    comment: str
    simulated_execution: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ResponseRecommendationOut(BaseModel):
    id: str
    incident_id: str
    incident_code: Optional[str] = None
    incident_title: Optional[str] = None
    session_id: Optional[str] = None
    action_type: str
    title: str
    description: str
    rationale: str
    priority: str
    target: Optional[str] = None
    requires_approval: bool
    is_destructive: bool
    status: str
    execution_result: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    approvals: List[ApprovalRecordOut] = Field(default_factory=list)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approved|rejected)$")
    comment: str = Field(default="", max_length=1000)


class AuditLogOut(BaseModel):
    id: str
    actor_email: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    status: str
    ip_address: Optional[str] = None
    details: dict
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogListResponse(BaseModel):
    items: List[AuditLogOut]
    total: int
    page: int
    page_size: int

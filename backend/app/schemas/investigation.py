from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AgentExecutionOut(BaseModel):
    id: str
    session_id: str
    incident_id: str
    agent_name: str
    step_order: int
    status: str
    execution_mode: str
    input_summary: str
    output_data: Dict[str, Any]
    error_message: Optional[str] = None
    duration_ms: int
    started_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class InvestigationSessionOut(BaseModel):
    id: str
    incident_id: str
    triggered_by: Optional[str] = None
    status: str
    execution_mode: str
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_fallback_reason: Optional[str] = None
    summary: str
    final_report: Optional[Dict[str, Any]] = None
    total_duration_ms: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    agent_executions: List[AgentExecutionOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class TriggerInvestigationRequest(BaseModel):
    prefer_llm: bool = Field(default=True)
    top_k_rag: int = Field(default=4, ge=1, le=10)

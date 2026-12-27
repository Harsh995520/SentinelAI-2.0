from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.agents.copilot import run_copilot_agent
from app.agents.graph import run_incident_investigation
from app.api.deps import get_current_user, require_roles
from app.db.base import get_db
from app.db.models import AgentExecution, Incident, InvestigationSession, User
from app.schemas.investigation import (
    AgentExecutionOut,
    InvestigationSessionOut,
    TriggerInvestigationRequest,
)
from app.services.audit import write_audit_log

router = APIRouter(tags=["Investigations & Agents"])


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    prefer_llm: bool = Field(default=True)


@router.post("/agents/copilot")
def ask_copilot_agent(
    payload: CopilotRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = run_copilot_agent(db=db, question=payload.question, prefer_llm=payload.prefer_llm)
    write_audit_log(
        db,
        action="agents.copilot_query",
        resource_type="copilot_agent",
        user=user,
        ip_address=request.client.host if request.client else None,
        details={
            "execution_mode": result["execution_mode"],
            "tools": [t["tool"] for t in result["tool_trace"]],
            "duration_ms": result["duration_ms"],
        },
    )
    return result


@router.post(
    "/incidents/{incident_id}/investigate",
    response_model=InvestigationSessionOut,
    status_code=status.HTTP_201_CREATED,
)
def investigate_incident(
    incident_id: str,
    payload: TriggerInvestigationRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    inc = db.query(Incident).filter(or_(Incident.id == incident_id, Incident.incident_code == incident_id)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    session = run_incident_investigation(
        db=db,
        incident=inc,
        triggered_by=user.id,
        prefer_llm=payload.prefer_llm,
        top_k_rag=payload.top_k_rag,
    )
    write_audit_log(
        db,
        action="investigation.run",
        resource_type="investigation_session",
        resource_id=session.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={
            "incident_code": inc.incident_code,
            "execution_mode": session.execution_mode,
            "duration_ms": session.total_duration_ms,
        },
    )
    executions = (
        db.query(AgentExecution)
        .filter(AgentExecution.session_id == session.id)
        .order_by(AgentExecution.step_order.asc())
        .all()
    )
    out = InvestigationSessionOut.model_validate(session)
    out.agent_executions = [AgentExecutionOut.model_validate(a) for a in executions]
    return out


@router.get("/incidents/{incident_id}/investigations", response_model=List[InvestigationSessionOut])
def list_incident_investigations(
    incident_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    inc = db.query(Incident).filter(or_(Incident.id == incident_id, Incident.incident_code == incident_id)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    sessions = (
        db.query(InvestigationSession)
        .filter(InvestigationSession.incident_id == inc.id)
        .order_by(InvestigationSession.started_at.desc())
        .all()
    )
    result = []
    for s in sessions:
        executions = (
            db.query(AgentExecution)
            .filter(AgentExecution.session_id == s.id)
            .order_by(AgentExecution.step_order.asc())
            .all()
        )
        out = InvestigationSessionOut.model_validate(s)
        out.agent_executions = [AgentExecutionOut.model_validate(a) for a in executions]
        result.append(out)
    return result


@router.get("/agents/executions", response_model=List[AgentExecutionOut])
def list_agent_executions(
    limit: int = Query(100, ge=1, le=500),
    agent_name: Optional[str] = None,
    execution_mode: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(AgentExecution)
    if agent_name:
        q = q.filter(AgentExecution.agent_name == agent_name)
    if execution_mode:
        q = q.filter(AgentExecution.execution_mode == execution_mode)
    return q.order_by(AgentExecution.started_at.desc()).limit(limit).all()


@router.get("/agents/sessions", response_model=List[InvestigationSessionOut])
def list_investigation_sessions(
    limit: int = Query(30, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    sessions = (
        db.query(InvestigationSession)
        .order_by(InvestigationSession.started_at.desc())
        .limit(limit)
        .all()
    )
    result = []
    for s in sessions:
        executions = (
            db.query(AgentExecution)
            .filter(AgentExecution.session_id == s.id)
            .order_by(AgentExecution.step_order.asc())
            .all()
        )
        out = InvestigationSessionOut.model_validate(s)
        out.agent_executions = [AgentExecutionOut.model_validate(a) for a in executions]
        result.append(out)
    return result

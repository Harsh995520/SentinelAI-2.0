"""Compiled LangGraph workflow orchestrating all 7 specialist SOC agents."""
import logging
import time
from datetime import datetime, timezone
from typing import Optional
from langgraph.graph import END, START, StateGraph
from sqlalchemy.orm import Session
from app.agents.nodes import build_agent_nodes
from app.agents.state import InvestigationState
from app.db.models import (
    AgentExecution,
    Incident,
    InvestigationSession,
    ResponseRecommendation,
)
from app.services.llm_provider import LLMProviderClient
from app.services.ws_manager import ws_manager

logger = logging.getLogger(__name__)


def compile_investigation_graph(db: Session, llm_client: LLMProviderClient):
    nodes = build_agent_nodes(db, llm_client)
    workflow = StateGraph(InvestigationState)

    workflow.add_node("detection_agent", nodes["detection_agent"])
    workflow.add_node("investigation_agent", nodes["investigation_agent"])
    workflow.add_node("threat_intel_agent", nodes["threat_intel_agent"])
    workflow.add_node("rag_knowledge_agent", nodes["rag_knowledge_agent"])
    workflow.add_node("risk_assessment_agent", nodes["risk_assessment_agent"])
    workflow.add_node("response_recommendation_agent", nodes["response_recommendation_agent"])
    workflow.add_node("reporting_agent", nodes["reporting_agent"])

    workflow.add_edge(START, "detection_agent")
    workflow.add_edge("detection_agent", "investigation_agent")
    workflow.add_edge("investigation_agent", "threat_intel_agent")
    workflow.add_edge("threat_intel_agent", "rag_knowledge_agent")
    workflow.add_edge("rag_knowledge_agent", "risk_assessment_agent")
    workflow.add_edge("risk_assessment_agent", "response_recommendation_agent")
    workflow.add_edge("response_recommendation_agent", "reporting_agent")
    workflow.add_edge("reporting_agent", END)

    return workflow.compile()


def run_incident_investigation(
    db: Session,
    incident: Incident,
    triggered_by: Optional[str] = None,
    prefer_llm: bool = True,
    top_k_rag: int = 4,
    llm_client: Optional[LLMProviderClient] = None,
) -> InvestigationSession:
    client = llm_client or LLMProviderClient()
    start_ts = time.monotonic()

    session = InvestigationSession(
        incident_id=incident.id,
        triggered_by=triggered_by,
        status="running",
        execution_mode="llm" if (prefer_llm and client.is_configured) else "deterministic_fallback",
        llm_provider=client.provider,
        llm_model=client.model or None,
    )
    db.add(session)
    db.flush()

    event_dicts = [
        {
            "id": ev.id,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else "",
            "event_type": ev.event_type,
            "severity": ev.severity,
            "source_ip": ev.source_ip,
            "username": ev.username,
            "hostname": ev.hostname,
            "status": ev.status,
            "command_line": ev.command_line,
            "geo_country": ev.geo_country,
            "message": ev.message,
        }
        for ev in sorted(incident.events or [], key=lambda e: e.timestamp)
    ]

    initial_state: InvestigationState = {
        "session_id": session.id,
        "incident_id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "source_ip": incident.source_ip,
        "detection_rule_id": incident.detection_rule_id,
        "detection_rule_name": incident.detection_rule_name,
        "detection_explanation": incident.detection_explanation,
        "affected_users": list(incident.affected_users or []),
        "affected_hosts": list(incident.affected_hosts or []),
        "event_count": len(event_dicts),
        "events": event_dicts,
        "evidence": list(incident.evidence or []),
        "prefer_llm": prefer_llm,
        "top_k_rag": top_k_rag,
        "llm_used_any": False,
        "llm_fallback_reasons": [],
        "llm_provider": client.provider,
        "llm_model": client.model,
        "trace": [],
    }

    ws_manager.broadcast_sync(
        "investigation_started",
        {"incident_id": incident.id, "incident_code": incident.incident_code, "session_id": session.id},
    )

    try:
        graph = compile_investigation_graph(db, client)
        final_state = graph.invoke(initial_state)

        trace = final_state.get("trace") or []
        for step in trace:
            ae = AgentExecution(
                session_id=session.id,
                incident_id=incident.id,
                agent_name=step["agent_name"],
                step_order=step["step_order"],
                status=step["status"],
                execution_mode=step["execution_mode"],
                input_summary=step.get("input_summary", ""),
                output_data=step.get("output_data") or {},
                error_message=step.get("error_message"),
                duration_ms=int(step.get("duration_ms") or 0),
                completed_at=datetime.now(timezone.utc),
            )
            db.add(ae)

        # Persist verified MITRE mappings, risk updates, and report on incident
        ti_mappings = (final_state.get("threat_intel_output") or {}).get("mitre_mappings")
        if ti_mappings:
            incident.mitre_mappings = ti_mappings

        risk_out = final_state.get("risk_output") or {}
        if risk_out.get("risk_score") is not None:
            incident.risk_score = float(risk_out["risk_score"])
            incident.risk_breakdown = risk_out.get("breakdown") or incident.risk_breakdown
            incident.severity = risk_out.get("severity") or incident.severity

        report = final_state.get("report_output") or {}
        incident.latest_report = report
        if incident.status == "open":
            incident.status = "investigating"

        # Save new human-approval recommendations (avoid duplicating exact same pending titles)
        existing_titles = {
            r.title.lower()
            for r in db.query(ResponseRecommendation).filter(
                ResponseRecommendation.incident_id == incident.id,
                ResponseRecommendation.status == "pending_approval",
            ).all()
        }
        for rec in (final_state.get("response_output") or {}).get("recommendations", []):
            title = str(rec.get("title", "")).strip()
            if not title or title.lower() in existing_titles:
                continue
            existing_titles.add(title.lower())
            db.add(
                ResponseRecommendation(
                    incident_id=incident.id,
                    session_id=session.id,
                    action_type=rec.get("action_type", "containment_proposal"),
                    title=title,
                    description=rec.get("description", ""),
                    rationale=rec.get("rationale", ""),
                    priority=rec.get("priority", "medium"),
                    target=rec.get("target"),
                    requires_approval=True,
                    is_destructive=bool(rec.get("is_destructive", True)),
                    status="pending_approval",
                )
            )

        llm_used = bool(final_state.get("llm_used_any"))
        fallback_reasons = final_state.get("llm_fallback_reasons") or []
        session.status = "completed"
        session.execution_mode = "llm" if llm_used else "deterministic_fallback"
        session.llm_fallback_reason = fallback_reasons[0] if (not llm_used and fallback_reasons) else None
        session.summary = report.get("executive_summary", "")
        session.final_report = report
        session.shared_state_snapshot = {
            "detection_output": final_state.get("detection_output"),
            "investigation_output": final_state.get("investigation_output"),
            "threat_intel_output": final_state.get("threat_intel_output"),
            "rag_output": final_state.get("rag_output"),
            "risk_output": final_state.get("risk_output"),
            "response_output": final_state.get("response_output"),
        }
        session.total_duration_ms = int((time.monotonic() - start_ts) * 1000)
        session.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(session)

        ws_manager.broadcast_sync(
            "investigation_completed",
            {
                "incident_id": incident.id,
                "incident_code": incident.incident_code,
                "session_id": session.id,
                "execution_mode": session.execution_mode,
                "risk_score": incident.risk_score,
            },
        )
        return session

    except Exception as exc:
        logger.exception("Investigation workflow failed for incident %s", incident.id)
        session.status = "failed"
        session.llm_fallback_reason = str(exc)[:500]
        session.total_duration_ms = int((time.monotonic() - start_ts) * 1000)
        session.completed_at = datetime.now(timezone.utc)
        db.commit()
        raise

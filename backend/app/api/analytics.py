from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.api.deps import get_current_user
from app.db.base import get_db
from app.db.models import (
    AgentExecution,
    AuditLog,
    Incident,
    InvestigationSession,
    KnowledgeDocument,
    ResponseRecommendation,
    SecurityEvent,
    User,
)
from app.schemas.settings import AnalyticsOverviewOut

router = APIRouter(prefix="/analytics", tags=["Analytics"])


@router.get("/overview", response_model=AnalyticsOverviewOut)
def get_overview(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    total_events = db.query(SecurityEvent).count()
    incidents = db.query(Incident).all()
    pending_approvals = db.query(ResponseRecommendation).filter(ResponseRecommendation.status == "pending_approval").count()
    knowledge_documents = db.query(KnowledgeDocument).count()
    total_investigations = db.query(InvestigationSession).count()

    active_incidents = sum(1 for i in incidents if i.status in ("open", "investigating"))
    critical_incidents = sum(1 for i in incidents if i.severity == "critical" and i.status not in ("closed", "false_positive"))
    resolved_incidents = sum(1 for i in incidents if i.status in ("contained", "resolved", "closed"))
    avg_risk = round(sum(i.risk_score for i in incidents) / len(incidents), 1) if incidents else 0.0

    sev_counts = Counter(i.severity for i in incidents)
    severity_distribution = [
        {"name": "Critical", "key": "critical", "value": sev_counts.get("critical", 0), "color": "#ef4444"},
        {"name": "High", "key": "high", "value": sev_counts.get("high", 0), "color": "#f97316"},
        {"name": "Medium", "key": "medium", "value": sev_counts.get("medium", 0), "color": "#eab308"},
        {"name": "Low", "key": "low", "value": sev_counts.get("low", 0), "color": "#10b981"},
    ]

    status_counts = Counter(i.status for i in incidents)
    status_distribution = [
        {"name": s.replace("_", " ").title(), "key": s, "value": count}
        for s, count in status_counts.items()
    ]

    risk_buckets = {"0-25": 0, "26-50": 0, "51-75": 0, "76-100": 0}
    for i in incidents:
        if i.risk_score <= 25:
            risk_buckets["0-25"] += 1
        elif i.risk_score <= 50:
            risk_buckets["26-50"] += 1
        elif i.risk_score <= 75:
            risk_buckets["51-75"] += 1
        else:
            risk_buckets["76-100"] += 1
    risk_distribution = [{"bucket": k, "count": v} for k, v in risk_buckets.items()]

    # Incident trends over the last 7 days
    now = datetime.now(timezone.utc)
    day_buckets = {(now - timedelta(days=d)).strftime("%Y-%m-%d"): {"date": (now - timedelta(days=d)).strftime("%b %d"), "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0} for d in range(6, -1, -1)}
    for inc in incidents:
        ts = inc.first_seen_at or inc.created_at
        if ts:
            key = ts.strftime("%Y-%m-%d")
            if key in day_buckets:
                day_buckets[key][inc.severity] = day_buckets[key].get(inc.severity, 0) + 1
                day_buckets[key]["total"] += 1
    incident_trends = list(day_buckets.values())

    rule_counter = Counter(f"{i.detection_rule_id or 'MANUAL'}|{i.detection_rule_name or 'Manual'}" for i in incidents)
    rule_hits = [
        {"rule_id": k.split("|")[0], "rule_name": k.split("|")[1], "count": c}
        for k, c in rule_counter.most_common(8)
    ]

    # Top source IPs from events & incidents
    ip_events = db.query(SecurityEvent.source_ip, SecurityEvent.severity, SecurityEvent.status).filter(SecurityEvent.source_ip.isnot(None)).all()
    ip_stats: dict = defaultdict(lambda: {"count": 0, "failed": 0, "high_sev": 0})
    for sip, sev, st in ip_events:
        ip_stats[sip]["count"] += 1
        if str(st or "").lower() in ("failed", "denied", "error"):
            ip_stats[sip]["failed"] += 1
        if sev in ("high", "critical"):
            ip_stats[sip]["high_sev"] += 1
    top_source_ips = sorted(
        [{"source_ip": ip, **vals} for ip, vals in ip_stats.items()],
        key=lambda x: x["count"],
        reverse=True,
    )[:8]

    # Recent activity from audit logs
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(10).all()
    recent_activity = [
        {
            "id": l.id,
            "action": l.action,
            "actor_email": l.actor_email,
            "resource_type": l.resource_type,
            "status": l.status,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]

    # Agent status summary
    agent_execs = db.query(AgentExecution).all()
    agent_map: dict = defaultdict(lambda: {"runs": 0, "llm_runs": 0, "fallback_runs": 0, "total_ms": 0, "errors": 0})
    for ae in agent_execs:
        entry = agent_map[ae.agent_name]
        entry["runs"] += 1
        if ae.execution_mode == "llm":
            entry["llm_runs"] += 1
        elif ae.execution_mode == "deterministic_fallback":
            entry["fallback_runs"] += 1
        if ae.status == "failed":
            entry["errors"] += 1
        entry["total_ms"] += ae.duration_ms

    ordered_agents = [
        "Detection Agent",
        "Investigation Agent",
        "Threat Intelligence Agent",
        "RAG Knowledge Agent",
        "Risk Assessment Agent",
        "Response Recommendation Agent",
        "Reporting Agent",
    ]
    agent_status_summary = [
        {
            "agent_name": name,
            "runs": agent_map[name]["runs"],
            "llm_runs": agent_map[name]["llm_runs"],
            "fallback_runs": agent_map[name]["fallback_runs"],
            "avg_duration_ms": round(agent_map[name]["total_ms"] / agent_map[name]["runs"], 1) if agent_map[name]["runs"] else 0,
            "errors": agent_map[name]["errors"],
        }
        for name in ordered_agents
    ]

    return AnalyticsOverviewOut(
        total_events=total_events,
        active_incidents=active_incidents,
        critical_incidents=critical_incidents,
        resolved_incidents=resolved_incidents,
        pending_approvals=pending_approvals,
        average_risk_score=avg_risk,
        knowledge_documents=knowledge_documents,
        total_investigations=total_investigations,
        severity_distribution=severity_distribution,
        status_distribution=status_distribution,
        risk_distribution=risk_distribution,
        incident_trends=incident_trends,
        rule_hits=rule_hits,
        top_source_ips=top_source_ips,
        recent_activity=recent_activity,
        agent_status_summary=agent_status_summary,
    )

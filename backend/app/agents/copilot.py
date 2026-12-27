"""Interactive read-only AI SOC Copilot Agent powered by LangGraph.

Routes analyst questions to grounded SOC tools (incidents, events, RAG playbooks,
MITRE ATT&CK catalog, overview analytics), executes real queries against the live DB,
and synthesizes evidence-backed responses using the configured LLM or a clearly
labelled deterministic fallback. Never executes destructive actions.
"""
import json
import re
import time
from typing import Any, Dict, List, Optional, TypedDict
from langgraph.graph import END, START, StateGraph
from sqlalchemy import or_
from sqlalchemy.orm import Session
from app.db.models import Incident, ResponseRecommendation, SecurityEvent
from app.services.llm_provider import LLMProviderClient
from app.services.mitre import get_technique, list_all_techniques
from app.services.rag import search_knowledge


class CopilotState(TypedDict, total=False):
    question: str
    selected_tools: List[str]
    tool_outputs: Dict[str, Any]
    tool_trace: List[Dict[str, Any]]
    citations: List[Dict[str, str]]
    answer: str
    execution_mode: str
    fallback_reason: Optional[str]
    suggested_questions: List[str]


def _pick_tools(question: str) -> List[str]:
    q = question.lower()
    tools: List[str] = []

    if any(k in q for k in ("playbook", "sop", "contain", "remediat", "mitigat", "procedure", "rag", "document", "policy", "how should", "how to")):
        tools.append("search_playbooks")
    if re.search(r"\bt\d{4}(?:\.\d{3})?\b", q) or any(k in q for k in ("mitre", "att&ck", "attack technique", "tactic")):
        tools.append("lookup_mitre")
    if re.search(r"\binc-\d{4}-\d{4}\b", q) or any(k in q for k in ("incident", "critical", "high risk", "brute", "spray", "powershell", "privilege", "escalation", "attack", "alert", "breach")):
        tools.append("search_incidents")
    if any(k in q for k in ("event", "log", "ip ", "source ip", "failed login", "ssh", "sso", "telemetry")):
        tools.append("search_events")
    if any(k in q for k in ("summary", "overview", "status", "posture", "how many", "count", "dashboard", "approval", "pending", "metric")):
        tools.append("get_soc_overview")

    if not tools:
        tools = ["get_soc_overview", "search_incidents", "search_playbooks"]
    return tools[:4]


def _run_tools(db: Session, question: str, tool_names: List[str]):
    outputs: Dict[str, Any] = {}
    trace: List[Dict[str, Any]] = []
    citations: List[Dict[str, str]] = []
    q_low = question.lower()

    for name in tool_names:
        t0 = time.monotonic()
        if name == "get_soc_overview":
            incs = db.query(Incident).all()
            pending = db.query(ResponseRecommendation).filter(ResponseRecommendation.status == "pending_approval").count()
            ev_count = db.query(SecurityEvent).count()
            data = {
                "total_events": ev_count,
                "total_incidents": len(incs),
                "active_incidents": sum(1 for i in incs if i.status in ("open", "investigating")),
                "critical_incidents": sum(1 for i in incs if i.severity == "critical"),
                "pending_approvals": pending,
                "average_risk_score": round(sum(i.risk_score for i in incs) / len(incs), 1) if incs else 0.0,
            }
            summary = f"Fetched SOC posture ({data['total_incidents']} incidents, {data['critical_incidents']} critical, {pending} pending approvals)."
            outputs[name] = data

        elif name == "search_incidents":
            q = db.query(Incident)
            code_match = re.search(r"(INC-\d{4}-\d{4})", question, re.I)
            if code_match:
                q = q.filter(Incident.incident_code.ilike(code_match.group(1)))
            elif "critical" in q_low:
                q = q.filter(Incident.severity == "critical")
            elif "brute" in q_low:
                q = q.filter(or_(Incident.title.ilike("%brute%"), Incident.detection_rule_id == "RULE-BF-001", Incident.detection_rule_id == "RULE-FS-003"))
            elif "spray" in q_low:
                q = q.filter(or_(Incident.title.ilike("%spray%"), Incident.detection_rule_id == "RULE-PS-002"))
            elif "powershell" in q_low or "process" in q_low:
                q = q.filter(or_(Incident.title.ilike("%process%"), Incident.detection_rule_id == "RULE-SP-008"))
            elif "privilege" in q_low or "sudo" in q_low:
                q = q.filter(or_(Incident.title.ilike("%privilege%"), Incident.detection_rule_id == "RULE-PE-005"))

            rows = q.order_by(Incident.risk_score.desc()).limit(6).all()
            if not rows:
                rows = db.query(Incident).order_by(Incident.risk_score.desc()).limit(5).all()
            data = [
                {
                    "id": i.id,
                    "incident_code": i.incident_code,
                    "title": i.title,
                    "severity": i.severity,
                    "status": i.status,
                    "risk_score": i.risk_score,
                    "rule_id": i.detection_rule_id,
                    "source_ip": i.source_ip,
                    "event_count": i.event_count,
                    "mitre_ids": [m.get("technique_id") for m in (i.mitre_mappings or [])],
                }
                for i in rows
            ]
            for item in data[:4]:
                citations.append({"type": "incident", "label": item["incident_code"], "detail": item["title"]})
            summary = f"Queried {len(data)} incident(s) ordered by risk score."
            outputs[name] = data

        elif name == "search_events":
            ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", question)
            q = db.query(SecurityEvent)
            if ip_match:
                q = q.filter(SecurityEvent.source_ip == ip_match.group(1))
            elif "fail" in q_low:
                q = q.filter(SecurityEvent.status.ilike("%fail%"))
            rows = q.order_by(SecurityEvent.timestamp.desc()).limit(8).all()
            data = [
                {
                    "timestamp": e.timestamp.isoformat() if e.timestamp else "",
                    "event_type": e.event_type,
                    "severity": e.severity,
                    "source_ip": e.source_ip,
                    "username": e.username,
                    "status": e.status,
                    "message": e.message[:140],
                }
                for e in rows
            ]
            summary = f"Retrieved {len(data)} matching security event(s)."
            outputs[name] = data

        elif name == "search_playbooks":
            res = search_knowledge(db, query=question, top_k=3)
            data = {
                "embedding_backend": res["embedding_backend"],
                "matches": res["results"],
            }
            for m in res["results"]:
                citations.append({
                    "type": "playbook",
                    "label": m["document_title"],
                    "detail": f"{m['filename']} (similarity {m['score']})",
                })
            summary = f"Searched RAG knowledge base via {res['embedding_backend']} ({len(res['results'])} match(es))."
            outputs[name] = data

        elif name == "lookup_mitre":
            tids = re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", question, re.I)
            matches = []
            for tid in tids:
                t = get_technique(tid)
                if t:
                    matches.append(t)
            if not matches:
                for t in list_all_techniques():
                    if any(w in t["name"].lower() or w in t["tactic"].lower() for w in q_low.split() if len(w) > 3):
                        matches.append(t)
                matches = matches[:4]
            data = [
                {
                    "technique_id": m["technique_id"],
                    "name": m["name"],
                    "tactic": m["tactic"],
                    "detection_guidance": m["detection_guidance"],
                    "url": m["url"],
                }
                for m in matches
            ]
            for m in data[:4]:
                citations.append({"type": "mitre", "label": m["technique_id"], "detail": f"{m['name']} ({m['tactic']})"})
            summary = f"Validated {len(data)} technique(s) in local MITRE ATT&CK catalog."
            outputs[name] = data
        else:
            continue

        dur = int((time.monotonic() - t0) * 1000)
        trace.append({"tool": name, "status": "completed", "duration_ms": dur, "summary": summary})

    return outputs, trace, citations


def _build_deterministic_answer(question: str, outputs: Dict[str, Any]) -> str:
    parts: List[str] = []
    if "get_soc_overview" in outputs:
        ov = outputs["get_soc_overview"]
        parts.append(
            f"**Current SOC Posture:** {ov['total_events']} security events ingested, "
            f"{ov['total_incidents']} incidents total ({ov['active_incidents']} active, "
            f"{ov['critical_incidents']} critical), average risk score **{ov['average_risk_score']}/100**, "
            f"and **{ov['pending_approvals']}** response action(s) awaiting human approval."
        )

    if "search_incidents" in outputs and outputs["search_incidents"]:
        lines = [
            f"- **{i['incident_code']}** ({i['severity'].upper()}, risk `{i['risk_score']}`) — {i['title']} "
            f"[rule `{i['rule_id'] or 'MANUAL'}`, IP `{i['source_ip'] or 'n/a'}`, MITRE: {', '.join(i['mitre_ids']) or '—'}]"
            for i in outputs["search_incidents"]
        ]
        parts.append("**Matching Incidents:**\n" + "\n".join(lines))

    if "search_events" in outputs and outputs["search_events"]:
        lines = [
            f"- `{e['event_type']}` ({e['severity']}) from `{e['source_ip'] or 'n/a'}` user `{e['username'] or 'n/a'}` "
            f"status `{e['status'] or 'n/a'}` — {e['message']}"
            for e in outputs["search_events"][:5]
        ]
        parts.append("**Recent Matching Events:**\n" + "\n".join(lines))

    if "lookup_mitre" in outputs and outputs["lookup_mitre"]:
        lines = [
            f"- **{m['technique_id']} — {m['name']}** ({m['tactic']}): {m['detection_guidance']}"
            for m in outputs["lookup_mitre"]
        ]
        parts.append("**Verified MITRE ATT&CK Guidance:**\n" + "\n".join(lines))

    if "search_playbooks" in outputs:
        matches = outputs["search_playbooks"].get("matches") or []
        if matches:
            lines = [
                f"- **{m['document_title']}** (`{m['filename']}`, score `{m['score']}`): {m['excerpt'][:260]}..."
                for m in matches
            ]
            parts.append("**Grounded Playbook Excerpts (RAG):**\n" + "\n".join(lines))
        else:
            parts.append("No matching playbook passages were found in the RAG knowledge base.")

    if not parts:
        return f"I searched the SOC workspace for '{question}' but found no matching records."
    return "\n\n".join(parts)


def run_copilot_agent(
    db: Session,
    question: str,
    prefer_llm: bool = True,
    llm_client: Optional[LLMProviderClient] = None,
) -> Dict[str, Any]:
    client = llm_client or LLMProviderClient()
    start = time.monotonic()

    def route_node(state: CopilotState) -> Dict[str, Any]:
        return {"selected_tools": _pick_tools(state["question"])}

    def execute_tools_node(state: CopilotState) -> Dict[str, Any]:
        outputs, trace, citations = _run_tools(db, state["question"], state.get("selected_tools") or [])
        return {"tool_outputs": outputs, "tool_trace": trace, "citations": citations}

    def synthesize_node(state: CopilotState) -> Dict[str, Any]:
        outputs = state.get("tool_outputs") or {}
        det_answer = _build_deterministic_answer(state["question"], outputs)
        mode = "deterministic_fallback"
        fallback_reason: Optional[str] = None
        answer = det_answer

        if prefer_llm:
            res = client.chat_completion(
                system_prompt=(
                    "You are SentinelAI 2.0 SOC Copilot, a senior enterprise security analyst assistant. "
                    "Answer the analyst's question strictly using the provided tool outputs. "
                    "Never invent incident IDs, IPs, or MITRE technique IDs. Never claim to execute destructive actions. "
                    "Use concise markdown with clear citations."
                ),
                user_prompt=(
                    f"Analyst question: {state['question']}\n\n"
                    f"Live SOC tool outputs:\n{json.dumps(outputs, default=str)[:5500]}"
                ),
                expect_json=False,
                max_tokens=700,
            )
            if res.ok and res.content:
                answer = res.content
                mode = "llm"
            else:
                fallback_reason = res.error or "LLM provider unavailable."
        else:
            fallback_reason = "Deterministic mode requested by analyst."

        return {
            "answer": answer,
            "execution_mode": mode,
            "fallback_reason": fallback_reason,
            "suggested_questions": [
                "Summarize our current critical incidents and risk posture",
                "What does our brute force playbook recommend for containment?",
                "Explain MITRE T1110.003 and show matching incidents",
                "List recent failed login events and pending approvals",
            ],
        }

    graph = StateGraph(CopilotState)
    graph.add_node("route", route_node)
    graph.add_node("tools", execute_tools_node)
    graph.add_node("synthesize", synthesize_node)
    graph.add_edge(START, "route")
    graph.add_edge("route", "tools")
    graph.add_edge("tools", "synthesize")
    graph.add_edge("synthesize", END)
    compiled = graph.compile()

    final_state = compiled.invoke({"question": question.strip()})
    return {
        "question": question.strip(),
        "answer": final_state.get("answer", ""),
        "execution_mode": final_state.get("execution_mode", "deterministic_fallback"),
        "fallback_reason": final_state.get("fallback_reason"),
        "tool_trace": final_state.get("tool_trace") or [],
        "citations": final_state.get("citations") or [],
        "suggested_questions": final_state.get("suggested_questions") or [],
        "duration_ms": int((time.monotonic() - start) * 1000),
    }

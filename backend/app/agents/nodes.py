"""Seven specialist SOC agent nodes executed by LangGraph."""
import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy.orm import Session
from app.agents.state import InvestigationState
from app.services.detection import calculate_risk_score, classify_severity_from_score
from app.services.llm_provider import LLMProviderClient
from app.services.mitre import MITRE_TECHNIQUES, map_rule_and_events, validate_and_enrich_mappings
from app.services.rag import search_knowledge


def _compact_events_text(events: List[Dict[str, Any]], limit: int = 15) -> str:
    lines = []
    for ev in events[:limit]:
        lines.append(
            f"- [{ev.get('timestamp')}] type={ev.get('event_type')} src={ev.get('source_ip') or 'n/a'} "
            f"user={ev.get('username') or 'n/a'} host={ev.get('hostname') or 'n/a'} "
            f"status={ev.get('status') or 'n/a'} cmd={ev.get('command_line') or ''} msg={str(ev.get('message', ''))[:140]}"
        )
    return "\n".join(lines) if lines else "(No raw events attached)"


def _record_trace(
    state: InvestigationState,
    agent_name: str,
    step_order: int,
    status: str,
    execution_mode: str,
    input_summary: str,
    output_data: Dict[str, Any],
    duration_ms: int,
    error_message: str | None = None,
) -> List[Dict[str, Any]]:
    trace = list(state.get("trace") or [])
    trace.append(
        {
            "agent_name": agent_name,
            "step_order": step_order,
            "status": status,
            "execution_mode": execution_mode,
            "input_summary": input_summary,
            "output_data": output_data,
            "duration_ms": duration_ms,
            "error_message": error_message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
    return trace


def _add_fallback_reason(state: InvestigationState, reason: str | None) -> List[str]:
    reasons = list(state.get("llm_fallback_reasons") or [])
    if reason and reason not in reasons:
        reasons.append(reason)
    return reasons


def build_agent_nodes(db: Session, llm_client: LLMProviderClient):
    """Factory creating the 7 LangGraph node closures bound to the DB session and LLM client."""

    def detection_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        events = state.get("events") or []
        rule_id = state.get("detection_rule_id") or "MANUAL-001"
        rule_name = state.get("detection_rule_name") or "Manual Escalation"
        src_ip = state.get("source_ip")
        users = state.get("affected_users") or []
        failed_count = sum(1 for e in events if str(e.get("status", "")).lower() in ("failed", "denied", "failure", "error"))
        success_count = sum(1 for e in events if str(e.get("status", "")).lower() in ("success", "succeeded", "allowed", "ok"))

        patterns = []
        if failed_count >= 3:
            patterns.append(f"Observed {failed_count} failed security/auth events.")
        if failed_count >= 2 and success_count >= 1:
            patterns.append("Detected failed authentication attempts followed by a successful session.")
        if len(users) >= 3:
            patterns.append(f"Multiple user identities targeted ({len(users)} accounts).")
        if any(e.get("command_line") for e in events):
            patterns.append("Command-line execution telemetry present in correlated events.")
        if not patterns:
            patterns.append(f"Triggered by rule {rule_id} ({rule_name}).")

        output: Dict[str, Any] = {
            "rule_id": rule_id,
            "rule_name": rule_name,
            "source_ip": src_ip,
            "event_count": len(events),
            "failed_events": failed_count,
            "successful_events": success_count,
            "suspicious_patterns": patterns,
            "summary": f"Detection Agent verified {len(events)} correlated events under {rule_id} ({rule_name}).",
            "mode_note": "Deterministic telemetry correlation",
        }
        mode = "deterministic"
        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))
        err_msg = None

        if state.get("prefer_llm", True):
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Detection Agent in an enterprise SOC. Analyze the provided security events "
                    "and return STRICT JSON with keys: 'summary' (string), 'suspicious_patterns' (list of short strings), "
                    "'confidence_note' (string). Stay strictly grounded in the provided events."
                ),
                user_prompt=(
                    f"Incident: {state.get('title')}\nRule: {rule_id} - {rule_name}\n"
                    f"Events:\n{_compact_events_text(events)}"
                ),
                expect_json=True,
                max_tokens=450,
            )
            if res.ok and res.parsed_json:
                mode = "llm"
                llm_used_any = True
                output["summary"] = str(res.parsed_json.get("summary") or output["summary"])
                if isinstance(res.parsed_json.get("suspicious_patterns"), list):
                    output["suspicious_patterns"] = [str(p) for p in res.parsed_json["suspicious_patterns"][:8]]
                output["confidence_note"] = str(res.parsed_json.get("confidence_note") or "")
                output["mode_note"] = f"Analyzed by {res.provider}/{res.model}"
            elif not res.ok:
                mode = "deterministic_fallback"
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)
                output["mode_note"] = f"Deterministic fallback: {res.error}"

        dur = int((time.monotonic() - t0) * 1000)
        return {
            "detection_output": output,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Detection Agent", 1, "completed", mode,
                f"Analyzed {len(events)} events for {rule_id}", output, dur, err_msg,
            ),
        }

    def investigation_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        events = sorted(state.get("events") or [], key=lambda e: str(e.get("timestamp", "")))
        observed_evidence = []
        for ev in events[:10]:
            observed_evidence.append(
                f"{ev.get('timestamp')} | {ev.get('event_type')} | src={ev.get('source_ip') or 'n/a'} | "
                f"user={ev.get('username') or 'n/a'} | status={ev.get('status') or 'n/a'} | {str(ev.get('message', ''))[:120]}"
            )

        timeline_summary = (
            f"Activity spans from {events[0].get('timestamp')} to {events[-1].get('timestamp')} across {len(events)} event(s)."
            if events
            else "No linked event timestamps available."
        )

        hypotheses = [
            "Activity may represent automated credential attack, unauthorized access attempt, or scripted post-exploitation depending on asset ownership.",
        ]
        if state.get("detection_rule_id") == "RULE-FS-003":
            hypotheses.append("The successful login immediately following failures strongly indicates possible credential compromise.")
        elif state.get("detection_rule_id") == "RULE-SP-008":
            hypotheses.append("Execution of flagged command-line arguments suggests potential payload staging, discovery, or credential harvesting.")
        elif state.get("detection_rule_id") == "RULE-PE-005":
            hypotheses.append("Privilege change could be unauthorized escalation unless corroborated by an approved change ticket.")

        missing_info = [
            "Confirm whether the source IP belongs to an authorized corporate VPN, scanner, or CI/CD runner.",
            "Verify MFA challenge status and endpoint EDR process tree (parent-child ancestry).",
            "Check change-management tickets for legitimate administrative maintenance.",
        ]
        if not any(e.get("geo_country") for e in events):
            missing_info.append("GeoIP enrichment is missing for one or more source IP addresses.")

        output: Dict[str, Any] = {
            "timeline_summary": timeline_summary,
            "observed_evidence": observed_evidence,
            "hypotheses": hypotheses,
            "missing_information": missing_info,
            "mode_note": "Deterministic event sequence analysis",
        }
        mode = "deterministic"
        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))
        err_msg = None

        if state.get("prefer_llm", True):
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Investigation Agent in an enterprise SOC. Strictly separate observed evidence "
                    "from hypotheses. Return STRICT JSON with keys: 'timeline_summary' (string), "
                    "'observed_evidence' (list of strings), 'hypotheses' (list of strings), 'missing_information' (list of strings)."
                ),
                user_prompt=(
                    f"Incident: {state.get('title')}\nDetection Finding: {json.dumps(state.get('detection_output', {}))}\n"
                    f"Events:\n{_compact_events_text(events)}"
                ),
                expect_json=True,
                max_tokens=650,
            )
            if res.ok and res.parsed_json:
                mode = "llm"
                llm_used_any = True
                for k in ("timeline_summary",):
                    if res.parsed_json.get(k):
                        output[k] = str(res.parsed_json[k])
                for k in ("observed_evidence", "hypotheses", "missing_information"):
                    if isinstance(res.parsed_json.get(k), list) and res.parsed_json[k]:
                        output[k] = [str(x) for x in res.parsed_json[k][:10]]
                output["mode_note"] = f"Investigated by {res.provider}/{res.model}"
            elif not res.ok:
                mode = "deterministic_fallback"
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)
                output["mode_note"] = f"Deterministic fallback: {res.error}"

        dur = int((time.monotonic() - t0) * 1000)
        return {
            "investigation_output": output,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Investigation Agent", 2, "completed", mode,
                f"Correlated timeline across {len(events)} events", output, dur, err_msg,
            ),
        }

    def threat_intel_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        events = state.get("events") or []
        cmd_lines = [str(e.get("command_line")) for e in events if e.get("command_line")]
        deterministic_mappings = map_rule_and_events(state.get("detection_rule_id"), cmd_lines)

        mode = "deterministic"
        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))
        err_msg = None
        mappings = deterministic_mappings
        rejected_count = 0

        if state.get("prefer_llm", True):
            allowed_ids = ", ".join(sorted(MITRE_TECHNIQUES.keys()))
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Threat Intelligence Agent. Map the incident ONLY to valid MITRE ATT&CK technique IDs "
                    f"from this exact approved list: [{allowed_ids}]. NEVER invent technique IDs. "
                    "Return STRICT JSON with key 'mappings' as a list of objects: "
                    "{'technique_id': 'TXXXX', 'reason': '...', 'confidence': 'low|medium|high'}."
                ),
                user_prompt=(
                    f"Incident: {state.get('title')}\nRule: {state.get('detection_rule_id')}\n"
                    f"Events:\n{_compact_events_text(events, limit=10)}"
                ),
                expect_json=True,
                max_tokens=500,
            )
            if res.ok and res.parsed_json and isinstance(res.parsed_json.get("mappings"), list):
                raw_candidates = res.parsed_json["mappings"]
                validated = validate_and_enrich_mappings(raw_candidates)
                rejected_count = max(0, len(raw_candidates) - len(validated))
                if validated:
                    # Combine verified LLM mappings with deterministic baseline (deduplicated)
                    merged = validate_and_enrich_mappings(validated + deterministic_mappings)
                    mappings = merged
                    mode = "llm"
                    llm_used_any = True
            elif not res.ok:
                mode = "deterministic_fallback"
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)

        output = {
            "mitre_mappings": mappings,
            "verified_count": len(mappings),
            "rejected_unverified_ids": rejected_count,
            "summary": f"Mapped {len(mappings)} catalog-verified MITRE ATT&CK technique(s).",
        }
        dur = int((time.monotonic() - t0) * 1000)
        return {
            "threat_intel_output": output,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Threat Intelligence Agent", 3, "completed", mode,
                f"Mapped rule {state.get('detection_rule_id')} & {len(cmd_lines)} command lines to MITRE ATT&CK",
                output, dur, err_msg,
            ),
        }

    def rag_knowledge_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        query_parts = [
            state.get("title") or "",
            state.get("detection_rule_name") or "",
            state.get("description") or "",
        ]
        mitre_names = [m.get("name", "") for m in (state.get("threat_intel_output") or {}).get("mitre_mappings", [])]
        query = " ".join(query_parts + mitre_names).strip() or "security incident response playbook"
        top_k = int(state.get("top_k_rag") or 4)

        search_res = search_knowledge(db, query=query, top_k=top_k)
        output = {
            "query": query[:240],
            "embedding_backend": search_res["embedding_backend"],
            "total_chunks_indexed": search_res["total_chunks_indexed"],
            "references": search_res["results"],
            "summary": (
                f"Retrieved {len(search_res['results'])} grounded playbook passage(s) via {search_res['embedding_backend']}."
                if search_res["results"]
                else "No matching knowledge base documents indexed yet."
            ),
        }
        dur = int((time.monotonic() - t0) * 1000)
        return {
            "rag_output": output,
            "trace": _record_trace(
                state, "RAG Knowledge Agent", 4, "completed", "retrieval",
                f"Semantic search across {search_res['total_chunks_indexed']} indexed chunks",
                output, dur, None,
            ),
        }

    def risk_assessment_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        events = state.get("events") or []
        rule_id = state.get("detection_rule_id") or ""
        has_compromise = rule_id in ("RULE-FS-003", "RULE-PE-005", "RULE-SP-008")
        src_ip = state.get("source_ip") or ""
        is_ext = bool(src_ip and not src_ip.startswith(("10.", "192.168.", "127.")))
        confidence = 0.88 if has_compromise else 0.78
        score, breakdown = calculate_risk_score(
            severity=state.get("severity") or "medium",
            event_count=max(1, len(events)),
            confidence=confidence,
            affected_user_count=max(1, len(state.get("affected_users") or [])),
            has_compromise_signal=has_compromise,
            is_external_source=is_ext,
        )
        computed_severity = classify_severity_from_score(score, fallback=state.get("severity") or "medium")
        rationale = (
            f"Risk score {score}/100 ({computed_severity.upper()}) computed from severity base "
            f"({breakdown['severity_base']}), event volume (+{breakdown['volume_factor']}), "
            f"affected user breadth (+{breakdown['scope_breadth_factor']}), "
            f"compromise indicator (+{breakdown['compromise_indicator_bonus']}), and "
            f"external source weighting (+{breakdown['external_source_bonus']}), scaled by confidence "
            f"multiplier ({breakdown['confidence_multiplier']}x)."
        )

        output = {
            "risk_score": score,
            "severity": computed_severity,
            "confidence": confidence,
            "breakdown": breakdown,
            "explanation": rationale,
        }
        mode = "deterministic"
        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))
        err_msg = None

        if state.get("prefer_llm", True):
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Risk Assessment Agent. Given the deterministic risk breakdown, provide a concise "
                    "business-impact explanation. Return STRICT JSON with key 'explanation' (string). "
                    "Do not change the numeric score."
                ),
                user_prompt=(
                    f"Incident: {state.get('title')}\nScore: {score}/100 ({computed_severity})\n"
                    f"Breakdown: {json.dumps(breakdown)}\n"
                    f"Potential users: {state.get('affected_users')}"
                ),
                expect_json=True,
                max_tokens=300,
            )
            if res.ok and res.parsed_json and res.parsed_json.get("explanation"):
                mode = "llm"
                llm_used_any = True
                output["explanation"] = f"{rationale} {res.parsed_json['explanation']}"
            elif not res.ok:
                mode = "deterministic_fallback"
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)

        dur = int((time.monotonic() - t0) * 1000)
        return {
            "risk_output": output,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Risk Assessment Agent", 5, "completed", mode,
                f"Evaluated risk for {state.get('incident_code')} ({len(events)} events)",
                output, dur, err_msg,
            ),
        }

    def response_recommendation_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        rule_id = state.get("detection_rule_id") or ""
        src_ip = state.get("source_ip")
        users = state.get("affected_users") or []
        hosts = state.get("affected_hosts") or []
        primary_user = users[0] if users else None
        primary_host = hosts[0] if hosts else None

        recs: List[Dict[str, Any]] = []
        if src_ip:
            recs.append(
                {
                    "action_type": "block_ip_proposal",
                    "title": f"Propose temporary firewall block for {src_ip}",
                    "description": f"Draft a 24-hour perimeter WAF/firewall block rule targeting source IP {src_ip} pending analyst verification.",
                    "rationale": f"Source IP {src_ip} is directly associated with {state.get('incident_code')} ({rule_id}).",
                    "priority": "high" if (state.get("risk_output") or {}).get("risk_score", 0) >= 65 else "medium",
                    "target": src_ip,
                    "is_destructive": True,
                }
            )
        if rule_id in ("RULE-BF-001", "RULE-PS-002", "RULE-FS-003", "RULE-AF-007", "RULE-UA-006") and primary_user:
            recs.append(
                {
                    "action_type": "revoke_sessions_proposal",
                    "title": f"Force session revocation & MFA reset for '{primary_user}'",
                    "description": f"Invalidate active SSO/OAuth tokens and require password rotation + MFA re-verification for {primary_user}.",
                    "rationale": "Prevents continued unauthorized access if credentials were guessed or sprayed.",
                    "priority": "critical" if rule_id == "RULE-FS-003" else "high",
                    "target": primary_user,
                    "is_destructive": True,
                }
            )
        if rule_id in ("RULE-SP-008", "RULE-PE-005") and primary_host:
            recs.append(
                {
                    "action_type": "isolate_host_proposal",
                    "title": f"Network-isolate endpoint '{primary_host}' via EDR",
                    "description": f"Quarantine {primary_host} from lateral corporate subnets while keeping EDR management channel open for forensics.",
                    "rationale": f"Suspicious execution or privilege escalation on {primary_host} carries high lateral movement risk.",
                    "priority": "critical",
                    "target": primary_host,
                    "is_destructive": True,
                }
            )
        recs.append(
            {
                "action_type": "collect_forensics",
                "title": "Preserve logs & collect forensic evidence bundle",
                "description": "Snapshot authentication logs, proxy logs, and endpoint process trees into immutable cold storage.",
                "rationale": "Ensures chain-of-custody before any containment alters volatile state.",
                "priority": "medium",
                "target": primary_host or src_ip or state.get("incident_code"),
                "is_destructive": False,
            }
        )

        mode = "deterministic"
        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))
        err_msg = None

        if state.get("prefer_llm", True):
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Response Recommendation Agent in an enterprise SOC. Recommend safe, human-approved "
                    "containment and remediation steps (never execute autonomously). Return STRICT JSON with key "
                    "'recommendations' as a list of objects: {'action_type': str, 'title': str, 'description': str, "
                    "'rationale': str, 'priority': 'low|medium|high|critical', 'target': str, 'is_destructive': bool}. Max 4 items."
                ),
                user_prompt=(
                    f"Incident: {state.get('title')} (Rule {rule_id})\n"
                    f"Risk: {state.get('risk_output', {})}\n"
                    f"RAG References: {[r.get('document_title') for r in (state.get('rag_output') or {}).get('references', [])]}\n"
                    f"Baseline Targets: ip={src_ip}, users={users}, hosts={hosts}"
                ),
                expect_json=True,
                max_tokens=700,
            )
            if res.ok and res.parsed_json and isinstance(res.parsed_json.get("recommendations"), list):
                parsed_recs = []
                for item in res.parsed_json["recommendations"][:4]:
                    if isinstance(item, dict) and item.get("title"):
                        parsed_recs.append(
                            {
                                "action_type": str(item.get("action_type") or "containment_proposal")[:80],
                                "title": str(item["title"])[:255],
                                "description": str(item.get("description") or ""),
                                "rationale": str(item.get("rationale") or ""),
                                "priority": item.get("priority") if item.get("priority") in ("low", "medium", "high", "critical") else "medium",
                                "target": str(item.get("target") or "")[:255] or None,
                                "is_destructive": bool(item.get("is_destructive", True)),
                            }
                        )
                if parsed_recs:
                    recs = parsed_recs
                    mode = "llm"
                    llm_used_any = True
            elif not res.ok:
                mode = "deterministic_fallback"
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)

        output = {
            "recommendations": recs,
            "human_approval_required": True,
            "autonomous_execution": False,
        }
        dur = int((time.monotonic() - t0) * 1000)
        return {
            "response_output": output,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Response Recommendation Agent", 6, "completed", mode,
                f"Prepared {len(recs)} human-approval response proposals", output, dur, err_msg,
            ),
        }

    def reporting_agent(state: InvestigationState) -> Dict[str, Any]:
        t0 = time.monotonic()
        det = state.get("detection_output") or {}
        inv = state.get("investigation_output") or {}
        ti = state.get("threat_intel_output") or {}
        rag = state.get("rag_output") or {}
        risk = state.get("risk_output") or {}
        resp = state.get("response_output") or {}

        fallback_reasons = list(state.get("llm_fallback_reasons") or [])
        llm_used_any = bool(state.get("llm_used_any"))

        report_mode = "deterministic_fallback"
        err_msg = None
        exec_summary = (
            f"Incident {state.get('incident_code')} ('{state.get('title')}') was evaluated across 7 specialist SOC agents. "
            f"Rule {det.get('rule_id')} correlated {det.get('event_count', 0)} events with a calculated risk score of "
            f"{risk.get('risk_score', 0)}/100 ({str(risk.get('severity', 'medium')).upper()}). "
            f"Threat Intelligence validated {len(ti.get('mitre_mappings') or [])} MITRE ATT&CK technique(s), "
            f"and RAG retrieved {len(rag.get('references') or [])} grounded playbook reference(s). "
            f"{len(resp.get('recommendations') or [])} containment/remediation recommendation(s) await human analyst approval."
        )
        limitations = [
            "Automated containment actions are disabled by policy; analyst sign-off is required before any enforcement.",
            "Enrichment reflects ingested telemetry and local knowledge base documents only.",
        ]
        if not llm_used_any:
            limitations.append(
                "No live LLM generated this report; deterministic structured synthesis was used."
            )

        if state.get("prefer_llm", True):
            res = llm_client.chat_completion(
                system_prompt=(
                    "You are the Reporting Agent producing an executive-ready, evidence-based SOC investigation summary. "
                    "Return STRICT JSON with keys: 'executive_summary' (string, 3-5 sentences), "
                    "'key_findings' (list of strings), 'limitations' (list of strings). "
                    "Reference only supplied evidence and never fabricate facts."
                ),
                user_prompt=json.dumps(
                    {
                        "incident_code": state.get("incident_code"),
                        "title": state.get("title"),
                        "risk": risk,
                        "detection": det.get("suspicious_patterns"),
                        "evidence_count": len(inv.get("observed_evidence") or []),
                        "hypotheses": inv.get("hypotheses"),
                        "mitre_ids": [m.get("technique_id") for m in ti.get("mitre_mappings") or []],
                        "rag_sources": [r.get("document_title") for r in rag.get("references") or []],
                        "recommendations": [r.get("title") for r in resp.get("recommendations") or []],
                    }
                ),
                expect_json=True,
                max_tokens=600,
            )
            if res.ok and res.parsed_json and res.parsed_json.get("executive_summary"):
                report_mode = "llm"
                llm_used_any = True
                exec_summary = str(res.parsed_json["executive_summary"])
                if isinstance(res.parsed_json.get("limitations"), list):
                    limitations = [str(l) for l in res.parsed_json["limitations"][:6]]
            elif not res.ok:
                err_msg = res.error
                fallback_reasons = _add_fallback_reason(state, res.error)

        report: Dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "incident_code": state.get("incident_code"),
            "title": state.get("title"),
            "generation_mode": "llm" if report_mode == "llm" else "deterministic_fallback",
            "llm_provider": state.get("llm_provider") if report_mode == "llm" else None,
            "llm_model": state.get("llm_model") if report_mode == "llm" else None,
            "executive_summary": exec_summary,
            "observed_evidence": inv.get("observed_evidence") or [],
            "hypotheses": inv.get("hypotheses") or [],
            "missing_information": inv.get("missing_information") or [],
            "mitre_mappings": ti.get("mitre_mappings") or [],
            "rag_references": rag.get("references") or [],
            "risk_assessment": risk,
            "recommendations": resp.get("recommendations") or [],
            "limitations": limitations,
            "fallback_reason": fallback_reasons[0] if (report_mode != "llm" and fallback_reasons) else None,
        }

        dur = int((time.monotonic() - t0) * 1000)
        return {
            "report_output": report,
            "llm_used_any": llm_used_any,
            "llm_fallback_reasons": fallback_reasons,
            "trace": _record_trace(
                state, "Reporting Agent", 7, "completed", report_mode,
                f"Compiled evidence-based SOC report for {state.get('incident_code')}",
                {"generation_mode": report["generation_mode"], "executive_summary": exec_summary, "limitations": limitations},
                dur, err_msg,
            ),
        }

    return {
        "detection_agent": detection_agent,
        "investigation_agent": investigation_agent,
        "threat_intel_agent": threat_intel_agent,
        "rag_knowledge_agent": rag_knowledge_agent,
        "risk_assessment_agent": risk_assessment_agent,
        "response_recommendation_agent": response_recommendation_agent,
        "reporting_agent": reporting_agent,
    }

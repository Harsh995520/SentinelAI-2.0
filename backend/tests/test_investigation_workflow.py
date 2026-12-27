from app.agents.graph import run_incident_investigation
from app.db.models import AgentExecution, Incident, ResponseRecommendation
from app.services.llm_provider import LLMProviderClient, LLMResult
from app.services.mitre import validate_and_enrich_mappings


def test_mitre_validation_drops_hallucinated_ids():
    candidates = [
        {"technique_id": "T1110", "reason": "Brute force", "confidence": "high"},
        {"technique_id": "T9999", "reason": "Hallucinated fake ID", "confidence": "high"},
    ]
    validated = validate_and_enrich_mappings(candidates)
    ids = [m["technique_id"] for m in validated]
    assert ids == ["T1110"]
    assert "T9999" not in ids


def test_langgraph_workflow_deterministic_fallback_and_approval(client, analyst_headers, test_db):
    inc = Incident(
        incident_code="INC-2026-9999",
        title="Brute force SSH attack from 203.0.113.40",
        description="Multiple failed SSH logins followed by success",
        severity="high",
        status="open",
        risk_score=72.0,
        detection_rule_id="RULE-FS-003",
        detection_rule_name="Failed Login Followed by Successful Login",
        source_ip="203.0.113.40",
        affected_users=["admin"],
        affected_hosts=["ssh-01"],
    )
    test_db.add(inc)
    test_db.commit()
    test_db.refresh(inc)

    session = run_incident_investigation(
        db=test_db,
        incident=inc,
        prefer_llm=True,
        llm_client=LLMProviderClient(api_key="", model=""),
    )
    assert session.status == "completed"
    assert session.execution_mode == "deterministic_fallback"
    assert session.llm_fallback_reason

    execs = test_db.query(AgentExecution).filter(AgentExecution.session_id == session.id).all()
    assert len(execs) == 7

    recs = test_db.query(ResponseRecommendation).filter(ResponseRecommendation.incident_id == inc.id).all()
    assert len(recs) >= 1
    assert all(r.status == "pending_approval" for r in recs)

    # Human approval via API
    approve = client.post(
        f"/api/v1/responses/{recs[0].id}/decision",
        headers=analyst_headers,
        json={"decision": "approved", "comment": "Verified via ticket CHG-101"},
    )
    assert approve.status_code == 200
    assert approve.json()["status"] == "approved_simulated"


def test_langgraph_workflow_with_mocked_llm(test_db):
    inc = Incident(
        incident_code="INC-2026-8888",
        title="Suspicious PowerShell execution",
        description="Encoded PowerShell command line detected",
        severity="critical",
        status="open",
        risk_score=86.0,
        detection_rule_id="RULE-SP-008",
        detection_rule_name="Suspicious Process Execution",
        affected_hosts=["ws-09"],
    )
    test_db.add(inc)
    test_db.commit()
    test_db.refresh(inc)

    fake_llm = LLMProviderClient(api_key="sk-fake-123", model="mock/model")

    def fake_chat(system_prompt, user_prompt, expect_json=False, max_tokens=900):
        return LLMResult(
            ok=True,
            content="ok",
            parsed_json={
                "summary": "Mocked LLM summary",
                "suspicious_patterns": ["Encoded PowerShell flag"],
                "timeline_summary": "Single critical process creation event.",
                "observed_evidence": ["powershell.exe -enc"],
                "hypotheses": ["Payload staging attempt"],
                "missing_information": ["Parent process hash"],
                "mappings": [{"technique_id": "T1059.001", "reason": "PowerShell", "confidence": "high"}, {"technique_id": "T9999", "reason": "invalid"}],
                "explanation": "High endpoint compromise impact.",
                "recommendations": [{"action_type": "isolate_host", "title": "Isolate ws-09", "description": "EDR isolate", "rationale": "Contain threat", "priority": "critical", "target": "ws-09", "is_destructive": True}],
                "executive_summary": "Mocked executive summary grounded in telemetry.",
                "limitations": ["Mocked test mode"],
            },
            provider="mock",
            model="mock/model",
            mode="llm",
        )

    fake_llm.chat_completion = fake_chat
    session = run_incident_investigation(db=test_db, incident=inc, prefer_llm=True, llm_client=fake_llm)
    assert session.execution_mode == "llm"
    assert session.final_report["generation_mode"] == "llm"
    assert all(m["technique_id"] != "T9999" for m in session.final_report["mitre_mappings"])

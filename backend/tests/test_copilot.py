def test_copilot_agent_answers_with_tools_and_citations(client, analyst_headers):
    res = client.post(
        "/api/v1/agents/copilot",
        headers=analyst_headers,
        json={"question": "Summarize our current security posture and explain MITRE T1110.003", "prefer_llm": False},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["execution_mode"] == "deterministic_fallback"
    tools_used = [t["tool"] for t in data["tool_trace"]]
    assert "get_soc_overview" in tools_used
    assert "lookup_mitre" in tools_used
    assert any(c["label"] == "T1110.003" for c in data["citations"])

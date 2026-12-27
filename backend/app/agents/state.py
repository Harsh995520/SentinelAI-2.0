from typing import Any, Dict, List, Optional, TypedDict


class InvestigationState(TypedDict, total=False):
    session_id: str
    incident_id: str
    incident_code: str
    title: str
    description: str
    severity: str
    source_ip: Optional[str]
    detection_rule_id: Optional[str]
    detection_rule_name: Optional[str]
    detection_explanation: str
    affected_users: List[str]
    affected_hosts: List[str]
    event_count: int
    events: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]]
    prefer_llm: bool
    top_k_rag: int

    # Shared LLM fallback tracking
    llm_used_any: bool
    llm_fallback_reasons: List[str]
    llm_provider: str
    llm_model: str

    # Outputs produced sequentially by the 7 specialist agents
    detection_output: Dict[str, Any]
    investigation_output: Dict[str, Any]
    threat_intel_output: Dict[str, Any]
    rag_output: Dict[str, Any]
    risk_output: Dict[str, Any]
    response_output: Dict[str, Any]
    report_output: Dict[str, Any]

    # Execution trace accumulated across nodes
    trace: List[Dict[str, Any]]

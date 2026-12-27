from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from app.api.deps import get_current_user, require_roles
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import DetectionRuleConfig, User
from app.schemas.settings import (
    DetectionRuleOut,
    DetectionRuleUpdate,
    LLMStatusOut,
    LLMTestRequest,
    LLMTestResponse,
)
from app.services.audit import write_audit_log
from app.services.detection import ensure_default_rules
from app.services.llm_provider import LLMProviderClient

router = APIRouter(prefix="/settings", tags=["Settings & LLM"])


@router.get("/llm", response_model=LLMStatusOut)
def get_llm_status(_user: User = Depends(get_current_user)):
    settings = get_settings()
    configured = settings.is_llm_configured
    return LLMStatusOut(
        provider=settings.LLM_PROVIDER,
        base_url=settings.LLM_BASE_URL,
        model=settings.LLM_MODEL,
        configured=configured,
        api_key_masked=settings.masked_llm_key,
        timeout_seconds=settings.LLM_TIMEOUT_SECONDS,
        max_retries=settings.LLM_MAX_RETRIES,
        mode="llm_ready" if configured else "deterministic_fallback",
    )


@router.post("/llm/test", response_model=LLMTestResponse)
def test_llm_connection(
    payload: LLMTestRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    client = LLMProviderClient(
        provider=payload.provider,
        base_url=payload.base_url,
        model=payload.model,
        api_key=payload.api_key if payload.api_key else None,
        max_retries=0,
    )
    res = client.test_connection()
    write_audit_log(
        db,
        action="settings.llm_test",
        resource_type="llm_provider",
        user=user,
        ip_address=request.client.host if request.client else None,
        status="success" if res.ok else "failure",
        details={
            "provider": client.provider,
            "model": client.model,
            "status_code": res.status_code,
            "latency_ms": res.latency_ms,
        },
    )
    return LLMTestResponse(
        success=res.ok,
        provider=client.provider,
        base_url=client.base_url,
        model=client.model,
        status_code=res.status_code,
        latency_ms=res.latency_ms,
        message="Connection succeeded." if res.ok else (res.error or "Connection failed."),
        sample_response=res.content[:120] if res.ok else None,
    )


@router.get("/rules", response_model=List[DetectionRuleOut])
def list_detection_rules(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    ensure_default_rules(db)
    return db.query(DetectionRuleConfig).order_by(DetectionRuleConfig.id.asc()).all()


@router.patch("/rules/{rule_id}", response_model=DetectionRuleOut)
def update_detection_rule(
    rule_id: str,
    payload: DetectionRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    ensure_default_rules(db)
    rule = db.query(DetectionRuleConfig).filter(DetectionRuleConfig.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(rule, k, v)
    db.commit()
    db.refresh(rule)
    write_audit_log(
        db,
        action="settings.rule_update",
        resource_type="detection_rule",
        resource_id=rule.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details=updates,
    )
    return rule

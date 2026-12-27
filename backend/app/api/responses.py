from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from app.api.deps import get_current_user, require_roles
from app.db.base import get_db
from app.db.models import ApprovalRecord, Incident, ResponseRecommendation, User
from app.schemas.responses import (
    ApprovalDecisionRequest,
    ApprovalRecordOut,
    ResponseRecommendationOut,
)
from app.services.audit import write_audit_log
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/responses", tags=["Response Recommendations & Approval"])


def _to_out(rec: ResponseRecommendation, inc: Optional[Incident]) -> ResponseRecommendationOut:
    return ResponseRecommendationOut(
        id=rec.id,
        incident_id=rec.incident_id,
        incident_code=inc.incident_code if inc else None,
        incident_title=inc.title if inc else None,
        session_id=rec.session_id,
        action_type=rec.action_type,
        title=rec.title,
        description=rec.description,
        rationale=rec.rationale,
        priority=rec.priority,
        target=rec.target,
        requires_approval=rec.requires_approval,
        is_destructive=rec.is_destructive,
        status=rec.status,
        execution_result=rec.execution_result,
        created_at=rec.created_at,
        updated_at=rec.updated_at,
        approvals=[ApprovalRecordOut.model_validate(a) for a in (rec.approvals or [])],
    )


@router.get("", response_model=List[ResponseRecommendationOut])
def list_recommendations(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    incident_id: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(ResponseRecommendation)
    if status_filter:
        q = q.filter(ResponseRecommendation.status == status_filter)
    if incident_id:
        q = q.filter(ResponseRecommendation.incident_id == incident_id)
    recs = q.order_by(ResponseRecommendation.created_at.desc()).all()
    inc_map = {i.id: i for i in db.query(Incident).all()}
    return [_to_out(r, inc_map.get(r.incident_id)) for r in recs]


@router.post("/{recommendation_id}/decision", response_model=ResponseRecommendationOut)
async def decide_recommendation(
    recommendation_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    rec = db.query(ResponseRecommendation).filter(ResponseRecommendation.id == recommendation_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Response recommendation not found.")
    if rec.status != "pending_approval":
        raise HTTPException(
            status_code=409,
            detail=f"Recommendation has already been processed (current status: {rec.status}).",
        )

    approval = ApprovalRecord(
        recommendation_id=rec.id,
        incident_id=rec.incident_id,
        decided_by=user.id,
        decided_by_email=user.email,
        decision=payload.decision,
        comment=payload.comment.strip(),
        simulated_execution=True,
    )
    db.add(approval)

    if payload.decision == "approved":
        rec.status = "approved_simulated"
        rec.execution_result = (
            f"Approved by {user.email}. Recorded as SIMULATED execution (no live firewall/EDR command dispatched "
            f"in standalone environment; integrate SOAR connector for target '{rec.target or 'n/a'}')."
        )
    else:
        rec.status = "rejected"
        rec.execution_result = f"Rejected by {user.email}. Reason: {payload.comment.strip() or 'No comment provided.'}"

    db.commit()
    db.refresh(rec)

    inc = db.query(Incident).filter(Incident.id == rec.incident_id).first()
    write_audit_log(
        db,
        action=f"response.{payload.decision}",
        resource_type="response_recommendation",
        resource_id=rec.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={
            "incident_code": inc.incident_code if inc else rec.incident_id,
            "action_type": rec.action_type,
            "target": rec.target,
            "decision": payload.decision,
            "comment": payload.comment.strip(),
            "simulated_execution": True,
        },
    )
    await ws_manager.broadcast(
        "response_decided",
        {"recommendation_id": rec.id, "incident_id": rec.incident_id, "status": rec.status},
    )
    return _to_out(rec, inc)

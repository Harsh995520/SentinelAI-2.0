from typing import Any, Dict, Optional
from sqlalchemy.orm import Session
from app.core.logging import redact_secrets
from app.db.models import AuditLog, User


def write_audit_log(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    user: Optional[User] = None,
    actor_email: str = "system",
    actor_role: str = "system",
    status: str = "success",
    ip_address: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    commit: bool = True,
) -> AuditLog:
    safe_details: Dict[str, Any] = {}
    if details:
        for k, v in details.items():
            if any(secret in k.lower() for secret in ("password", "api_key", "secret", "token", "authorization")):
                safe_details[k] = "[REDACTED]"
            elif isinstance(v, str):
                safe_details[k] = redact_secrets(v)[:500]
            else:
                safe_details[k] = v

    entry = AuditLog(
        actor_id=user.id if user else None,
        actor_email=user.email if user else actor_email,
        actor_role=(user.role.name if user and user.role else actor_role),
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        ip_address=ip_address,
        details=safe_details,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry

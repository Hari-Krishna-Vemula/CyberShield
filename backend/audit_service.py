from typing import Optional

from sqlalchemy.orm import Session

from backend.models import SecurityAuditLog


def log_security_event(
    db: Session,
    *,
    user_id: Optional[int],
    action: str,
    resource: str,
    description: Optional[str] = None,
    ip_address: Optional[str] = None
) -> SecurityAuditLog:
    record = SecurityAuditLog(
        user_id=user_id,
        action=action,
        resource=resource,
        description=description,
        ip_address=ip_address
    )

    db.add(record)

    try:
        db.commit()
        db.refresh(record)
        return record
    except Exception as exc:
        db.rollback()
        raise RuntimeError("Unable to record security audit event.") from exc
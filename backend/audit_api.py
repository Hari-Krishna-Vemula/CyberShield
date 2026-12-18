from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import SecurityAuditLog, User
from backend.auth import require_admin


router = APIRouter(
    prefix="/api/audit",
    tags=["Security Audit Logs"]
)


@router.get("/")
def get_audit_logs(
    action: Optional[str] = Query(None, max_length=100),
    user_id: Optional[int] = Query(None, ge=1),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """
    Retrieve security audit logs.
    Administrator access only.
    """

    query = db.query(SecurityAuditLog)

    if action:
        query = query.filter(
            SecurityAuditLog.action == action
        )

    if user_id is not None:
        query = query.filter(
            SecurityAuditLog.user_id == user_id
        )

    total = query.count()

    logs = (
        query
        .order_by(SecurityAuditLog.timestamp.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "status": "success",
        "total": total,
        "skip": skip,
        "limit": limit,
        "audit_logs": [
            {
                "id": log.id,
                "user_id": log.user_id,
                "action": log.action,
                "resource": log.resource,
                "description": log.description,
                "ip_address": log.ip_address,
                "timestamp": (
                    log.timestamp.isoformat()
                    if log.timestamp else None
                )
            }
            for log in logs
        ]
    }
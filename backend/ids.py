from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field

from backend.database import get_db
from backend import models
from backend.auth import get_current_user
from backend.models import User
from backend.audit_service import log_security_event

router = APIRouter(
    prefix="/api/ids",
    tags=["Intrusion Detection"]
)


class IntrusionRequest(BaseModel):
    source_ip: str = Field(..., min_length=1, max_length=50)
    attack_type: str = Field(..., min_length=1, max_length=100)
    protocol: str = Field(..., min_length=1, max_length=50)
    severity: str = Field(..., pattern=r"^(Critical|High|Medium|Low)$")


@router.post("/log")
def create_intrusion_log(
    data: IntrusionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    new_log = models.IntrusionLog(
        source_ip=data.source_ip,
        attack_type=data.attack_type,
        protocol=data.protocol,
        severity=data.severity
    )

    try:
        db.add(new_log)
        db.commit()
        db.refresh(new_log)

        log_security_event(
            db=db,
            user_id=current_user.id,
            action="IDS_INTRUSION_LOGGED",
            resource="IntrusionDetection",
            description=(
                f"Intrusion event recorded. "
                f"Attack type: {data.attack_type}. "
                f"Protocol: {data.protocol}. "
                f"Severity: {data.severity}. "
                f"Log ID: {new_log.id}."
            ),
            ip_address=(
                request.client.host if request.client else None
            )
        )

        return {
            "message": "Intrusion event recorded successfully",
            "id": new_log.id,
            "attack_type": new_log.attack_type,
            "severity": new_log.severity
        }

    except Exception:
        db.rollback()
        raise


@router.get("/logs")
def get_intrusion_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return db.query(models.IntrusionLog).order_by(
        models.IntrusionLog.id.desc()
    ).all()
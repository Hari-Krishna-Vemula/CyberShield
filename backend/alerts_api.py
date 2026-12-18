from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
from typing import Optional

from backend.database import get_db
from backend import models
from backend.auth import require_admin


router = APIRouter(
    prefix="/api/alerts",
    tags=["Security Alerts"]
)


# -----------------------------
# Request Validation
# -----------------------------

class AlertCreate(BaseModel):
    alert_type: str = Field(
        ...,
        min_length=3,
        max_length=100
    )

    severity: str = Field(
        ...,
        pattern="^(Critical|High|Medium|Low)$"
    )

    description: Optional[str] = Field(
        default=None,
        max_length=2000
    )


class AlertUpdate(BaseModel):
    status: str = Field(
        ...,
        pattern="^(open|investigating|resolved)$"
    )


# -----------------------------
# CREATE ALERT
# Admin only
# -----------------------------

@router.post("/", dependencies=[Depends(require_admin)])
def create_alert(
    request: AlertCreate,
    db: Session = Depends(get_db)
):
    alert = models.SecurityAlert(
        alert_type=request.alert_type.strip(),
        severity=request.severity,
        description=request.description,
        status="open"
    )

    db.add(alert)

    try:
        db.commit()
        db.refresh(alert)

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to create security alert."
        )

    return {
        "status": "success",
        "alert": {
            "id": alert.id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "description": alert.description,
            "status": alert.status,
            "created_at": alert.created_at
        }
    }


# -----------------------------
# GET ALL ALERTS
# Authenticated users
# -----------------------------

@router.get("/")
def get_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(models.SecurityAlert)

    if severity:
        if severity not in {"Critical", "High", "Medium", "Low"}:
            raise HTTPException(
                status_code=400,
                detail="Invalid severity filter."
            )

        query = query.filter(
            models.SecurityAlert.severity == severity
        )

    if status:
        if status not in {"open", "investigating", "resolved"}:
            raise HTTPException(
                status_code=400,
                detail="Invalid status filter."
            )

        query = query.filter(
            models.SecurityAlert.status == status
        )

    alerts = query.order_by(
        models.SecurityAlert.id.desc()
    ).all()

    return {
        "status": "success",
        "total": len(alerts),
        "alerts": [
            {
                "id": a.id,
                "alert_type": a.alert_type,
                "severity": a.severity,
                "description": a.description,
                "status": a.status,
                "created_at": a.created_at
            }
            for a in alerts
        ]
    }


# -----------------------------
# ALERT STATISTICS
# Authenticated users
# -----------------------------

@router.get("/statistics")
def alert_statistics(
    db: Session = Depends(get_db)
):
    alerts = db.query(models.SecurityAlert).all()

    return {
        "status": "success",
        "total": len(alerts),
        "open": sum(
            1 for a in alerts if a.status.lower() == "open"
        ),
        "resolved": sum(
            1 for a in alerts if a.status.lower() == "resolved"
        ),
        "critical": sum(
            1 for a in alerts if a.severity.lower() == "critical"
        ),
        "high": sum(
            1 for a in alerts if a.severity.lower() == "high"
        ),
        "medium": sum(
            1 for a in alerts if a.severity.lower() == "medium"
        ),
        "low": sum(
            1 for a in alerts if a.severity.lower() == "low"
        )
    }


# -----------------------------
# UPDATE ALERT STATUS
# Admin only
# -----------------------------

@router.patch(
    "/{alert_id}/status",
    dependencies=[Depends(require_admin)]
)
def update_alert_status(
    alert_id: int,
    request: AlertUpdate,
    db: Session = Depends(get_db)
):
    alert = db.query(models.SecurityAlert).filter(
        models.SecurityAlert.id == alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found."
        )

    alert.status = request.status

    try:
        db.commit()
        db.refresh(alert)

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to update security alert."
        )

    return {
        "status": "success",
        "message": "Alert status updated",
        "alert_id": alert.id,
        "new_status": alert.status
    }
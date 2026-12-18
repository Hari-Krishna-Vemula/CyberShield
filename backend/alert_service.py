from sqlalchemy.orm import Session
from backend import models


def create_security_alert(
    db: Session,
    alert_type: str,
    severity: str,
    description: str,
    commit: bool = True,
):
    """
    Centralized security alert creation service.
    Used by IDS, DNN IDS and DLP modules.
    """

    allowed_severities = [
        "Critical",
        "High",
        "Medium",
        "Low"
    ]

    if severity not in allowed_severities:
        raise ValueError("Invalid security alert severity")

    try:
        alert = models.SecurityAlert(
            alert_type=alert_type,
            severity=severity,
            description=description,
            status="open"
        )

        db.add(alert)
        if commit:
            db.commit()
            db.refresh(alert)
        else:
            db.flush()

        return alert

    except Exception:
        db.rollback()
        raise

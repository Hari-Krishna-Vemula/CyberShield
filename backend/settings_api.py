from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import UserSettings, User
from backend.auth import get_current_user


router = APIRouter(
    prefix="/api/settings",
    tags=["Settings"]
)


DEFAULT_SETTINGS = {
    "general": {
        "language": "English",
        "theme": "Dark"
    },
    "notifications": {
        "securityAlerts": True,
        "criticalAlerts": True,
        "dlpAlerts": True,
        "intrusionAlerts": True
    },
    "detection": {
        "showRiskScores": True,
        "showSourceIP": True,
        "showEventDetails": True
    }
}


class SettingsUpdate(BaseModel):
    general: dict = Field(default_factory=dict)
    notifications: dict = Field(default_factory=dict)
    detection: dict = Field(default_factory=dict)


@router.get("/")
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    record = db.query(UserSettings).filter(
        UserSettings.user_id == current_user.id
    ).first()

    if not record:
        return {
            "user_id": current_user.id,
            **DEFAULT_SETTINGS
        }

    return {
        "user_id": current_user.id,
        "general": record.general,
        "notifications": record.notifications,
        "detection": record.detection
    }


@router.put("/")
def update_settings(
    request: SettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    record = db.query(UserSettings).filter(
        UserSettings.user_id == current_user.id
    ).first()

    if not record:
        record = UserSettings(
            user_id=current_user.id,
            general=DEFAULT_SETTINGS["general"].copy(),
            notifications=DEFAULT_SETTINGS["notifications"].copy(),
            detection=DEFAULT_SETTINGS["detection"].copy()
        )
        db.add(record)

    allowed_general = {"language", "theme"}
    allowed_notifications = {
        "securityAlerts",
        "criticalAlerts",
        "dlpAlerts",
        "intrusionAlerts"
    }
    allowed_detection = {
        "showRiskScores",
        "showSourceIP",
        "showEventDetails"
    }

    if set(request.general) - allowed_general:
        raise HTTPException(400, "Invalid general setting.")

    if set(request.notifications) - allowed_notifications:
        raise HTTPException(400, "Invalid notification setting.")

    if set(request.detection) - allowed_detection:
        raise HTTPException(400, "Invalid detection setting.")

    general = {
        **(record.general or DEFAULT_SETTINGS["general"]),
        **request.general
    }

    notifications = {
        **(record.notifications or DEFAULT_SETTINGS["notifications"]),
        **request.notifications
    }

    detection = {
        **(record.detection or DEFAULT_SETTINGS["detection"]),
        **request.detection
    }

    if general["language"] != "English":
        raise HTTPException(400, "Unsupported language.")

    if general["theme"] not in {"Dark", "Light"}:
        raise HTTPException(400, "Invalid theme.")

    for value in [
        *notifications.values(),
        *detection.values()
    ]:
        if not isinstance(value, bool):
            raise HTTPException(400, "Preference values must be boolean.")

    record.general = general
    record.notifications = notifications
    record.detection = detection
    record.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(record)

    return {
        "status": "success",
        "message": "Settings saved successfully.",
        "user_id": current_user.id,
        "general": record.general,
        "notifications": record.notifications,
        "detection": record.detection
    }
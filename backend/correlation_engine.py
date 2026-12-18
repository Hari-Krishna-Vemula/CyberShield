import json
from datetime import datetime, timedelta, timezone
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database import get_db
from backend import models
from backend.alert_service import create_security_alert
from backend.auth import require_admin

router = APIRouter(
    prefix="/api/correlation",
    tags=["Security Event Correlation"]
)

CORRELATION_WINDOW_MINUTES = 10
ALLOWED_STATUSES = {"Open", "Investigating", "Resolved", "False Positive"}


def calculate_severity(risk_score):
    if risk_score >= 80:
        return "Critical"
    elif risk_score >= 60:
        return "High"
    elif risk_score >= 30:
        return "Medium"
    return "Low"


def serialize_incident(item):
    try:
        event_details = json.loads(item.event_details or "[]")
    except (TypeError, json.JSONDecodeError):
        event_details = []

    normalized_statuses = {status.lower(): status for status in ALLOWED_STATUSES}
    status = normalized_statuses.get((item.status or "Open").lower(), item.status or "Open")

    return {
        "id": item.id,
        "correlation_type": item.correlation_type,
        "title": item.title,
        "description": item.description,
        "source_ip": item.source_ip,
        "severity": item.severity,
        "risk_score": item.risk_score,
        "event_count": item.event_count,
        "event_details": event_details,
        "status": status,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }


def save_correlated_incident(
    db,
    correlation_type,
    title,
    description,
    source_ip,
    risk_score,
    event_details
):
    severity = calculate_severity(risk_score)

    # Prevent duplicate correlated incidents within the window
    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=CORRELATION_WINDOW_MINUTES
    )

    existing = db.query(models.CorrelatedIncident).filter(
        models.CorrelatedIncident.correlation_type == correlation_type,
        models.CorrelatedIncident.source_ip == source_ip,
        models.CorrelatedIncident.created_at >= cutoff
    ).first()

    if existing:
        return None

    incident = models.CorrelatedIncident(
        correlation_type=correlation_type,
        title=title,
        description=description,
        source_ip=source_ip,
        severity=severity,
        risk_score=risk_score,
        event_count=len(event_details),
        event_details=json.dumps(event_details),
        status="Open"
    )

    try:
        db.add(incident)
        db.flush()

        create_security_alert(
            db=db,
            alert_type="Correlated Security Incident",
            severity=severity,
            description=(
                f"{title}. {description} "
                f"Correlated incident ID: {incident.id}."
            ),
            commit=False,
        )
        db.commit()
        db.refresh(incident)
    except Exception:
        db.rollback()
        raise

    return incident


@router.post("/run")
def run_correlation(
    db: Session = Depends(get_db),
    admin=Depends(require_admin)
):
    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=CORRELATION_WINDOW_MINUTES
    )

    generated = []

    # --------------------------------
    # RULE 1: Repeated intrusion
    # --------------------------------

    intrusion_logs = db.query(
        models.IntrusionLog
    ).filter(
        models.IntrusionLog.created_at >= cutoff
    ).all()

    ip_groups = defaultdict(list)

    for log in intrusion_logs:
        if log.source_ip and log.source_ip != "Unknown":
            ip_groups[log.source_ip].append(log)

    for source_ip, logs in ip_groups.items():

        if len(logs) >= 2:
            risk_score = min(
                100,
                max(
                    80,
                    max(
                        0,
                        max(
                            {"Critical": 100, "High": 80,
                             "Medium": 60, "Low": 30}.get(
                                (log.severity or "Low").title(), 30
                            )
                            for log in logs
                        )
                    )
                )
            )

            incident = save_correlated_incident(
                db=db,
                correlation_type="Repeated Intrusion",
                title="Repeated Network Intrusion Detected",
                description=(
                    f"{len(logs)} intrusion events detected "
                    f"from source IP {source_ip} within "
                    f"{CORRELATION_WINDOW_MINUTES} minutes."
                ),
                source_ip=source_ip,
                risk_score=risk_score,
                event_details=[
                    {
                        "event_id": log.id,
                        "attack_type": log.attack_type,
                        "severity": log.severity
                    }
                    for log in logs
                ]
            )

            if incident:
                generated.append(incident.id)

    # --------------------------------
    # RULE 2: Multi-model detection
    # --------------------------------

    for source_ip, logs in ip_groups.items():

        attack_types = {
            log.attack_type for log in logs
        }

        has_ml = "ML Detected Attack" in attack_types
        has_dnn = "DNN Detected Attack" in attack_types

        if has_ml and has_dnn:
            incident = save_correlated_incident(
                db=db,
                correlation_type="Multi-Model Detection",
                title="Multiple IDS Models Detected Same Attack",
                description=(
                    f"Both ML IDS and DNN IDS detected attacks "
                    f"from source IP {source_ip} within "
                    f"{CORRELATION_WINDOW_MINUTES} minutes."
                ),
                source_ip=source_ip,
                risk_score=100,
                event_details=[
                    {
                        "event_id": log.id,
                        "attack_type": log.attack_type,
                        "severity": log.severity
                    }
                    for log in logs
                    if log.attack_type in {
                        "ML Detected Attack",
                        "DNN Detected Attack"
                    }
                ]
            )

            if incident:
                generated.append(incident.id)

    # --------------------------------
    # RULE 3: Repeated DLP incidents
    # --------------------------------

    dlp_incidents = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.created_at >= cutoff,
        models.DataLeakIncident.user_id.isnot(None)
    ).all()

    user_groups = defaultdict(list)

    for incident in dlp_incidents:
        user_groups[incident.user_id].append(incident)

    for user_id, incidents in user_groups.items():

        if len(incidents) >= 2:
            risk_score = min(
                100,
                max(
                    incident.risk_score or 0
                    for incident in incidents
                ) + 10
            )

            related_events = [
                {
                    "event_id": incident.id,
                    "file_name": incident.file_name,
                    "risk_score": incident.risk_score,
                    "action_taken": incident.action_taken
                }
                for incident in incidents
            ]

            correlated = save_correlated_incident(
                db=db,
                correlation_type="Repeated DLP Activity",
                title="Repeated Data Leakage Activity Detected",
                description=(
                    f"{len(incidents)} DLP incidents associated "
                    f"with user ID {user_id} within "
                    f"{CORRELATION_WINDOW_MINUTES} minutes."
                ),
                source_ip=None,
                risk_score=risk_score,
                event_details=related_events
            )

            if correlated:
                generated.append(correlated.id)

    return {
        "status": "success",
        "correlation_window_minutes": CORRELATION_WINDOW_MINUTES,
        "correlated_incidents_created": len(generated),
        "incident_ids": generated,
        "message": "Security event correlation completed."
    }


@router.get("/incidents")
def get_correlated_incidents(
    severity: str | None = None,
    status: str | None = None,
    correlation_type: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    query = db.query(models.CorrelatedIncident)

    if severity:
        query = query.filter(models.CorrelatedIncident.severity == severity)
    if status:
        query = query.filter(func.lower(models.CorrelatedIncident.status) == status.lower())
    if correlation_type:
        query = query.filter(models.CorrelatedIncident.correlation_type == correlation_type)

    total = query.count()

    incidents = (
        query.order_by(
            models.CorrelatedIncident.id.desc()
        )
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "status": "success",
        "total": total,
        "skip": skip,
        "limit": limit,
        "incidents": [serialize_incident(item) for item in incidents]
    }


@router.get("/statistics")
def get_correlated_incident_statistics(db: Session = Depends(get_db)):
    incidents = db.query(models.CorrelatedIncident).all()

    severity = {level.lower(): 0 for level in ("Critical", "High", "Medium", "Low")}
    statuses = {status.lower().replace(" ", "_"): 0 for status in ALLOWED_STATUSES}
    correlation_types = {}

    for incident in incidents:
        severity_key = (incident.severity or "Low").lower()
        severity[severity_key] = severity.get(severity_key, 0) + 1
        status_key = (incident.status or "Open").lower().replace(" ", "_")
        statuses[status_key] = statuses.get(status_key, 0) + 1
        correlation_types[incident.correlation_type] = correlation_types.get(incident.correlation_type, 0) + 1

    return {
        "status": "success",
        "total_incidents": len(incidents),
        "severity_distribution": severity,
        "status_distribution": statuses,
        "correlation_type_distribution": correlation_types,
        "pending_investigations": statuses["open"] + statuses["investigating"],
    }


@router.get("/incidents/{incident_id}")
def get_correlated_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.get(models.CorrelatedIncident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Correlated incident not found")
    return {"status": "success", "incident": serialize_incident(incident)}


class CorrelatedIncidentUpdate(BaseModel):
    status: str = Field(..., min_length=1, max_length=50)


@router.patch("/incidents/{incident_id}/investigate")
def investigate_correlated_incident(
    incident_id: int,
    request: CorrelatedIncidentUpdate,
    db: Session = Depends(get_db),
    admin=Depends(require_admin)
):
    if request.status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid incident status")

    incident = db.get(models.CorrelatedIncident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Correlated incident not found")

    incident.status = request.status

    try:
        db.commit()
        db.refresh(incident)
    except Exception:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to update correlated incident")

    return {"status": "success", "message": "Incident updated successfully", "incident": serialize_incident(incident)}

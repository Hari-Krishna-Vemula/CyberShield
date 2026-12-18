from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timedelta, timezone

from backend.database import get_db
from backend import models
from backend.threat_intelligence import lookup_ip

router = APIRouter(
    prefix="/api/analytics",
    tags=["Unified Security Analytics"]
)


@router.get("/threat-intelligence/{ip_address}")
def get_threat_intelligence(ip_address: str):
    try:
        return {"status": "success", "intelligence": lookup_ip(ip_address)}
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))


def _utc_day(value):
    """Return an ISO day string while tolerating legacy naive timestamps."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).date().isoformat()


@router.get("/trends")
def get_security_event_trends(
    days: int = Query(default=7, ge=1, le=90),
    db: Session = Depends(get_db),
):
    """Return daily counts for the existing IDS, DLP, alert and correlation records."""
    now = datetime.now(timezone.utc)
    start_day = (now - timedelta(days=days - 1)).date()
    cutoff = datetime.combine(start_day, datetime.min.time(), tzinfo=timezone.utc)

    daily = {
        (start_day + timedelta(days=offset)).isoformat(): {
            "date": (start_day + timedelta(days=offset)).isoformat(),
            "intrusions": 0,
            "dlp_incidents": 0,
            "security_alerts": 0,
            "correlated_incidents": 0,
            "total_events": 0,
        }
        for offset in range(days)
    }

    event_sources = (
        (models.IntrusionLog, "intrusions"),
        (models.DataLeakIncident, "dlp_incidents"),
        (models.SecurityAlert, "security_alerts"),
        (models.CorrelatedIncident, "correlated_incidents"),
    )

    for model, key in event_sources:
        records = db.query(model.created_at).filter(model.created_at >= cutoff).all()
        for (created_at,) in records:
            day = _utc_day(created_at)
            if day in daily:
                daily[day][key] += 1
                daily[day]["total_events"] += 1

    return {
        "status": "success",
        "period_days": days,
        "start_date": start_day.isoformat(),
        "end_date": now.date().isoformat(),
        "trends": list(daily.values()),
    }


@router.get("/attack-patterns")
def get_attack_patterns(
    days: int = Query(default=30, ge=1, le=90),
    min_events: int = Query(default=1, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Group existing IDS records into reviewable source/attack patterns."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    logs = (
        db.query(models.IntrusionLog)
        .filter(models.IntrusionLog.created_at >= cutoff)
        .all()
    )
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    grouped = {}

    for log in logs:
        source_ip = log.source_ip or "Unknown"
        attack_type = log.attack_type or "Unknown Attack"
        key = (source_ip, attack_type)
        if key not in grouped:
            grouped[key] = {
                "source_ip": source_ip,
                "attack_type": attack_type,
                "event_count": 0,
                "protocols": set(),
                "highest_severity": "Low",
                "last_seen": None,
            }
        pattern = grouped[key]
        pattern["event_count"] += 1
        if log.protocol:
            pattern["protocols"].add(log.protocol)
        severity = (log.severity or "Low").title()
        if severity_rank.get(severity.lower(), 1) > severity_rank.get(pattern["highest_severity"].lower(), 1):
            pattern["highest_severity"] = severity
        if log.created_at and (pattern["last_seen"] is None or log.created_at > pattern["last_seen"]):
            pattern["last_seen"] = log.created_at

    patterns = []
    for pattern in grouped.values():
        if pattern["event_count"] < min_events:
            continue
        patterns.append({
            "source_ip": pattern["source_ip"],
            "attack_type": pattern["attack_type"],
            "event_count": pattern["event_count"],
            "protocols": sorted(pattern["protocols"]),
            "highest_severity": pattern["highest_severity"],
            "last_seen": pattern["last_seen"].isoformat() if pattern["last_seen"] else None,
        })

    patterns.sort(
        key=lambda item: (severity_rank.get(item["highest_severity"].lower(), 1), item["event_count"]),
        reverse=True,
    )
    return {
        "status": "success",
        "period_days": days,
        "total_patterns": len(patterns),
        "patterns": patterns,
    }


@router.get("/risk-assessment")
def get_risk_assessment(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Provide a transparent ranked view of risks from existing security records."""
    severity_score = {"low": 30, "medium": 60, "high": 80, "critical": 100}
    findings = []

    for log in db.query(models.IntrusionLog).all():
        score = severity_score.get((log.severity or "low").lower(), 30)
        findings.append({
            "source": "IDS",
            "record_id": log.id,
            "title": log.attack_type or "Network intrusion",
            "source_ip": log.source_ip,
            "risk_score": score,
            "factors": [f"Severity: {log.severity or 'Low'}", f"Protocol: {log.protocol or 'Unknown'}"],
            "created_at": log.created_at.isoformat() if log.created_at else None,
        })

    for incident in db.query(models.DataLeakIncident).all():
        findings.append({
            "source": "DLP",
            "record_id": incident.id,
            "title": incident.file_name or "Data leak incident",
            "source_ip": None,
            "risk_score": min(max(incident.risk_score or 0, 0), 100),
            "factors": [f"Action: {incident.action_taken or 'Unknown'}", f"Data: {incident.sensitive_data_type or 'Unknown'}"],
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
        })

    for incident in db.query(models.CorrelatedIncident).all():
        findings.append({
            "source": "Correlation",
            "record_id": incident.id,
            "title": incident.title,
            "source_ip": incident.source_ip,
            "risk_score": min(max(incident.risk_score or 0, 0), 100),
            "factors": [f"Type: {incident.correlation_type}", f"Related events: {incident.event_count or 0}"],
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
        })

    findings.sort(key=lambda item: (item["risk_score"], item["created_at"] or ""), reverse=True)
    return {
        "status": "success",
        "total_assessed": len(findings),
        "risk_distribution": {
            "critical": sum(1 for item in findings if item["risk_score"] >= 80),
            "high": sum(1 for item in findings if 60 <= item["risk_score"] < 80),
            "medium": sum(1 for item in findings if 30 <= item["risk_score"] < 60),
            "low": sum(1 for item in findings if item["risk_score"] < 30),
        },
        "findings": findings[:limit],
    }


@router.get("/overview")
def get_security_overview(
    db: Session = Depends(get_db)
):

    # =====================================
    # IDS STATISTICS
    # =====================================

    total_intrusions = db.query(
        models.IntrusionLog
    ).count()

    ids_critical = db.query(
        models.IntrusionLog
    ).filter(
        func.lower(models.IntrusionLog.severity) == "critical"
    ).count()

    ids_high = db.query(
        models.IntrusionLog
    ).filter(
        func.lower(models.IntrusionLog.severity) == "high"
    ).count()

    ids_medium = db.query(
        models.IntrusionLog
    ).filter(
        func.lower(models.IntrusionLog.severity) == "medium"
    ).count()

    # =====================================
    # DLP STATISTICS
    # =====================================

    total_dlp = db.query(
        models.DataLeakIncident
    ).count()

    dlp_blocked = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.action_taken == "Block"
    ).count()

    dlp_quarantined = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.action_taken == "Quarantine"
    ).count()

    dlp_warned = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.action_taken == "Warn"
    ).count()

    dlp_resolved = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.status == "Resolved"
    ).count()

    dlp_pending = db.query(
        models.DataLeakIncident
    ).filter(
        models.DataLeakIncident.status.in_([
            "Open",
            "Investigating"
        ])
    ).count()

    # =====================================
    # SECURITY ALERT STATISTICS
    # =====================================

    total_alerts = db.query(
        models.SecurityAlert
    ).count()

    open_alerts = db.query(
        models.SecurityAlert
    ).filter(
        func.lower(models.SecurityAlert.status) == "open"
    ).count()

    # =====================================
    # COMBINED STATISTICS
    # =====================================

    total_security_records = (
        total_intrusions
        + total_dlp
        + total_alerts
    )

    # =====================================
    # RESPONSE
    # =====================================

    return {
        "status": "success",

        "overview": {
            "total_security_records": total_security_records,
            "total_intrusion_attacks": total_intrusions,
            "total_data_leak_incidents": total_dlp,
            "total_security_alerts": total_alerts
        },

        "ids": {
            "total": total_intrusions,
            "critical": ids_critical,
            "high": ids_high,
            "medium": ids_medium
        },

        "dlp": {
            "total": total_dlp,
            "blocked": dlp_blocked,
            "quarantined": dlp_quarantined,
            "warned": dlp_warned,
            "resolved": dlp_resolved,
            "pending": dlp_pending
        },

        "security_alerts": {
            "total": total_alerts,
            "open": open_alerts
        }
    }

#Recent Activity endpoint
@router.get("/recent-activity")
def get_recent_security_activity(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    activities = []

    # =====================================
    # 1. IDS INTRUSION ACTIVITIES
    # =====================================

    intrusion_logs = (
        db.query(models.IntrusionLog)
        .order_by(models.IntrusionLog.created_at.desc())
        .limit(limit)
        .all()
    )

    for log in intrusion_logs:
        activities.append({
            "id": log.id,
            "source": "IDS",
            "event_type": log.attack_type,
            "description": (
                f"Intrusion detected from {log.source_ip}"
            ),
            "source_ip": log.source_ip,
            "protocol": log.protocol,
            "severity": log.severity,
            "status": "Detected",
            "created_at": (
                log.created_at.isoformat()
                if log.created_at else None
            )
        })

    # =====================================
    # 2. DLP INCIDENT ACTIVITIES
    # =====================================

    dlp_incidents = (
        db.query(models.DataLeakIncident)
        .order_by(models.DataLeakIncident.created_at.desc())
        .limit(limit)
        .all()
    )

    for incident in dlp_incidents:
        activities.append({
            "id": incident.id,
            "source": "DLP",
            "event_type": "Data Leak Detection",
            "description": (
                f"Sensitive data detected in {incident.file_name}"
            ),
            "file_name": incident.file_name,
            "sensitive_data_type": incident.sensitive_data_type,
            "risk_score": incident.risk_score,
            "action_taken": incident.action_taken,
            "severity": (
                "Critical" if incident.risk_score >= 80
                else "High" if incident.risk_score >= 60
                else "Medium" if incident.risk_score >= 30
                else "Low"
            ),
            "status": incident.status,
            "created_at": (
                incident.created_at.isoformat()
                if incident.created_at else None
            )
        })

    # =====================================
    # 3. SECURITY ALERT ACTIVITIES
    # =====================================

    security_alerts = (
        db.query(models.SecurityAlert)
        .order_by(models.SecurityAlert.created_at.desc())
        .limit(limit)
        .all()
    )

    for alert in security_alerts:
        activities.append({
            "id": alert.id,
            "source": "Security Alert",
            "event_type": alert.alert_type,
            "description": alert.description,
            "severity": alert.severity,
            "status": alert.status,
            "created_at": (
                alert.created_at.isoformat()
                if alert.created_at else None
            )
        })

    # =====================================
    # 4. SORT ALL ACTIVITIES BY TIME
    # =====================================

    def get_timestamp(activity):
        value = activity["created_at"]

        if not value:
            return float("-inf")

        timestamp = datetime.fromisoformat(value)

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp.timestamp()

    activities.sort(
        key=get_timestamp,
        reverse=True
    )

    # Return only the requested number
    activities = activities[:limit]

    return {
        "status": "success",
        "total_activities": len(activities),
        "activities": activities
    }

#Security Dashboard API
@router.get("/dashboard")
def get_security_dashboard(
    limit: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db)
):
    # Get unified security overview
    overview = get_security_overview(db)

    # Get recent security activities
    recent_activity = get_recent_security_activity(
        limit=limit,
        db=db
    )

    return {
        "status": "success",
        "dashboard": {
            "overview": overview["overview"],

            "ids": overview["ids"],

            "dlp": overview["dlp"],

            "security_alerts": overview["security_alerts"],

            "recent_activity": recent_activity["activities"],

            "total_recent_activities": (
                recent_activity["total_activities"]
            )
        }
    }

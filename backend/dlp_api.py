from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    UploadFile,
    File,
    Query,
    Request
)

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from typing import Optional
from pathlib import Path

import csv
import io

from pypdf import PdfReader
from docx import Document

from backend.database import get_db
from backend import models
from backend.audit_service import log_security_event
from backend.nlp_dlp import (
    detect_confidential_content,
    calculate_nlp_risk
)

from backend.dlp import (
    detect_sensitive_data,
    calculate_risk
)

from backend.dlp_policy import determine_action
from backend.alert_service import create_security_alert
from backend.auth import get_current_user, require_admin
from backend.models import User


router = APIRouter(
    prefix="/api/dlp",
    tags=["Data Leak Prevention"]
)


# ============================================================
# DLP SECURITY ALERT GENERATION
# ============================================================

def generate_dlp_alert(
    db,
    file_name,
    risk_score,
    action,
    detected_types,
    incident_id
):
    severity_mapping = {
        "Warn": "Medium",
        "Quarantine": "High",
        "Block": "Critical"
    }

    severity = severity_mapping.get(action)

    # No alert for Allow actions
    if severity is None:
        return None

    return create_security_alert(
        db=db,
        alert_type="DLP Data Leak Detection",
        severity=severity,
        description=(
            f"DLP detected sensitive information. "
            f"File: {file_name}. "
            f"Data types: {detected_types}. "
            f"Risk score: {risk_score}. "
            f"Recommended action: {action}. "
            f"Incident ID: {incident_id}."
        )
    )


# ============================================================
# REQUEST VALIDATION MODELS
# ============================================================

class DLPScanRequest(BaseModel):

    text: str = Field(
        ...,
        min_length=1,
        max_length=100000
    )

    file_name: str = Field(
        default="text_input.txt",
        min_length=1,
        max_length=255
    )


class IncidentUpdateRequest(BaseModel):

    status: str = Field(
        ...,
        pattern=r"^(Open|Investigating|Resolved|False Positive)$"
    )

    investigation_notes: Optional[str] = Field(
        default=None,
        max_length=2000
    )


# ============================================================
# TEXT ANALYSIS ENGINE
# ============================================================

def analyze_text(text):

    # Regex-based detection
    regex_findings = detect_sensitive_data(text)

    # NLP-based detection
    nlp_findings = detect_confidential_content(text)

    # Combine findings
    all_findings = regex_findings + nlp_findings

    # Calculate risks
    regex_risk = calculate_risk(regex_findings)
    nlp_risk = calculate_nlp_risk(nlp_findings)

    # Combined risk score
    combined_risk = min(
        regex_risk + nlp_risk,
        100
    )

    return all_findings, combined_risk


# ============================================================
# TEXT-BASED DLP SCANNING
# ============================================================

@router.post("/scan")
def scan_data(
    request: DLPScanRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    try:

        # Sanitize filename
        filename = Path(request.file_name).name

        if not filename:
            raise HTTPException(
                status_code=400,
                detail="Invalid filename"
            )

        # Analyze text
        findings, risk_score = analyze_text(request.text)

        # Determine security action
        policy_result = determine_action(risk_score)

        action = policy_result["action"]
        reason = policy_result["reason"]

        incident_id = None

        # Save incident when sensitive information is detected
        if findings:

            detected_types = ", ".join(
                item["data_type"]
                for item in findings
            )

            incident = models.DataLeakIncident(
                user_id=current_user.id,
                file_name=filename,
                sensitive_data_type=detected_types,
                risk_score=risk_score,
                action_taken=action
            )

            db.add(incident)
            db.commit()
            db.refresh(incident)

            incident_id = incident.id

            # Generate security alert
            generate_dlp_alert(
                db=db,
                file_name=filename,
                risk_score=risk_score,
                action=action,
                detected_types=detected_types,
                incident_id=incident_id
            )

            # Record DLP text scan in security audit log
            log_security_event(
                db=db,
                user_id=current_user.id,
                action="DLP_TEXT_SCAN",
                resource="DataLeakPrevention",
                description=(
                    f"Text scan completed. "
                    f"Detected: {bool(findings)}. "
                    f"Risk score: {risk_score}. "
                    f"Recommended action: {action}. "
                    f"Incident ID: {incident_id}."
                ),
                ip_address=(
                    http_request.client.host
                    if http_request.client else None
                )
            )

        return {
            "status": "success",
            "detected": bool(findings),
            "findings": findings,
            "risk_score": risk_score,
            "recommended_action": action,
            "reason": reason,
            "incident_id": incident_id
        }

    except HTTPException:
        raise

    except Exception:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="An internal error occurred during DLP scanning."
        )


# ============================================================
# DOCUMENT TEXT EXTRACTION
# ============================================================

def extract_file_text(
    filename: str,
    contents: bytes
) -> str:

    extension = filename.lower().rsplit(".", 1)[-1]

    # TXT
    if extension == "txt":

        return contents.decode("utf-8-sig")

    # CSV
    elif extension == "csv":

        decoded = contents.decode("utf-8-sig")

        rows = list(
            csv.reader(
                io.StringIO(decoded)
            )
        )

        if not rows:
            return ""

        headers = rows[0]

        extracted_text = []

        for row in rows[1:]:

            for index, value in enumerate(row):

                if index < len(headers):

                    extracted_text.append(
                        f"{headers[index]}: {value}"
                    )

                else:

                    extracted_text.append(value)

        return "\n".join(extracted_text)

    # PDF
    elif extension == "pdf":

        reader = PdfReader(
            io.BytesIO(contents)
        )

        if reader.is_encrypted:

            raise ValueError(
                "Encrypted PDF files are not supported"
            )

        extracted_text = []

        for page in reader.pages:

            extracted_text.append(
                page.extract_text() or ""
            )

        return "\n".join(extracted_text)

    # DOCX
    elif extension == "docx":

        document = Document(
            io.BytesIO(contents)
        )

        paragraphs = [
            paragraph.text
            for paragraph in document.paragraphs
        ]

        # Extract text from Word tables
        for table in document.tables:

            for row in table.rows:

                paragraphs.append(
                    " ".join(
                        cell.text
                        for cell in row.cells
                    )
                )

        return "\n".join(paragraphs)

    else:

        raise ValueError(
            "Unsupported file format. Use TXT, CSV, PDF or DOCX."
        )


# ============================================================
# FILE UPLOAD DLP SCANNING
# ============================================================

@router.post("/scan-file")
async def scan_file(
    http_request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    try:

        if not file.filename:

            raise HTTPException(
                status_code=400,
                detail="Filename is required"
            )

        # Sanitize uploaded filename
        filename = Path(file.filename).name

        if not filename:
            raise HTTPException(
                status_code=400,
                detail="Invalid filename"
            )

        # Allowed file formats
        allowed_extensions = {
            "txt",
            "csv",
            "pdf",
            "docx"
        }

        extension = filename.lower().rsplit(".", 1)[-1]

        if extension not in allowed_extensions:

            raise HTTPException(
                status_code=400,
                detail="Supported formats: TXT, CSV, PDF and DOCX"
            )

        # Maximum file size: 5 MB
        max_file_size = 5 * 1024 * 1024

        contents = await file.read(
            max_file_size + 1
        )

        if len(contents) > max_file_size:

            raise HTTPException(
                status_code=413,
                detail="Maximum file size is 5 MB"
            )

        if not contents:

            raise HTTPException(
                status_code=400,
                detail="Uploaded file is empty"
            )

        # Extract text
        text = extract_file_text(
            filename,
            contents
        )

        if not text.strip():

            raise HTTPException(
                status_code=400,
                detail="No readable text found in the document"
            )

        # Analyze extracted text
        findings, risk_score = analyze_text(text)

        # Determine security action
        policy_result = determine_action(risk_score)

        action = policy_result["action"]
        reason = policy_result["reason"]

        incident_id = None

        # Save incident
        if findings:

            detected_types = ", ".join(
                item["data_type"]
                for item in findings
            )

            incident = models.DataLeakIncident(
                user_id=current_user.id,
                file_name=filename,
                sensitive_data_type=detected_types,
                risk_score=risk_score,
                action_taken=action
            )

            db.add(incident)
            db.commit()
            db.refresh(incident)

            incident_id = incident.id

            # Generate alert
            generate_dlp_alert(
                db=db,
                file_name=filename,
                risk_score=risk_score,
                action=action,
                detected_types=detected_types,
                incident_id=incident_id
            )

             # Record DLP file scan in security audit log
            log_security_event(
                db=db,
                user_id=current_user.id,
                action="DLP_FILE_SCAN",
                resource="DataLeakPrevention",
                description=(
                    f"File scan completed. "
                    f"File: {filename}. "
                    f"Format: {extension}. "
                    f"Detected: {bool(findings)}. "
                    f"Risk score: {risk_score}. "
                    f"Recommended action: {action}. "
                    f"Incident ID: {incident_id}."
                ),
                ip_address=(
                    http_request.client.host
                    if http_request.client else None
                )
            )

        return {
            "status": "success",
            "file_name": filename,
            "file_format": extension,
            "detected": bool(findings),
            "findings": findings,
            "risk_score": risk_score,
            "recommended_action": action,
            "reason": reason,
            "incident_id": incident_id
        }

    except HTTPException:

        db.rollback()
        raise

    except UnicodeDecodeError:

        db.rollback()

        raise HTTPException(
            status_code=400,
            detail="Unable to decode file text"
        )

    except Exception:

        db.rollback()

        raise HTTPException(
            status_code=400,
            detail="Unable to read this file. Check its format and contents."
        )

    finally:

        await file.close()


# ============================================================
# INCIDENT LISTING API
# ============================================================

@router.get("/incidents")
def get_dlp_incidents(

    status: Optional[str] = Query(
        None,
        max_length=30
    ),

    search: Optional[str] = Query(
        None,
        max_length=255
    ),

    skip: int = Query(
        0,
        ge=0
    ),

    limit: int = Query(
        50,
        ge=1,
        le=100
    ),

    action: Optional[str] = Query(
        None,
        max_length=30
    ),

    min_risk: Optional[int] = Query(
        None,
        ge=0,
        le=100
    ),

    max_risk: Optional[int] = Query(
        None,
        ge=0,
        le=100
    ),

    data_type: Optional[str] = Query(
        None,
        max_length=100
    ),

    db: Session = Depends(get_db),

    current_user: User = Depends(get_current_user)
):

    query = db.query(
        models.DataLeakIncident
    )

    # Users can only see their own incidents.
    # Administrators can see all incidents.
    if current_user.role != "admin":

        query = query.filter(
            models.DataLeakIncident.user_id == current_user.id
        )

    # Action filter
    if action:

        allowed_actions = {
            "Allow",
            "Warn",
            "Quarantine",
            "Block"
        }

        if action not in allowed_actions:

            raise HTTPException(
                status_code=400,
                detail="Invalid action filter"
            )

        query = query.filter(
            models.DataLeakIncident.action_taken == action
        )

    # Minimum risk filter
    if min_risk is not None:

        query = query.filter(
            models.DataLeakIncident.risk_score >= min_risk
        )

    # Maximum risk filter
    if max_risk is not None:

        query = query.filter(
            models.DataLeakIncident.risk_score <= max_risk
        )

    # Validate risk range
    if (
        min_risk is not None
        and max_risk is not None
        and min_risk > max_risk
    ):

        raise HTTPException(
            status_code=400,
            detail="Minimum risk cannot exceed maximum risk"
        )

    # Data type filter
    if data_type:

        query = query.filter(
            models.DataLeakIncident.sensitive_data_type.ilike(
                f"%{data_type}%"
            )
        )

    # Investigation status filter
    if status:

        allowed_statuses = {
            "Open",
            "Investigating",
            "Resolved",
            "False Positive"
        }

        if status not in allowed_statuses:

            raise HTTPException(
                status_code=400,
                detail="Invalid investigation status"
            )

        query = query.filter(
            models.DataLeakIncident.status == status
        )

    # Filename search
    if search:

        query = query.filter(
            models.DataLeakIncident.file_name.ilike(
                f"%{search}%"
            )
        )

    total = query.count()

    incidents = (
        query.order_by(
            models.DataLeakIncident.created_at.desc()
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

        "incidents": [

            {
                "id": incident.id,
                "user_id": incident.user_id,
                "file_name": incident.file_name,
                "sensitive_data_type": incident.sensitive_data_type,
                "risk_score": incident.risk_score,
                "action_taken": incident.action_taken,
                "created_at": (
                    incident.created_at.isoformat()
                    if incident.created_at else None
                ),
                "investigation_status": incident.status
            }

            for incident in incidents
        ]
    }


# ============================================================
# SINGLE INCIDENT DETAILS API
# ============================================================

@router.get("/incidents/{incident_id}")
def get_dlp_incident(

    incident_id: int,

    db: Session = Depends(get_db),

    current_user: User = Depends(get_current_user)
):

    incident = (
        db.query(models.DataLeakIncident)
        .filter(
            models.DataLeakIncident.id == incident_id
        )
        .first()
    )

    if not incident:

        raise HTTPException(
            status_code=404,
            detail="DLP incident not found"
        )

    # Ownership verification
    if (
        current_user.role != "admin"
        and incident.user_id != current_user.id
    ):

        raise HTTPException(
            status_code=403,
            detail="You are not authorized to access this incident"
        )

    return {
        "status": "success",

        "incident": {

            "id": incident.id,
            "user_id": incident.user_id,
            "file_name": incident.file_name,
            "sensitive_data_type": incident.sensitive_data_type,
            "risk_score": incident.risk_score,
            "action_taken": incident.action_taken,

            "created_at": (
                incident.created_at.isoformat()
                if incident.created_at else None
            ),

            "status": incident.status,

            "investigation_notes": incident.investigation_notes
        }
    }


# ============================================================
# INCIDENT INVESTIGATION API - ADMIN ONLY
# ============================================================

@router.patch("/incidents/{incident_id}/investigate")
def investigate_incident(
    incident_id: int,

    request: IncidentUpdateRequest,

    http_request: Request,

    db: Session = Depends(get_db),

    admin: User = Depends(require_admin)
):

    incident = (
        db.query(models.DataLeakIncident)
        .filter(
            models.DataLeakIncident.id == incident_id
        )
        .first()
    )

    if not incident:

        raise HTTPException(
            status_code=404,
            detail="DLP incident not found"
        )

    try:

        incident.status = request.status

        if request.investigation_notes is not None:

            incident.investigation_notes = (
                request.investigation_notes
            )

        db.commit()
        db.refresh(incident)

        # Record incident update in security audit log
        log_security_event(
            db=db,
            user_id=admin.id,
            action="DLP_INCIDENT_INVESTIGATED",
            resource="DataLeakPrevention",
            description=(
                f"Incident investigated. "
                f"Incident ID: {incident_id}. "
                f"New status: {request.status}. "
                f"Investigation notes: {request.investigation_notes}."
            ),
            ip_address=(
                http_request.client.host
                if http_request.client else None
            )
        )

        return {

            "status": "success",

            "message": "Incident updated successfully",

            "incident": {

                "id": incident.id,
                "file_name": incident.file_name,
                "risk_score": incident.risk_score,
                "action_taken": incident.action_taken,
                "investigation_status": incident.status,
                "investigation_notes": incident.investigation_notes
            }
        }

    except Exception:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Unable to update incident"
        )


# ============================================================
# DLP INCIDENT STATISTICS API
# ============================================================

@router.get("/statistics")
def get_dlp_statistics(

    db: Session = Depends(get_db),

    current_user: User = Depends(get_current_user)
):

    # Base query
    query = db.query(
        models.DataLeakIncident
    )

    # User-specific statistics
    if current_user.role != "admin":

        query = query.filter(
            models.DataLeakIncident.user_id == current_user.id
        )

    # Helper for counting filtered incidents
    def count_incidents(*conditions):

        return query.filter(*conditions).count()

    # Total incidents
    total = query.count()

    # Action distribution
    actions = {

        "block": count_incidents(
            models.DataLeakIncident.action_taken == "Block"
        ),

        "quarantine": count_incidents(
            models.DataLeakIncident.action_taken == "Quarantine"
        ),

        "warn": count_incidents(
            models.DataLeakIncident.action_taken == "Warn"
        ),

        "allow": count_incidents(
            models.DataLeakIncident.action_taken == "Allow"
        )
    }

    # Investigation status
    investigation_status = {

        "open": count_incidents(
            models.DataLeakIncident.status == "Open"
        ),

        "investigating": count_incidents(
            models.DataLeakIncident.status == "Investigating"
        ),

        "resolved": count_incidents(
            models.DataLeakIncident.status == "Resolved"
        ),

        "false_positive": count_incidents(
            models.DataLeakIncident.status == "False Positive"
        )
    }

    # Risk distribution
    risk_distribution = {

        "critical": count_incidents(
            models.DataLeakIncident.risk_score >= 80
        ),

        "high": count_incidents(
            models.DataLeakIncident.risk_score >= 60,
            models.DataLeakIncident.risk_score < 80
        ),

        "medium": count_incidents(
            models.DataLeakIncident.risk_score >= 30,
            models.DataLeakIncident.risk_score < 60
        ),

        "low": count_incidents(
            models.DataLeakIncident.risk_score < 30
        )
    }

    # Pending investigations
    pending = (
        investigation_status["open"]
        + investigation_status["investigating"]
    )

    # Resolution percentage
    resolution_percentage = (

        round(
            (
                investigation_status["resolved"]
                / total
            ) * 100,
            2
        )

        if total > 0 else 0
    )

    # False positive percentage
    false_positive_percentage = (

        round(
            (
                investigation_status["false_positive"]
                / total
            ) * 100,
            2
        )

        if total > 0 else 0
    )

    return {

        "status": "success",

        "total_incidents": total,

        "actions": actions,

        "investigation_status": investigation_status,

        "risk_distribution": risk_distribution,

        "incident_metrics": {

            "pending_investigations": pending,

            "resolution_percentage": resolution_percentage,

            "false_positive_percentage": false_positive_percentage
        }
    }
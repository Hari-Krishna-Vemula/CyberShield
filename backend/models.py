from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    JSON,
    Index
)

from sqlalchemy.sql import func

from backend.database import Base


# ============================================================
# USER MODEL
# ============================================================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    username = Column(String(100), nullable=False)

    email = Column(
        String(150),
        unique=True,
        nullable=False,
        index=True
    )

    password_hash = Column(String(255), nullable=False)

    role = Column(String(50), default="user")


# ============================================================
# SECURITY ALERT MODEL
# ============================================================

class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)

    alert_type = Column(String(100), nullable=False)

    severity = Column(String(50), nullable=False)

    description = Column(Text)

    status = Column(String(50), default="open")

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


# ============================================================
# INTRUSION LOG MODEL
# ============================================================

class IntrusionLog(Base):
    __tablename__ = "intrusion_logs"

    id = Column(Integer, primary_key=True, index=True)

    source_ip = Column(String(50))

    attack_type = Column(String(100))

    protocol = Column(String(50))

    severity = Column(String(50))

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


# ============================================================
# DATA LEAK INCIDENT MODEL
# ============================================================

class DataLeakIncident(Base):
    __tablename__ = "data_leak_incidents"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    file_name = Column(String(255))

    sensitive_data_type = Column(String(100))

    risk_score = Column(Integer, default=0)

    action_taken = Column(String(50))

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    # Incident investigation fields
    status = Column(
        String(50),
        default="Open",
        nullable=False
    )

    investigation_notes = Column(
        Text,
        nullable=True
    )


# ============================================================
# CORRELATED INCIDENT MODEL
# ============================================================

class CorrelatedIncident(Base):
    __tablename__ = "correlated_incidents"

    id = Column(Integer, primary_key=True, index=True)

    correlation_type = Column(String(100), nullable=False)

    title = Column(String(255), nullable=False)

    description = Column(Text, nullable=True)

    source_ip = Column(String(50), nullable=True)

    severity = Column(String(50), nullable=False)

    risk_score = Column(Integer, default=0)

    event_count = Column(Integer, default=0)

    # Stores related events as JSON text
    event_details = Column(Text, nullable=True)

    status = Column(String(50), default="open")

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )


# ============================================================
# USER SETTINGS MODEL
# ============================================================

class UserSettings(Base):
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        unique=True,
        nullable=False,
        index=True
    )

    general = Column(
        JSON,
        nullable=False,
        default=dict
    )

    notifications = Column(
        JSON,
        nullable=False,
        default=dict
    )

    detection = Column(
        JSON,
        nullable=False,
        default=dict
    )

    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now()
    )


# ============================================================
# SECURITY AUDIT LOG MODEL
# PHASE 3.5
# ============================================================

class SecurityAuditLog(Base):
    __tablename__ = "security_audit_logs"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    # User associated with the activity.
    # Nullable for failed login attempts and system events.
    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True,
        index=True
    )

    # Example: LOGIN_SUCCESS, DLP_SCAN, IDS_ATTACK_DETECTED
    action = Column(
        String(100),
        nullable=False,
        index=True
    )

    # Example: Authentication, DLP, IDS, SecurityAlert
    resource = Column(
        String(100),
        nullable=False
    )

    # Description of the activity.
    # Never store passwords, tokens or raw sensitive file content.
    description = Column(
        Text,
        nullable=True
    )

    # IP address associated with the request
    ip_address = Column(
        String(45),
        nullable=True
    )

    # Audit event creation time
    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True
    )

    __table_args__ = (
        Index(
            "ix_audit_user_timestamp",
            "user_id",
            "timestamp"
        ),
    )
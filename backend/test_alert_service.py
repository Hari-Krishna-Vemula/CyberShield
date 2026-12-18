from backend.database import SessionLocal
from backend.alert_service import create_security_alert

db = SessionLocal()

try:
    alert = create_security_alert(
        db=db,
        alert_type="CyberShield Automatic Alert Test",
        severity="Critical",
        description="Testing the centralized security alert generation service."
    )

    print("Security alert created successfully!")
    print("Alert ID:", alert.id)
    print("Alert Type:", alert.alert_type)
    print("Severity:", alert.severity)
    print("Status:", alert.status)

except Exception as e:
    print("Alert creation failed:", e)

finally:
    db.close()
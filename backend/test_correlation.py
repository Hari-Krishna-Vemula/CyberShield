from backend.database import SessionLocal
from backend import models


def main():
    db = SessionLocal()

    try:
        test_ip = "203.0.113.25"

        events = [
            models.IntrusionLog(
                source_ip=test_ip,
                attack_type="ML Detected Attack",
                protocol="TCP",
                severity="Critical"
            ),
            models.IntrusionLog(
                source_ip=test_ip,
                attack_type="DNN Detected Attack",
                protocol="TCP",
                severity="Critical"
            )
        ]

        db.add_all(events)
        db.commit()

        print("Test intrusion events created successfully!")

        for event in events:
            db.refresh(event)

            print({
                "id": event.id,
                "source_ip": event.source_ip,
                "attack_type": event.attack_type,
                "severity": event.severity
            })

    except Exception as error:
        db.rollback()
        print("Error:", error)

    finally:
        db.close()


if __name__ == "__main__":
    main()
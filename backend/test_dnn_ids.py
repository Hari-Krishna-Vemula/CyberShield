"""Run a real DNN prediction and verify that attack logs reach PostgreSQL."""

import json
import sys
from pathlib import Path

# Allow both `python backend/test_dnn_ids.py` and `python -m backend.test_dnn_ids`.
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend import models
from backend.database import SessionLocal
from backend.dnn_ids import DNNPredictionRequest, predict_intrusion


PAYLOAD_FILE = BASE_DIR / "attack_test.json"


def main():
    """Use the existing attack sample with the DNN endpoint function."""
    with PAYLOAD_FILE.open(encoding="utf-8") as payload_file:
        payload = json.load(payload_file)

    db = SessionLocal()
    try:
        response = predict_intrusion(
            DNNPredictionRequest(**payload),
            db,
        )

        print("DNN response:", response)

        if response["prediction"] != "Attack":
            raise AssertionError(
                "The supplied attack sample was classified as Normal; "
                "no intrusion log should be created for a Normal prediction."
            )

        log_id = response["intrusion_log_id"]
        saved_log = db.get(models.IntrusionLog, log_id)

        if saved_log is None:
            raise AssertionError("The detected attack was not saved to PostgreSQL.")

        assert saved_log.attack_type == "DNN Detected Attack"
        assert saved_log.source_ip == payload["source_ip"]

        print(
            "PostgreSQL log verified:",
            {
                "id": saved_log.id,
                "attack_type": saved_log.attack_type,
                "severity": saved_log.severity,
            },
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()

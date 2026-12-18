"""Check the DNN route's prediction and persistence flow without PostgreSQL."""

import json
import sys
from pathlib import Path

# Allow both `python backend/test_dnn_ids_unit.py` and module execution.
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend import models
from backend.dnn_ids import DNNPredictionRequest, predict_intrusion


class RecordingSession:
    """Small stand-in that records what the endpoint asks SQLAlchemy to save."""

    def __init__(self):
        self.added = []
        self.committed = False
        self.rolled_back = False

    def add(self, item):
        self.added.append(item)

    def commit(self):
        self.committed = True

    def refresh(self, item):
        item.id = 1

    def rollback(self):
        self.rolled_back = True


def main():
    payload = json.loads((BASE_DIR / "attack_test.json").read_text())
    db = RecordingSession()

    response = predict_intrusion(DNNPredictionRequest(**payload), db)

    assert response["prediction"] == "Attack"
    assert db.committed
    intrusion_log, security_alert = db.added
    assert isinstance(intrusion_log, models.IntrusionLog)
    assert intrusion_log.attack_type == "DNN Detected Attack"
    assert isinstance(security_alert, models.SecurityAlert)
    assert f"Source IP: {payload['source_ip']}." in security_alert.description
    assert (
        f"Attack probability: {response['attack_probability']:.4f}."
        in security_alert.description
    )
    assert f"Risk score: {response['risk_score']}." in security_alert.description
    assert response["intrusion_log_id"] == 1

    print("DNN prediction and database-save flow verified:", response)


if __name__ == "__main__":
    main()

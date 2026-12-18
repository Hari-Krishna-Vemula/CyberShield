from pathlib import Path

import joblib
import pandas as pd

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend import models
from backend.models import User
from backend.auth import get_current_user
from backend.alert_service import create_security_alert
from backend.audit_service import log_security_event


# Load trained model
BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "trained_models" / "ids_random_forest.joblib"

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained IDS model not found: {MODEL_PATH}"
    )

saved_data = joblib.load(MODEL_PATH)

model = saved_data["model"]
feature_columns = saved_data["feature_columns"]


router = APIRouter(
    prefix="/api/ml-ids",
    tags=["ML Intrusion Detection"]
)


class PredictionRequest(BaseModel):
    source_ip: str = Field(default="Unknown", max_length=50)
    protocol: str = Field(default="Unknown", max_length=50)
    features: dict[str, float]


@router.post("/predict")
def predict_intrusion(
    data: PredictionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Validate feature names
    missing_features = [
        name for name in feature_columns
        if name not in data.features
    ]

    if missing_features:
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Missing model features",
                "missing_features": missing_features
            }
        )

    try:
        # Prepare model input in the exact training order
        input_data = pd.DataFrame(
            [[data.features[name] for name in feature_columns]],
            columns=feature_columns
        ).astype("float32")

        # Predict normal or attack
        prediction = int(model.predict(input_data)[0])

        probabilities = model.predict_proba(input_data)[0]
        attack_index = list(model.classes_).index(1)

        attack_probability = float(probabilities[attack_index])
        risk_score = round(attack_probability * 100)

        intrusion_log_id = None

        if prediction == 1:
            result = "Attack"

            if risk_score >= 80:
                severity = "Critical"
            elif risk_score >= 60:
                severity = "High"
            else:
                severity = "Medium"

            # Save detected attack to PostgreSQL
            new_log = models.IntrusionLog(
                source_ip=data.source_ip,
                attack_type="ML Detected Attack",
                protocol=data.protocol,
                severity=severity
            )

            db.add(new_log)
            db.commit()
            db.refresh(new_log)

            intrusion_log_id = new_log.id

            # Generate automatic security alert
            create_security_alert(
                db=db,
                alert_type="ML Intrusion Detection",
                severity=severity,
                description=(
                    f"Machine Learning IDS detected a network attack. "
                    f"Source IP: {data.source_ip}. "
                    f"Protocol: {data.protocol}. "
                    f"Attack probability: {attack_probability:.4f}. "
                    f"Risk score: {risk_score}."
                )
            )

        else:
            result = "Normal"
            severity = "Low"

        # Record ML prediction in security audit log
        log_security_event(
            db=db,
            user_id=current_user.id,
            action="ML_IDS_PREDICTION",
            resource="IntrusionDetection",
            description=(
                f"ML IDS prediction completed. "
                f"Prediction: {result}. "
                f"Protocol: {data.protocol}. "
                f"Attack probability: {attack_probability:.4f}. "
                f"Risk score: {risk_score}. "
                f"Severity: {severity}. "
                f"Intrusion log ID: {intrusion_log_id}."
            ),
            ip_address=(
                request.client.host if request.client else None
            )
        )

        return {
            "prediction": result,
            "risk_score": risk_score,
            "attack_probability": round(attack_probability, 4),
            "severity": severity,
            "source_ip": data.source_ip
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="ML intrusion prediction failed."
        )
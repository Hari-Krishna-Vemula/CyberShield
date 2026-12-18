from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend import models
from backend.models import User
from backend.auth import get_current_user
from backend.alert_service import create_security_alert
from backend.audit_service import log_security_event


BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "trained_models" / "ids_dnn.keras"
SCALER_PATH = BASE_DIR / "trained_models" / "dnn_scaler.joblib"

for artifact_path, artifact_name in (
    (MODEL_PATH, "DNN model"),
    (SCALER_PATH, "DNN scaler"),
):
    if not artifact_path.exists():
        raise FileNotFoundError(
            f"{artifact_name} not found: {artifact_path}"
        )


router = APIRouter(
    prefix="/api/dnn-ids",
    tags=["DNN Intrusion Detection"]
)


# Load trained DNN and preprocessing information
dnn_model = tf.keras.models.load_model(MODEL_PATH)

saved_data = joblib.load(SCALER_PATH)

scaler = saved_data["scaler"]
feature_columns = saved_data["feature_columns"]


class DNNPredictionRequest(BaseModel):
    source_ip: str = Field(default="Unknown", max_length=50)
    protocol: str = Field(default="Unknown", max_length=50)
    features: dict[str, float] = Field(...)


@router.post("/predict")
def predict_intrusion(
    request: DNNPredictionRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    try:
        # Check that all expected features are supplied
        missing_features = [
            column for column in feature_columns
            if column not in request.features
        ]

        if missing_features:
            raise HTTPException(
                status_code=400,
                detail={
                    "message": "Missing required features",
                    "missing_features": missing_features
                }
            )

        # Arrange features in the exact training order
        input_data = pd.DataFrame(
            [[request.features[column] for column in feature_columns]],
            columns=feature_columns
        )

        # Validate feature values
        values = input_data.to_numpy(dtype=np.float32)

        if not np.isfinite(values).all():
            raise HTTPException(
                status_code=400,
                detail="Feature values must be finite numbers"
            )

        # Apply the same scaler used during training
        scaled_data = scaler.transform(input_data).astype("float32")

        # Predict attack probability
        probability = float(
            dnn_model.predict(scaled_data, verbose=0)[0][0]
        )

        prediction = "Attack" if probability >= 0.5 else "Normal"

        risk_score = round(probability * 100)

        intrusion_log_id = None

        if prediction == "Attack":
            if risk_score >= 80:
                severity = "Critical"
            elif risk_score >= 60:
                severity = "High"
            else:
                severity = "Medium"

            log = models.IntrusionLog(
                source_ip=request.source_ip,
                attack_type="DNN Detected Attack",
                protocol=request.protocol,
                severity=severity
            )

            db.add(log)
            db.commit()
            db.refresh(log)

            intrusion_log_id = log.id

            # Automatically generate security alert
            create_security_alert(
                db=db,
                alert_type="DNN Intrusion Detection",
                severity=severity,
                description=(
                    f"DNN detected a network attack. "
                    f"Source IP: {request.source_ip}. "
                    f"Attack probability: {probability:.4f}. "
                    f"Risk score: {risk_score}."
                )
            )

        else:
            severity = "Low"

        # Record DNN prediction in security audit log
        log_security_event(
            db=db,
            user_id=current_user.id,
            action="DNN_IDS_PREDICTION",
            resource="IntrusionDetection",
            description=(
                f"DNN IDS prediction completed. "
                f"Prediction: {prediction}. "
                f"Protocol: {request.protocol}. "
                f"Attack probability: {probability:.4f}. "
                f"Risk score: {risk_score}. "
                f"Severity: {severity}. "
                f"Intrusion log ID: {intrusion_log_id}."
            ),
            ip_address=(
                http_request.client.host
                if http_request.client else None
            )
        )

        return {
            "prediction": prediction,
            "attack_probability": round(probability, 4),
            "risk_score": risk_score,
            "severity": severity,
            "source_ip": request.source_ip,
            "intrusion_log_id": intrusion_log_id
        }

    except HTTPException:
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="DNN prediction failed."
        )

import json
import joblib
import pandas as pd
import numpy as np
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "datasets" / "processed" / "ids_binary.csv"
SCALER_FILE = BASE_DIR / "trained_models" / "dnn_scaler.joblib"
OUTPUT_FILE = BASE_DIR / "normal_test.json"

saved_data = joblib.load(SCALER_FILE)
feature_columns = saved_data["feature_columns"]

print("Searching for a normal traffic sample...")

for chunk in pd.read_csv(DATA_FILE, chunksize=100000):
    chunk.columns = chunk.columns.str.strip()

    normal_rows = chunk[chunk["Label"] == 0]

    for _, row in normal_rows.iterrows():
        features = {
            col: float(row[col])
            for col in feature_columns
        }

        if np.isfinite(list(features.values())).all():
            payload = {
                "source_ip": "192.168.1.101",
                "protocol": "TCP",
                "features": features
            }

            with open(OUTPUT_FILE, "w") as file:
                json.dump(payload, file, indent=2)

            print("Normal sample created successfully!")
            print("Saved:", OUTPUT_FILE)
            raise SystemExit

print("No valid normal sample found.")

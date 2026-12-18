
import pandas as pd
import json
import joblib

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "datasets" / "processed" / "ids_binary.csv"

MODEL_FILE = BASE_DIR / "trained_models" / "ids_random_forest.joblib"

OUTPUT_FILE = BASE_DIR / "attack_test.json"

print("Loading trained model...")

saved_data = joblib.load(MODEL_FILE)

feature_columns = saved_data["feature_columns"]

print("Searching for an attack record...")

attack_record = None

for chunk in pd.read_csv(DATA_FILE, chunksize=50000):

    chunk.columns = chunk.columns.str.strip()

    attack_data = chunk[chunk["Label"] == 1]

    if not attack_data.empty:
        attack_record = attack_data.iloc[0]
        break

if attack_record is None:
    raise ValueError("No attack record found!")

# Build features using the exact saved model column names
features = {}

for column in feature_columns:
    features[column] = float(attack_record[column])

payload = {
    "source_ip": "192.168.1.100",
    "protocol": "TCP",
    "features": features
}

with open(OUTPUT_FILE, "w") as file:
    json.dump(payload, file, indent=2)

print("\nAttack payload generated successfully!")
print("Total features:", len(features))
print("Saved to:", OUTPUT_FILE)


import pandas as pd
import numpy as np
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "datasets" / "processed" / "ids_binary.csv"

MODEL_DIR = BASE_DIR / "trained_models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "ids_random_forest.joblib"

print("CyberShield - IDS Model Training")
print("-" * 45)

# Load dataset
print("Loading dataset...")

data = pd.read_csv(DATA_FILE, low_memory=False)

print("Original records:", len(data))

# Remove identifier columns
columns_to_drop = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp"
]

data.drop(
    columns=columns_to_drop,
    errors="ignore",
    inplace=True
)

# Convert remaining features to numeric
X = data.drop(columns=["Label"])

X = X.apply(pd.to_numeric, errors="coerce")
X.replace([np.inf, -np.inf], np.nan, inplace=True)

# Remove rows with invalid features
valid_rows = X.notna().all(axis=1)

X = X.loc[valid_rows].astype("float32")
y = data.loc[valid_rows, "Label"].astype("int8")

print("Usable records:", len(X))
print("Features:", len(X.columns))

# Take a stratified sample
SAMPLE_SIZE = min(500_000, len(X))

sample = X.copy()
sample["Label"] = y

sample = sample.groupby("Label", group_keys=False).sample(
    n=None,
    frac=SAMPLE_SIZE / len(sample),
    random_state=42
)

X = sample.drop(columns=["Label"])
y = sample["Label"]

print("Training sample:", len(X))

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# Create Random Forest model
print("\nTraining Random Forest...")

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=2
)

model.fit(X_train, y_train)

print("\nTraining completed!")

# Evaluate model
predictions = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save model and feature names
joblib.dump(
    {
        "model": model,
        "feature_columns": list(X.columns)
    },
    MODEL_FILE
)

print("\nModel saved successfully!")
print("Location:", MODEL_FILE)

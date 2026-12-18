
import pandas as pd
import numpy as np
import tensorflow as tf
import joblib

from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "datasets" / "processed" / "ids_binary.csv"

RF_FILE = BASE_DIR / "trained_models" / "ids_random_forest.joblib"

MODEL_DIR = BASE_DIR / "trained_models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "ids_dnn.keras"
SCALER_FILE = MODEL_DIR / "dnn_scaler.joblib"

print("CyberShield - DNN Training")
print("-" * 50)

# Reuse Random Forest feature names for consistency
rf_data = joblib.load(RF_FILE)
feature_columns = rf_data["feature_columns"]

# Load a manageable sample in chunks
print("Loading dataset in chunks...")

sampled_chunks = []

for chunk in pd.read_csv(DATA_FILE, chunksize=100000):
    chunk.columns = chunk.columns.str.strip()

    # Keep approximately 20% of each chunk
    sampled = chunk.sample(
        frac=0.20,
        random_state=42
    )

    sampled_chunks.append(sampled)

data = pd.concat(sampled_chunks, ignore_index=True)

print("Sample records:", len(data))

# Prepare features and labels
X = data[feature_columns].copy()
y = data["Label"].astype("int8")

X = X.apply(pd.to_numeric, errors="coerce")
X.replace([np.inf, -np.inf], np.nan, inplace=True)

valid_rows = X.notna().all(axis=1)

X = X.loc[valid_rows].astype("float32")
y = y.loc[valid_rows]

print("Usable records:", len(X))
print("Features:", len(feature_columns))

# Split training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Scale features
print("\nScaling features...")

scaler = StandardScaler()

X_train = scaler.fit_transform(X_train).astype("float32")
X_test = scaler.transform(X_test).astype("float32")

# Build DNN architecture
print("\nBuilding DNN model...")

model = tf.keras.Sequential([
    tf.keras.layers.Input(shape=(len(feature_columns),)),

    tf.keras.layers.Dense(128, activation="relu"),
    tf.keras.layers.BatchNormalization(),
    tf.keras.layers.Dropout(0.3),

    tf.keras.layers.Dense(64, activation="relu"),
    tf.keras.layers.BatchNormalization(),
    tf.keras.layers.Dropout(0.2),

    tf.keras.layers.Dense(32, activation="relu"),

    tf.keras.layers.Dense(1, activation="sigmoid")
])

model.compile(
    optimizer="adam",
    loss="binary_crossentropy",
    metrics=["accuracy"]
)

model.summary()

# Training callbacks
callbacks = [
    tf.keras.callbacks.EarlyStopping(
        monitor="val_loss",
        patience=3,
        restore_best_weights=True
    )
]

# Train model
print("\nStarting DNN training...")

history = model.fit(
    X_train,
    y_train,
    validation_split=0.20,
    epochs=20,
    batch_size=1024,
    callbacks=callbacks,
    verbose=1
)

# Evaluate model
print("\nEvaluating DNN...")

probabilities = model.predict(X_test, batch_size=1024)

predictions = (probabilities >= 0.5).astype("int8").ravel()

print("\nAccuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save model and preprocessing information
model.save(MODEL_FILE)

joblib.dump(
    {
        "scaler": scaler,
        "feature_columns": feature_columns
    },
    SCALER_FILE
)

print("\nDNN training completed!")
print("Model saved:", MODEL_FILE)
print("Scaler saved:", SCALER_FILE)

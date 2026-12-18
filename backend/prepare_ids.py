
import pandas as pd
import numpy as np
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_DIR = (
    BASE_DIR
    / "datasets"
    / "CIC-IDS2017"
    / "MachineLearningCVE"
)

OUTPUT_DIR = BASE_DIR / "datasets" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = OUTPUT_DIR / "ids_binary.csv"

print("CyberShield - Dataset Preprocessing")
print("-" * 45)

csv_files = list(DATASET_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError("No CSV files found!")

# Read and combine dataset files
dataframes = []

for file_path in csv_files:
    print(f"Loading: {file_path.name}")

    df = pd.read_csv(
        file_path,
        encoding="utf-8",
        low_memory=False
    )

    df.columns = df.columns.str.strip()
    dataframes.append(df)

data = pd.concat(dataframes, ignore_index=True)

print("\nTotal records:", len(data))

# Clean column names and labels
data.columns = data.columns.str.strip()
data["Label"] = data["Label"].astype(str).str.strip()

# Convert labels into binary classes
data["Label"] = data["Label"].apply(
    lambda label: 0 if label.upper() == "BENIGN" else 1
)

# Replace infinite values
data.replace([np.inf, -np.inf], np.nan, inplace=True)

# Remove duplicate records
data.drop_duplicates(inplace=True)

# Remove rows with missing values
data.dropna(inplace=True)

# Save processed dataset
data.to_csv(OUTPUT_FILE, index=False)

print("\nPreprocessing completed!")
print("Final records:", len(data))
print("Normal traffic:", (data["Label"] == 0).sum())
print("Attack traffic:", (data["Label"] == 1).sum())
print("Saved to:", OUTPUT_FILE)

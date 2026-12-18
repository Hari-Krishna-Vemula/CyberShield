
import pandas as pd
from pathlib import Path

# Dataset folder
BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_DIR = (
    BASE_DIR
    / "datasets"
    / "CIC-IDS2017"
    / "MachineLearningCVE"
)

print("CyberShield IDS - Dataset Inspection")
print("-" * 45)

# Find all CSV files
csv_files = list(DATASET_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError(
        f"No CSV files found in: {DATASET_DIR}"
    )

print(f"Total CSV files found: {len(csv_files)}")

# Inspect each CSV file individually
for file_path in csv_files:
    print(f"\nFile: {file_path.name}")

    try:
        df = pd.read_csv(
            file_path,
            encoding="utf-8",
            low_memory=False
        )

        # Clean column names
        df.columns = df.columns.str.strip()

        print("Rows:", len(df))
        print("Columns:", len(df.columns))

        if "Label" in df.columns:
            print("\nAttack categories:")
            print(df["Label"].astype(str).str.strip().value_counts())

        else:
            print("WARNING: Label column not found!")

    except Exception as error:
        print("Error reading file:", error)

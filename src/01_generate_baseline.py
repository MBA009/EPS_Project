"""Step 1 – Plaintext analytics.

Reads Synthea-generated CSVs and computes total encounters per condition,
writing the result to data/processed/plaintext_counts.csv.
"""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "synthea" / "output" / "csv"
OUT_DIR = ROOT / "data" / "processed"
OUT_DIR.mkdir(parents=True, exist_ok=True)

conditions = pd.read_csv(RAW_DIR / "conditions.csv")
encounters = pd.read_csv(RAW_DIR / "encounters.csv")

merged = conditions.merge(encounters, left_on="ENCOUNTER", right_on="Id")

plaintext_counts = (
    merged.groupby("CODE_x")["ENCOUNTER"]
    .count()
    .reset_index()
)
plaintext_counts.columns = ["condition_code", "encounter_count"]

out_path = OUT_DIR / "plaintext_counts.csv"
plaintext_counts.to_csv(out_path, index=False)

print(f"Total unique conditions: {len(plaintext_counts)}")
print(plaintext_counts.head(20))
print(f"\nSaved to: {out_path}")

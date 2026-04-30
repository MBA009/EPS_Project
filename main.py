"""EPS Project – full pipeline runner.

Executes the four steps in order:
  1. 01_generate_baseline    – generate plaintext counts from Synthea CSVs
  2. 02_encrypt_and_compute  – encrypt with BFV, evaluate accuracy, save overhead_report.json
  3. 03_measure_overhead     – per-condition analysis + scaling benchmark, save detailed_report.json
  4. 04_extended_analyses    – readmission, co-occurrence, age prevalence, duration bucketing

Step 1 is skipped automatically if data/processed/plaintext_counts.csv
already exists. Pass --regenerate-data to force it to re-run.
"""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent
SRC = ROOT / "src"
PROCESSED_CSV = ROOT / "data" / "processed" / "plaintext_counts.csv"

parser = argparse.ArgumentParser(description="EPS pipeline runner")
parser.add_argument(
    "--regenerate-data",
    action="store_true",
    help="Re-run Step 1 even if plaintext_counts.csv already exists",
)
args = parser.parse_args()

STEPS = [
    ("Step 1: Generating plaintext counts from Synthea...",          SRC / "01_generate_baseline.py"),
    ("Step 2: BFV encryption and accuracy evaluation...",            SRC / "02_encrypt_and_compute.py"),
    ("Step 3: Per-condition analysis and scaling benchmark...",      SRC / "03_measure_overhead.py"),
    ("Step 4: Extended analyses (readmission, co-occurrence, "
     "age prevalence, duration bucketing)...",                       SRC / "04_extended_analyses.py"),
]

for label, script in STEPS:
    # Auto-skip Step 1 if processed data already exists
    if script.name == "01_generate_baseline.py" and PROCESSED_CSV.exists() and not args.regenerate_data:
        print(f"\n{'=' * 55}")
        print("Step 1: Skipped (plaintext_counts.csv already exists)")
        print(f"        Use --regenerate-data to force re-run.")
        print("=" * 55)
        continue

    print(f"\n{'=' * 55}")
    print(label)
    print("=" * 55)
    result = subprocess.run([sys.executable, str(script)], check=False)
    if result.returncode != 0:
        print(f"\n[ERROR] {script.name} failed (exit {result.returncode}). Aborting.")
        sys.exit(result.returncode)

print("\nAll steps completed successfully.")

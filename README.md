# EPS Project: Encrypted Patient Statistics

A privacy-preserving healthcare analytics pipeline that uses **homomorphic encryption (HE)** to run computations on encrypted patient data. The project shows that it is possible to get exact results from healthcare queries without ever decrypting the underlying data, and measures how much slower that process is compared to plain (unencrypted) computation.

---

## Table of Contents

1. [What This Project Does](#what-this-project-does)
2. [How It Works](#how-it-works)
3. [Project Structure](#project-structure)
4. [Technologies Used](#technologies-used)
5. [Setup and Installation](#setup-and-installation)
6. [Running the Pipeline](#running-the-pipeline)
7. [Output Files](#output-files)
8. [Key Results](#key-results)
9. [Background: Homomorphic Encryption](#background-homomorphic-encryption)

---

## What This Project Does

Healthcare data is sensitive. Analyzing it normally requires giving analysts access to patient records, which creates privacy risks. Homomorphic encryption offers a way around this: data is encrypted, computations run directly on the ciphertexts, and the result is decrypted only at the end. The analyst never sees the raw data.

This project:

- Generates a realistic synthetic patient dataset using [Synthea](https://synthetichealth.github.io/synthea/)
- Runs plaintext (unencrypted) analytics on that data as a baseline
- Runs the same analytics on encrypted data using the **BFV** homomorphic encryption scheme from [OpenFHE](https://www.openfhe.org/)
- Compares the results for accuracy
- Measures the computational overhead (time and memory) of the encrypted approach

Five types of healthcare analytics are tested:

1. Per-condition encounter counts across 257 conditions
2. 30-day patient readmission counts per condition
3. Medication co-occurrence (which pairs of drugs appear together most often)
4. Patient prevalence by age bracket (0-18, 19-40, 41-60, 60+)
5. Hospitalization duration bucketing (under 1 day, 1-3 days, 3-7 days, 7+ days)

---

## How It Works

The pipeline runs four steps in order:

```
Step 1: Generate Baseline
  Synthea CSV files --> merge conditions + encounters --> plaintext_counts.csv

Step 2: Encrypt and Compute
  plaintext_counts.csv --> BFV encrypt --> EvalSum --> decrypt --> compare with plaintext

Step 3: Measure Overhead
  Benchmark BFV at vector sizes 10, 50, 100, 257 --> scaling report

Step 4: Extended Analyses
  Run all five healthcare queries in both plaintext and encrypted form --> detailed results
```

**BFV (Brakerski-Fan-Vercauteren)** is an integer-only homomorphic encryption scheme. Because it works with integers (not floating point), its results are exact. The total sum of 38,335 encounters computed on encrypted data equals exactly 38,335, with zero error.

---

## Project Structure

```
EPS Project/
├── main.py                        # Runs all four pipeline steps
├── requirements.txt               # Python dependencies
├── src/
│   ├── 01_generate_baseline.py    # Step 1: Process Synthea CSVs into plaintext counts
│   ├── 02_encrypt_and_compute.py  # Step 2: Single BFV cycle, accuracy + overhead
│   ├── 03_measure_overhead.py     # Step 3: Scaling benchmark at multiple vector sizes
│   └── 04_extended_analyses.py    # Step 4: Five full healthcare analyses
├── data/
│   └── processed/
│       └── plaintext_counts.csv   # Generated: 257 conditions with encounter counts
├── results/
│   ├── overhead_report.json       # Output from Step 2
│   ├── detailed_report.json       # Output from Step 3
│   └── extended_analyses.json     # Output from Step 4
├── synthea/                       # Synthea synthetic data generator (Java)
│   └── output/csv/                # Generated CSV files live here
└── openfhe-development/           # OpenFHE C++ homomorphic encryption library
```

---

## Technologies Used

| Tool | Purpose |
|------|---------|
| Python 3.7+ | Main programming language for the analytics pipeline |
| [pandas](https://pandas.pydata.org/) | Reading and processing CSV data |
| [OpenFHE](https://www.openfhe.org/) (Python bindings) | BFV homomorphic encryption |
| [Synthea](https://synthetichealth.github.io/synthea/) | Generating synthetic patient data (Java) |
| Gradle | Build system for Synthea |
| CMake | Build system for the OpenFHE C++ library |

### BFV Parameters Used

| Parameter | Value |
|-----------|-------|
| Scheme | BFV (Brakerski-Fan-Vercauteren) |
| Plaintext modulus | 786433 (prime) |
| Multiplicative depth | 2 |

---

## Setup and Installation

### Prerequisites

- Python 3.7 or higher
- Java 11+ (only needed to re-run Synthea)
- A build of the OpenFHE C++ library with Python bindings (see note below)

### Step 1: Install Python Dependencies

```bash
pip install -r requirements.txt
```

The two dependencies are `pandas` and `openfhe`. The `openfhe` package requires the OpenFHE C++ library to already be compiled on your system. The `openfhe-development/` folder in this repo contains the full source. Build instructions are in `openfhe-development/README.md`.

### Step 2: Generate Synthetic Patient Data (skip if already present)

The `synthea/output/csv/` folder should already contain generated CSV files. If it is empty or you want fresh data:

**On Linux or macOS:**
```bash
cd synthea
./run_synthea
```

**On Windows:**
```bash
cd synthea
.\run_synthea.bat
```

This produces CSV files including `conditions.csv`, `encounters.csv`, `medications.csv`, and `patients.csv` inside `synthea/output/csv/`.

---

## Running the Pipeline

### Run Everything

From the project root:

```bash
python main.py
```

This runs all four steps in order. Step 1 is skipped automatically if `data/processed/plaintext_counts.csv` already exists, since generating it is slow.

To force Step 1 to re-run:

```bash
python main.py --regenerate-data
```

### Run Individual Steps

You can also run each step on its own for debugging or development:

```bash
python src/01_generate_baseline.py
python src/02_encrypt_and_compute.py
python src/03_measure_overhead.py
python src/04_extended_analyses.py
```

---

## Output Files

After a full run, three JSON report files are written to `results/`:

### `results/overhead_report.json`

Results from a single full BFV encryption cycle over all 257 condition counts.

- Plaintext total: 38,335
- HE (encrypted) total: 38,335
- Absolute error: 0
- Overhead factor: approximately 2,748x

### `results/detailed_report.json`

Scaling benchmark results showing how overhead changes with vector size.

| Vector Size | Overhead Factor |
|-------------|----------------|
| 10 | ~6,169x |
| 50 | ~9,056x |
| 100 | ~14,439x |
| 257 | ~5,711x |

### `results/extended_analyses.json`

Results for all five healthcare analyses. Each entry records:

- The plaintext result
- The encrypted result
- Whether they match (they always do for integer arithmetic)
- Time taken for plaintext vs encrypted
- Memory used

---

## Key Results

- **Accuracy**: All integer computations produce exact matches. The error between plaintext and encrypted results is zero in every analysis.
- **Overhead**: Encrypted computation is roughly 100x to 14,000x slower than plaintext computation, depending on the size and type of the query.
- **Feasibility**: BFV is suitable for exact integer analytics on healthcare data. The overhead is significant but may be acceptable in settings where data privacy is critical.

---

## Background: Homomorphic Encryption

Homomorphic encryption (HE) is a type of encryption that allows computations to be performed directly on ciphertexts. The result of those computations, when decrypted, equals the result you would get if you had performed the same computations on the plaintext data.

In a healthcare setting, this means:

- A hospital encrypts patient records and sends them to an analytics server
- The analytics server runs queries on the encrypted data
- The server sends the encrypted results back
- Only the hospital can decrypt and read the final result
- The analytics server never sees the actual patient data

**BFV** is one of several popular HE schemes. It supports exact integer arithmetic, which makes it well suited for counting-based queries like encounter counts and readmissions.

**OpenFHE** is an open-source C++ library that implements BFV and other HE schemes. This project uses its Python bindings to run BFV computations from Python code.

---

## Notes

- The project uses synthetic data generated by Synthea. No real patient data is used anywhere.
- All results are deterministic given the same input CSV files.
- The `openfhe` Python package may require manual installation steps on some platforms. Refer to the [OpenFHE documentation](https://openfhe-development.readthedocs.io/) for platform-specific build instructions.

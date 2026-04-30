"""Step 2 – BFV encryption, accuracy evaluation, and overhead measurement.

Encrypts the per-condition encounter counts with OpenFHE's BFV scheme,
computes EvalSum on the ciphertext, decrypts, and evaluates accuracy
against the plaintext baseline. Saves results to results/overhead_report.json.
"""
import json
import time
import tracemalloc
from pathlib import Path
import openfhe
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# --- Load data ---
df = pd.read_csv(ROOT / "data" / "processed" / "plaintext_counts.csv")
counts = df["encounter_count"].tolist()

# --- Plaintext baseline timing + memory ---
tracemalloc.start()
start = time.time()
plaintext_total = sum(counts)
plain_time = time.time() - start
_, plain_peak_mem = tracemalloc.get_traced_memory()
tracemalloc.stop()

# --- BFV setup ---
parameters = openfhe.CCParamsBFVRNS()
parameters.SetPlaintextModulus(786433)
parameters.SetMultiplicativeDepth(2)

cc = openfhe.GenCryptoContext(parameters)
cc.Enable(openfhe.PKESchemeFeature.PKE)
cc.Enable(openfhe.PKESchemeFeature.LEVELEDSHE)
cc.Enable(openfhe.PKESchemeFeature.ADVANCEDSHE)

keypair = cc.KeyGen()
cc.EvalSumKeyGen(keypair.secretKey)
cc.EvalMultKeyGen(keypair.secretKey)

# --- Encrypt and compute ---
pt = cc.MakePackedPlaintext(counts)
ct = cc.Encrypt(keypair.publicKey, pt)

# --- HE timing + memory ---
tracemalloc.start()
he_start = time.time()
ct_sum = cc.EvalSum(ct, len(counts))
he_time = time.time() - he_start
_, he_peak_mem = tracemalloc.get_traced_memory()
tracemalloc.stop()

# --- Decrypt ---
pt_result = cc.Decrypt(ct_sum, keypair.secretKey)
pt_result.SetLength(1)
he_total = pt_result.GetPackedValue()[0]

# --- Accuracy metrics ---
abs_error = abs(plaintext_total - he_total)
rel_error = abs_error / plaintext_total if plaintext_total != 0 else 0.0

results = {
    "plaintext_total": plaintext_total,
    "he_total": he_total,
    "absolute_error": abs_error,
    "relative_error": rel_error,
    "overhead_factor": he_time / plain_time,
    "plain_memory_kb": round(plain_peak_mem / 1024, 1),
    "peak_memory_kb": round(he_peak_mem / 1024, 1),
}

print(json.dumps(results, indent=2))
print(f"\nAccuracy: {'EXACT MATCH' if abs_error == 0 else f'ERROR = {abs_error}'}")

out_path = RESULTS_DIR / "overhead_report.json"
with open(out_path, "w") as f:
    json.dump(results, f, indent=2)
print(f"Saved to: {out_path}")

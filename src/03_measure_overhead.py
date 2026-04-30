"""Step 3 – Scaling benchmark.

Benchmarks BFV EvalSum overhead vs plaintext across increasing vector sizes
to show how performance scales with the number of conditions.

Saves results to results/detailed_report.json.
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

df = pd.read_csv(ROOT / "data" / "processed" / "plaintext_counts.csv")
counts = df["encounter_count"].tolist()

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

# --- Scaling benchmark – overhead vs. vector size ---
print("Scaling benchmark (overhead vs vector size):")
print(f"  {'n':>5}  {'plain (ms)':>12}  {'HE (ms)':>10}  {'factor':>8}  {'mem (KB)':>10}")
print(f"  {'-'*5}  {'-'*12}  {'-'*10}  {'-'*8}  {'-'*10}")

candidate_sizes = [10, 50, 100, 500, len(counts)]
sizes = sorted(set(s for s in candidate_sizes if s <= len(counts)))

scaling = []
for n in sizes:
    vec = counts[:n]

    # Plaintext
    t0 = time.time()
    _ = sum(vec)
    plain_t = time.time() - t0

    # HE
    tracemalloc.start()
    t0 = time.time()
    ct = cc.Encrypt(keypair.publicKey, cc.MakePackedPlaintext(vec))
    _ = cc.EvalSum(ct, n)
    he_t = time.time() - t0
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    factor = he_t / plain_t if plain_t > 0 else float("inf")
    scaling.append({
        "vector_size": n,
        "plain_time_ms": round(plain_t * 1000, 4),
        "he_time_ms": round(he_t * 1000, 4),
        "overhead_factor": round(factor, 1),
        "peak_memory_kb": round(peak_mem / 1024, 1),
    })
    print(
        f"  {n:>5}  {plain_t*1000:>12.4f}  {he_t*1000:>10.4f}"
        f"  {factor:>7.1f}x  {peak_mem/1024:>10.1f}"
    )

out_path = RESULTS_DIR / "detailed_report.json"
with open(out_path, "w") as f:
    json.dump({"scaling_benchmark": scaling}, f, indent=2)
print(f"\nDetailed report saved to: {out_path}")

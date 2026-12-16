import json
import re
import math

variants = ["128f", "128s", "192f", "192s", "256f", "256s"]
ops_titles = [("keygen", "Keygen"), ("sign", "Sign"), ("verify", "Verify")]
hash_titles = [
    ("Sha2s", "Sha2 Simple"),
    ("Sha2r", "Sha2 Robust"),
    ("Shake256s", "Shake256 Simple"),
    ("Shake256r", "Shake256 Robust"),
]

with open("kotlin/results_memory.json", "r", encoding="utf-8") as f:
    kotlin_raw = json.load(f)

kotlin_mem = {"keygen": {}, "sign": {}, "verify": {}}
for entry in kotlin_raw:
    op = entry["benchmark"].split(".")[-1]
    h_name = entry["params"]["hashName"]
    var = entry["params"]["variant"]
    gc_metric = entry.get("secondaryMetrics", {}).get("gc.alloc.rate.norm")
    if gc_metric:
        bytes_op = gc_metric["score"]
        kotlin_mem[op].setdefault(h_name, {})[var] = bytes_op / (1024 * 1024) # MiB

go_mem = {"keygen": {}, "sign": {}, "verify": {}}
go_samples = {}
pattern = re.compile(
    r"BenchmarkSphincsPlus/(Keygen|Sign|Verify)_(SHA256|SHAKE256)(128f|128s|192f|192s|256f|256s)-(Simple|Robust)-\d+\s+\d+\s+[\d.]+\s+ns/op\s+([\d.]+)\s+B/op"
)
go_hash_map = {
    ("SHA256", "Simple"): "Sha2s",
    ("SHA256", "Robust"): "Sha2r",
    ("SHAKE256", "Simple"): "Shake256s",
    ("SHAKE256", "Robust"): "Shake256r",
}

with open("go/results_go.txt", "r", encoding="utf-8") as f:
    for line in f:
        match = pattern.search(line)
        if match:
            op = match.group(1).lower()
            k_hash = go_hash_map[(match.group(2), match.group(4))]
            var = match.group(3)
            bytes_op = float(match.group(5))
            go_samples.setdefault((op, k_hash, var), []).append(bytes_op / (1024 * 1024))

for (op, k_hash, var), vals in go_samples.items():
    go_mem[op].setdefault(k_hash, {})[var] = sum(vals) / len(vals)

def fmt_mem(val):
    if val is None:
        return "[-]"
    return f"[{val:.2f} MB]" if val >= 0.1 else f"[{val * 1024:.1f} KB]"

for op_key, op_title in ops_titles:
    print(f"*{op_title} - Heap Allocation*\n")
    for h_key, h_title in hash_titles:
        print(f"{h_title}")
        print("#table(")
        print("  columns: (1fr, 1fr, 1fr, 1fr, 1fr, 1fr, 1fr),")
        print("  table.header([], [*128f*], [*128s*], [*192f*], [*192s*], [*256f*], [*256s*]),")

        k_vals = [fmt_mem(kotlin_mem.get(op_key, {}).get(h_key, {}).get(v)) for v in variants]
        g_vals = [fmt_mem(go_mem.get(op_key, {}).get(h_key, {}).get(v)) for v in variants]

        print(f"  [*Kotlin*], {', '.join(k_vals)},")
        print(f"  [*Go*], {', '.join(g_vals)},")
        print(")\n")

def geo_mean(ratios):
    return math.exp(sum(math.log(r) for r in ratios) / len(ratios)) if ratios else 0.0

print("=== Memory Ratio (Go vs Kotlin) ===\n")
for h_key, h_title in hash_titles:
    all_ratios = []
    for op_key, op_title in ops_titles:
        op_ratios = []
        for v in variants:
            m_go = go_mem.get(op_key, {}).get(h_key, {}).get(v)
            m_kt = kotlin_mem.get(op_key, {}).get(h_key, {}).get(v)
            if m_go and m_kt:
                op_ratios.append(m_go / m_kt)
        all_ratios.extend(op_ratios)
        print(f"  {h_title} + {op_title}: {geo_mean(op_ratios):.2f}x")
    print(f"  >> TOTAL {h_title}: {geo_mean(all_ratios):.2f}x\n")

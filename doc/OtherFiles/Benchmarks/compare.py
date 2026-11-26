import json
import math

OLD = "kotlin/benchmark.json"
NEW = "kotlin/benchmark-bc.json"

def load_scores(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    scores = {}
    for entry in data:
        op = entry["benchmark"].split(".")[-1]
        h = entry["params"]["hashName"]
        v = entry["params"]["variant"]
        scores[(op, h, v)] = entry["primaryMetric"]["score"]
    return scores

def geo_mean(ratios):
    return math.exp(sum(math.log(r) for r in ratios) / len(ratios)) if ratios else 1.0

old_scores = load_scores(OLD)
new_scores = load_scores(NEW)

by_hash = {}
all_ratios = []

for key, old_t in old_scores.items():
    if key in new_scores:
        op, h, v = key
        new_t = new_scores[key]
        ratio = new_t / old_t
        by_hash.setdefault(h, []).append(ratio)
        all_ratios.append(ratio)

print("=== Improvement (JDK vs Bouncy Castle) ===\n")

for h, ratios in sorted(by_hash.items()):
    gm = geo_mean(ratios)
    perc = (1.0 - gm) * 100
    speedup = 1.0 / gm
    print(f"  {h:<12}: {perc:+.2f}%  (Speedup: {speedup:.2f}x)")

total_gm = geo_mean(all_ratios)
total_perc = (1.0 - total_gm) * 100
total_speedup = 1.0 / total_gm
print(f"\n>> Total: {total_perc:+.2f}%  (medium speedup: {total_speedup:.2f}x)")

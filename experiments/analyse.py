"""Summarise bench_results.json -> bench_metrics.json (per scenario, per detector) with Wilson 95% intervals."""
import json, os, math
from collections import defaultdict
import numpy as np
H = os.path.dirname(os.path.abspath(__file__)); R = json.load(open(H + "/bench_results.json"))
DET = ["v1", "v2", "arpwatch_like", "static_gateway"]
def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0, c - h), min(1, c + h))
M = {"runs": len(R), "messages": sum(r["packets"] for r in R), "per_scenario": {}, "overall": {}}
by = defaultdict(list)
for r in R: by[r["scenario"]].append(r)
for s, rs in by.items():
    e = {"label": rs[0]["label"], "n": len(rs)}
    for d in DET:
        k = sum(r[d]["alarm_hm"] for r in rs); lat = [r[d]["latency"] for r in rs if r[d]["latency"] is not None]
        e[d] = {"rate": k / len(rs), "ci": wilson(k, len(rs)), "any_rate": sum(r[d]["alarm_any"] for r in rs) / len(rs),
                "latency_median": float(np.median(lat)) if lat else None, "alerts_median": float(np.median([r[d]["n_alerts"] for r in rs]))}
    M["per_scenario"][s] = e
for d in DET:
    att = [r for r in R if r["label"] == 1]; ben = [r for r in R if r["label"] == 0]
    tp = sum(r[d]["alarm_hm"] for r in att); fp = sum(r[d]["alarm_hm"] for r in ben)
    M["overall"][d] = {"detection_rate": tp / len(att), "dr_ci": wilson(tp, len(att)), "false_alarm_rate": fp / len(ben), "far_ci": wilson(fp, len(ben)),
                       "scenarios_detected_all": sum(1 for s, e in M["per_scenario"].items() if e["label"] == 1 and e[d]["rate"] == 1.0),
                       "benign_scenarios_clean": sum(1 for s, e in M["per_scenario"].items() if e["label"] == 0 and e[d]["rate"] == 0.0)}
M["throughput_msgs_per_s_all_detectors"] = sum(r["packets"] for r in R) / sum(r["sec"] for r in R)
json.dump(M, open(H + "/bench_metrics.json", "w"), indent=1)
print(f"{'scenario':28s}" + "".join(f"{d[:14]:>16s}" for d in DET))
for s, e in M["per_scenario"].items(): print(f"{s:28s}" + "".join(f"{e[d]['rate']:>10.2f}/{(e[d]['latency_median'] or 0):5.1f}" for d in DET))
print(json.dumps(M["overall"], indent=1)); print(M["throughput_msgs_per_s_all_detectors"])

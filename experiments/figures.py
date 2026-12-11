import json, os, sys
import numpy as np, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
H = os.path.dirname(os.path.abspath(__file__)); OUT = sys.argv[1] if len(sys.argv) > 1 else H
M = json.load(open(H + "/bench_metrics.json")); S = json.load(open(H + "/sweep_results.json"))
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.spines.top": False, "axes.spines.right": False})
DET = [("v1", "v1"), ("v2", "v2 (this work)"), ("arpwatch_like", "arpwatch-like"), ("static_gateway", "Static gateway")]
sc = list(M["per_scenario"]); Z = np.array([[M["per_scenario"][s][d]["rate"] for d, _ in DET] for s in sc])
f, a = plt.subplots(figsize=(4.4, 5.2))
cm = matplotlib.colors.LinearSegmentedColormap.from_list("x", ["#f4f3f0", "#2a78d6"])
a.imshow(Z, cmap=cm, vmin=0, vmax=1, aspect="auto")
for i, s in enumerate(sc):
    for j in range(len(DET)):
        v = Z[i, j]; good = (v == 1) if M["per_scenario"][s]["label"] else (v == 0)
        a.text(j, i, f"{v*100:.0f}", ha="center", va="center", fontsize=7.5, color="white" if v > .5 else "#333", weight="bold" if not good else "normal")
a.set_xticks(range(len(DET))); a.set_xticklabels([l for _, l in DET], rotation=25, ha="right")
a.set_yticks(range(len(sc))); a.set_yticklabels([s.replace("benign_", "B: ").replace("attack_", "A: ").replace("_", " ") for s in sc])
a.axhline(len([s for s in sc if not M["per_scenario"][s]["label"]]) - .5, color="#eb6834", lw=1.5)
for sp in a.spines.values(): sp.set_visible(False)
f.tight_layout(); f.savefig(OUT + "/fig_heatmap.png", dpi=230); plt.close()
f, a = plt.subplots(figsize=(4.4, 2.8)); P = S["3"]["periods"]
a.plot(P, [x * 100 for x in S["3"]["attack_detect"]], "o-", color="#eb6834", lw=2, label="Attack detected (re-poison period)")
a.plot(P, [x * 100 for x in S["3"]["benign_alarm"]], "s--", color="#2a78d6", lw=2, label="False alarm (announce period)")
a.set_xscale("log"); a.set_xticks([1, 2, 5, 10, 20, 30, 60, 120]); a.set_xticklabels(["1", "2", "5", "10", "20", "30", "60", "120"])
a.set_xlabel("Period between unsolicited replies (s)"); a.set_ylabel("Runs with an alarm (%)"); a.legend(frameon=False, fontsize=7.5, loc="center left")
f.tight_layout(); f.savefig(OUT + "/fig_sweep.png", dpi=230); plt.close()
f, a = plt.subplots(figsize=(4.6, 2.2)); a.axis("off")
B = ["pcap file or\nlive interface", "Scapy parser\n(packets, stats)", "ARP detector\n6 rules + state", "Alerts with\nseverity + ATT&CK", "CLI / web\ndashboard / export"]
for i, t in enumerate(B):
    a.add_patch(plt.Rectangle((i * 1.2, 0), 1.0, 1, fc="#fdeee6" if i == 2 else "#eef4fb", ec="#eb6834" if i == 2 else "#2a78d6"))
    a.text(i * 1.2 + .5, .5, t, ha="center", va="center", fontsize=6.6)
    if i: a.annotate("", (i * 1.2, .5), (i * 1.2 - .2, .5), arrowprops=dict(arrowstyle="->"))
a.set_xlim(-.05, 5.95); a.set_ylim(-.05, 1.05); f.tight_layout(); f.savefig(OUT + "/fig_pipeline.png", dpi=230); plt.close()
print("ok")

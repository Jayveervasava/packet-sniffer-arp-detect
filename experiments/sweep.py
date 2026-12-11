"""Trade-off of the v2 'repeated unsolicited replies' rule: re-poisoning period vs detection, announcement period vs false alarm."""
import json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, HERE)
from pkt.arp_detector import ArpDetector  # noqa: E402
import benchmark as B  # noqa: E402

def run(kind, period, k, seed):
    rng = random.Random(seed); H = B.hosts(rng, 12); T = 900; ev = B.background(rng, H, 0, T); s = 300
    ip, mac = H[2]
    if kind == "attack":  # takeover after silence (hardest case for v1)
        ev = B.drop(ev, ip, s - 400); t = s
        while t < T: ev.append((t, B.A(2, ip, B.ATT, B.GW, B.GWMAC), 1)); t += period
    else:  # benign device re-announcing itself
        t = s
        while t < T: ev.append((t, B.A(2, ip, mac, B.GW, B.GWMAC), 0)); t += period
    ev.sort(key=lambda e: e[0]); d = ArpDetector(repeat_threshold=k)
    for t, a, _ in ev: d.process(a, t, 0)
    return any(x["severity"] in ("High", "Medium") for x in d.alerts)

P = [1, 2, 5, 10, 15, 20, 25, 30, 40, 60, 90, 120]; out = {}
for k in (2, 3, 4, 5):
    out[k] = {"periods": P, "attack_detect": [sum(run("attack", p, k, i) for i in range(20)) / 20 for p in P],
              "benign_alarm": [sum(run("benign", p, k, i) for i in range(20)) / 20 for p in P]}
json.dump(out, open(HERE + "/sweep_results.json", "w"), indent=1); print(json.dumps(out[3]))

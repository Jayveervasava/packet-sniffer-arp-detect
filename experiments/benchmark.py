"""ARP-spoofing detection benchmark: 15 labelled scenarios x N random seeds, three detectors.

Everything is simulated in memory: ARP messages are generated as Python objects and fed to the
detectors. No packet is ever sent. Usage:  python experiments/benchmark.py [seeds]
Writes experiments/bench_results.json and a few example .pcap files to experiments/pcaps/.
"""
import json, os, random, sys, time
from collections import namedtuple
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
from pkt.arp_detector import ArpDetector  # noqa: E402

A = namedtuple("A", "op psrc hwsrc pdst hwdst")
GW, GWMAC = "192.168.1.1", "00:11:22:33:44:01"
ATT = "de:ad:be:ef:00:66"


def hosts(rng, n):
    return [(f"192.168.1.{10 + i}", "3c:52:82:%02x:%02x:%02x" % (rng.randrange(256), rng.randrange(256), i)) for i in range(n)]


def background(rng, H, t0, t1, rate=0.4):
    """Normal ARP chatter: hosts resolve the gateway and each other; owners reply."""
    ev, t = [], t0
    while t < t1:
        t += rng.expovariate(rate)
        ip, mac = rng.choice(H)
        tgt_ip, tgt_mac = (GW, GWMAC) if rng.random() < .6 else rng.choice(H)
        if tgt_ip == ip:
            continue
        ev.append((t, A(1, ip, mac, tgt_ip, "00:00:00:00:00:00"), 0))
        ev.append((t + rng.uniform(.0005, .02), A(2, tgt_ip, tgt_mac, ip, mac), 0))
    return ev


def drop(ev, ip, since=-1.0):
    """Remove a host's traffic after `since`: its own messages and the replies sent to it."""
    return [e for e in ev if not (e[0] > since and (e[1].psrc == ip or (e[1].op == 2 and e[1].pdst == ip)))]


def scenario(name, rng):
    """Return (events, label, attack_start). events: list of (t, arp, is_malicious_packet)."""
    H = hosts(rng, rng.randint(5, 25)); T = rng.uniform(600, 1200); ev = background(rng, H, 0, T)
    v_ip, v_mac = H[0]
    s = rng.uniform(120, T - 200)
    period = rng.choice([1, 2, 5, 10])
    if name == "benign_normal":
        return ev, 0, None
    if name == "benign_dhcp_reuse":  # an IP is released, silent, then reused by a new device
        ip, mac = H[-1]; ev = drop(ev, ip, s - 400)
        new = "a4:83:e7:%02x:%02x:%02x" % tuple(rng.randrange(256) for _ in range(3))
        ev.append((s, A(1, ip, new, ip, "00:00:00:00:00:00"), 0)); ev += [(s + k * 30, A(1, ip, new, GW, "00:00:00:00:00:00"), 0) for k in range(1, 6)]
        return ev, 0, None
    if name == "benign_boot_garp":  # a host reboots and announces itself (1-3 gratuitous ARPs)
        ip, mac = rng.choice(H); ev += [(s + k, A(1, ip, mac, ip, "ff:ff:ff:ff:ff:ff"), 0) for k in range(rng.randint(1, 3))]
        return ev, 0, None
    if name == "benign_nic_swap":  # a host's network card is replaced; same IP, new MAC within a minute
        ip, mac = H[1]; new = "f0:1f:af:%02x:%02x:%02x" % tuple(rng.randrange(256) for _ in range(3))
        ev = drop(ev, ip, s) + [(s + rng.uniform(20, 60), A(1, ip, new, ip, "ff:ff:ff:ff:ff:ff"), 0)]
        ev += [(s + 70 + k * 15, A(1, ip, new, GW, "00:00:00:00:00:00"), 0) for k in range(8)]
        return ev, 0, None
    if name == "benign_gateway_failover":  # redundant router without virtual MAC takes over the gateway IP
        bk = "00:11:22:33:44:02"; ev = drop(ev, GW, s)
        ev += [(s + k * .5, A(1, GW, bk, GW, "ff:ff:ff:ff:ff:ff"), 0) for k in range(3)]
        ev += [(t + 0.002, A(2, GW, bk, e.psrc, e.hwsrc), 0) for t, e, _ in list(ev) if e.op == 1 and e.pdst == GW and t > s]
        return ev, 0, None
    if name == "benign_vrrp_failover":  # virtual MAC: the MAC does not change, a few GARPs are sent
        ev += [(s + k * .5, A(1, GW, GWMAC, GW, "ff:ff:ff:ff:ff:ff"), 0) for k in range(3)]
        return ev, 0, None
    if name == "benign_periodic_announce":  # some devices re-announce themselves with unsolicited replies every 10-120 s
        ip, mac = rng.choice(H); per = rng.uniform(10, 120); t = s
        while t < T:
            ev.append((t, A(2, ip, mac, GW, GWMAC), 0)); t += per
        return ev, 0, None
    if name == "benign_vm_migration":  # a VM moves host; hypervisor sends RARP-like GARP bursts, same MAC
        ip, mac = rng.choice(H); ev += [(s + k * .05, A(1, ip, mac, ip, "ff:ff:ff:ff:ff:ff"), 0) for k in range(5)]
        return ev, 0, None
    # ---------------- attacks ----------------
    if name == "attack_bidirectional":  # arpspoof/Ettercap style, poisons victim and gateway
        for k in range(int((T - s) / period)):
            t = s + k * period
            ev.append((t, A(2, GW, ATT, v_ip, v_mac), 1)); ev.append((t + .001, A(2, v_ip, ATT, GW, GWMAC), 1))
        return ev, 1, s
    if name == "attack_oneway":  # poison only the victim's view of the gateway
        ev += [(s + k * period, A(2, GW, ATT, v_ip, v_mac), 1) for k in range(int((T - s) / period))]
        return ev, 1, s
    if name == "attack_request_based":  # poisoning carried in ARP requests (sender fields forged)
        ev += [(s + k * period, A(1, GW, ATT, v_ip, "00:00:00:00:00:00"), 1) for k in range(int((T - s) / period))]
        return ev, 1, s
    if name == "attack_garp_flood":  # flood of gratuitous ARPs for many addresses
        ev += [(s + k * .008, A(1, f"192.168.1.{100 + k % 50}", ATT, f"192.168.1.{100 + k % 50}", "ff:ff:ff:ff:ff:ff"), 1) for k in range(rng.randint(100, 400))]
        return ev, 1, s
    if name == "attack_slow":  # one forged reply each 60-120 s, below rate thresholds
        t = s
        while t < T:
            ev.append((t, A(2, GW, ATT, v_ip, v_mac), 1)); t += rng.uniform(60, 120)
        return ev, 1, s
    if name == "attack_replies_to_requests":  # attacker races the real gateway, answering real requests
        for t, e, _ in list(ev):
            if t > s and e.op == 1 and e.pdst == GW:
                ev.append((t + .0002, A(2, GW, ATT, e.psrc, e.hwsrc), 1))
        return ev, 1, s
    if name == "attack_after_silence":  # attacker waits until the victim IP is silent > 5 min, then takes it
        ip, mac = H[2]; ev = drop(ev, ip, s - 400)
        ev += [(s + k * period, A(2, ip, ATT, GW, GWMAC), 1) for k in range(int((T - s) / period))]
        return ev, 1, s
    if name == "attack_first_claim":  # attacker claims a host's IP before that host speaks (e.g. at capture start)
        ip, mac = H[3]; ev = drop(ev, ip)
        ev.append((0.5, A(2, ip, ATT, GW, GWMAC), 1)); ev += [(0.5 + k * period, A(2, ip, ATT, GW, GWMAC), 1) for k in range(1, int(s / period))]
        return ev, 1, 0.5
    raise ValueError(name)


BENIGN = ["benign_normal", "benign_dhcp_reuse", "benign_boot_garp", "benign_nic_swap", "benign_gateway_failover", "benign_vrrp_failover", "benign_vm_migration", "benign_periodic_announce"]
ATTACK = ["attack_bidirectional", "attack_oneway", "attack_request_based", "attack_garp_flood", "attack_slow", "attack_replies_to_requests", "attack_after_silence", "attack_first_claim"]


class Arpwatch:
    """Baseline modelled on arpwatch: report any change of the MAC address bound to an IP ('changed ethernet address')."""
    def __init__(self):
        self.table, self.alerts = {}, []

    def process(self, a, t):
        if not a.psrc or a.psrc == "0.0.0.0":
            return
        old = self.table.get(a.psrc)
        if old and old != a.hwsrc:
            self.alerts.append({"time": t, "severity": "High", "type": "changed ethernet address"})
        self.table[a.psrc] = a.hwsrc


class StaticGateway:
    """Baseline: only the gateway IP-MAC pair is pinned (what a static ARP entry protects)."""
    def __init__(self):
        self.alerts = []

    def process(self, a, t):
        if a.psrc == GW and a.hwsrc != GWMAC:
            self.alerts.append({"time": t, "severity": "High", "type": "gateway mismatch"})


def run_one(name, seed):
    rng = random.Random(seed); ev, label, start = scenario(name, rng); ev.sort(key=lambda e: e[0])
    dets = {"v1": ArpDetector(repeat_threshold=0), "v2": ArpDetector(), "arpwatch_like": Arpwatch(), "static_gateway": StaticGateway()}
    t0 = time.perf_counter()
    for t, a, _ in ev:
        for k, d in dets.items():
            d.process(a, t) if not isinstance(d, ArpDetector) else d.process(a, t, 0)
    el = time.perf_counter() - t0
    out = {"scenario": name, "seed": seed, "label": label, "packets": len(ev), "sec": el}
    for k, d in dets.items():
        hm = [x for x in d.alerts if x["severity"] in ("High", "Medium")]
        anyl = d.alerts
        out[k] = {"alarm_hm": bool(hm), "alarm_any": bool(anyl), "n_alerts": len(d.alerts),
                  "latency": (min(x["time"] for x in hm) - start) if (hm and start is not None) else None}
    return out


def write_examples(seed=3):
    """Write one pcap per scenario so results can be checked in the web dashboard."""
    from scapy.all import Ether, ARP, wrpcap
    os.makedirs(HERE + "/pcaps", exist_ok=True)
    for name in BENIGN + ATTACK:
        ev, _, _ = scenario(name, random.Random(seed)); ev.sort(key=lambda e: e[0]); pk = []
        for t, a, _ in ev[:4000]:
            p = Ether(src=a.hwsrc, dst="ff:ff:ff:ff:ff:ff" if a.op == 1 else a.hwdst) / ARP(op=a.op, psrc=a.psrc, hwsrc=a.hwsrc, pdst=a.pdst, hwdst=a.hwdst)
            p.time = 1765500000 + t; pk.append(p)
        wrpcap(f"{HERE}/pcaps/{name}.pcap", pk)


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    R = [run_one(s, 1000 * i + j) for i, s in enumerate(BENIGN + ATTACK) for j in range(n)]
    json.dump(R, open(HERE + "/bench_results.json", "w"))
    write_examples()
    print(len(R), "runs,", sum(r["packets"] for r in R), "ARP messages")

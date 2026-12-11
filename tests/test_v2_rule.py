from collections import namedtuple
from pkt.arp_detector import ArpDetector

A = namedtuple("A", "op psrc hwsrc pdst hwdst")
ATT = "de:ad:be:ef:00:66"


def feed(d, msgs):
    for t, a in msgs:
        d.process(a, t)
    return {x["type"] for x in d.alerts if x["severity"] in ("High", "Medium")}


def test_first_claim_needs_v2():
    msgs = [(i * 5.0, A(2, "192.168.1.13", ATT, "192.168.1.1", "00:11:22:33:44:01")) for i in range(6)]
    assert feed(ArpDetector(repeat_threshold=0), msgs) == set()
    assert "Repeated unsolicited replies" in feed(ArpDetector(), msgs)


def test_answered_replies_do_not_trigger():
    msgs = []
    for i in range(6):
        msgs.append((i * 5.0, A(1, "192.168.1.10", "aa:aa:aa:aa:aa:10", "192.168.1.1", "00:00:00:00:00:00")))
        msgs.append((i * 5.0 + .01, A(2, "192.168.1.1", "00:11:22:33:44:01", "192.168.1.10", "aa:aa:aa:aa:aa:10")))
    assert feed(ArpDetector(), msgs) == set()


def test_slow_announcer_below_threshold():
    msgs = [(i * 45.0, A(2, "192.168.1.20", "aa:bb:cc:00:00:20", "192.168.1.1", "00:11:22:33:44:01")) for i in range(6)]
    assert feed(ArpDetector(), msgs) == set()

"""Compare v2 rules on identical intervals and on the stage-one PCAP inputs."""

import argparse
import hashlib
import json
import runpy
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from scripts import captures
from scripts.verify_analyzer import verify

# Exact differences after restricting scan counters to connection attempts.
REMOVED = {
    "tue-ssh": [("358", "port_scan", "medium", "192.168.10.50", "172.16.0.1", 46422)],
    "wed-goldeneye": [
        ("70", "port_scan", "medium", "192.168.10.50", "172.16.0.1", 33380),
        ("313", "horizontal_scan", "medium", "192.168.10.12", "34.202.52.200", 443),
        ("769", "multi_target_scan", "medium", "192.168.10.12", "192.168.10.3", 53)],
    "fri-ddos": [
        ("156", "port_scan", "medium", "192.168.10.50", "172.16.0.1", 52481),
        ("632", "port_scan", "medium", "192.168.10.3", "192.168.10.50", 42554)],
}


def rule_capture(path):
    """Cover all nine rules in an offline test with documentation addresses."""
    from scapy.all import Ether, IP, TCP, UDP, ICMP, wrpcap

    frames = []

    def frame(src, dst, payload):
        item = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
            src=f"192.0.2.{src}", dst=f"198.51.100.{dst}") / payload
        item.time = 10 + len(frames) / 100_000
        frames.append(item)

    for n in range(1, 32):
        frame(1, n, TCP(dport=443, flags="S"))
    for n in range(1, 22):
        frame(2, 1, UDP(dport=n))
    for _ in range(51):
        frame(3, 1, TCP(flags="S"))
    for _ in range(201):
        frame(4, 1, UDP())
    for _ in range(100):
        frame(5, 1, ICMP())
    frame(5, 1, ICMP() / (b"x" * 1001))
    for flags in ("", "F", "FPU", "A"):
        frame(6, 1, TCP(flags=flags))
    # No single anomalous packet even though the union of flags is FPU.
    for flags in ("FP", "U"):
        frame(7, 1, TCP(flags=flags))
    wrpcap(str(path), frames)


def as_coursework(i):
    # The legacy format carries the union of TCP flags, not per-packet combinations.
    s = i["stats"]
    flags = "".join(flag for flag, count in (
        ("S", s["syn_count"] + s["syn_ack_count"]), ("A", s["ack_count"]),
        ("F", s["fin_count"]), ("P", s["psh_count"]), ("R", s["rst_count"]), ("U", s["urg_count"]),
    ) if count)
    return {
        "timestamp": i["first_seen_us"] / 1e6, "src_ip": i["src_ip"], "dst_ip": i["dst_ip"],
        "protocol": i["protocol"], "src_port": i.get("src_port"), "dst_port": i.get("dst_port"),
        "tcp_flags": flags, "syn_count": s["syn_count"], "ack_count": s["ack_count"],
        "packet_count": s["packet_count"], "payload_size": s["payload_max"],
    }


def identity(e):
    return e["rule"], e["severity"], e["src_ip"], e["dst_ip"], e.get("dst_port")


def compare(path, engine_type, legacy=None):
    raw = subprocess.check_output([
        captures.ROOT / "build/ml-nids-agent", "-pcap", path, "-sensor-id", "dev",
        "-run-id", path.stem, "-speed", "0",
    ], timeout=30, stderr=subprocess.PIPE, env={})
    python = engine_type()
    expected = []
    observed_at = {}
    for line in raw.splitlines():
        for i in json.loads(line)["intervals"]:
            for alert in python.process_packet(as_coursework(i)):
                expected.append((i["interval_id"], *identity(alert)))
                observed_at[i["interval_id"]] = i["first_seen_us"]
    report = verify(path, speed=0)
    events = report["episodes"]
    got = [(e["interval_ids"][0], *identity(e)) for e in events]
    result = {
        "intervals": report["analyzer"]["intervals"], "by_rule": Counter(e["rule"] for e in events),
        "duplicate_batches": report["analyzer"]["duplicates"],
        "only_python_v2": list((Counter(expected) - Counter(got)).elements()),
        "only_go_v2": list((Counter(got) - Counter(expected)).elements()),
    }
    if legacy is not None:
        # A rule may still detect the same event, but on a later interval.
        result["shift_us_on_common_input"] = [
            {"rule": key[0], "go_minus_python_us": e["first_seen_us"] - observed_at[interval]}
            for interval, *key in result["only_python_v2"]
            for e in events if tuple(key) == identity(e) and (e["interval_ids"][0], *key) in result["only_go_v2"]
        ]
        # Match repeated alerts of the same kind and endpoints in chronological order.
        old = sorted((identity(e), round(e["timestamp"] * 1e6)) for e in legacy)
        new = sorted((identity(e), e["first_seen_us"]) for e in events)
        if [key for key, _ in old] != [key for key, _ in new]:
            raise ValueError(f"{path.stem}: legacy alert identities changed")
        result["delta_us_vs_legacy"] = [
            {"rule": key[0], "go_minus_python_us": t - previous}
            for (key, t), (_, previous) in zip(new, old, strict=True)
        ]
    return result


def uniform_udp(path, engine_type):
    """The same 210 packets as one 1.5 s legacy summary and as 100 ms bins."""
    from scapy.all import Ether, IP, UDP, wrpcap

    frames = []
    for n in range(210):
        packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                  / IP(src="192.0.2.1", dst="198.51.100.1") / UDP(dport=53))
        packet.time = 10 + n / 140
        frames.append(packet)
    wrpcap(str(path), frames)
    legacy = engine_type().process_packet({
        "timestamp": frames[-1].time, "protocol": "UDP", "packet_count": 210,
        "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1", "dst_port": 53,
    })
    result = compare(path, engine_type)
    result["legacy_summary"] = [alert["rule"] for alert in legacy]
    if (result["legacy_summary"] != ["udp_flood"] or result["intervals"] != 15
            or result["by_rule"] or result["only_python_v2"]):
        raise ValueError(f"Unexpected UDP window result: {result}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, help="Original analyzer/rules.py at 924fe51")
    parser.add_argument("--exports", type=Path, default=captures.CACHE, help="Stage-one --export directory")
    args = parser.parse_args()
    baseline = json.loads(captures.MANIFEST.with_name("python-baseline.json").read_text())
    if hashlib.sha256(args.rules.read_bytes()).hexdigest() != baseline["code_sha256"]["analyzer/rules.py"]:
        raise ValueError("Unexpected coursework rule engine")
    engine = runpy.run_path(str(args.rules))["RuleEngine"]
    results = {}
    for name, (row, revision, original) in captures.development().items():
        alerts = json.loads((args.exports / f"{name}.json").read_text())["alerts"]
        if captures.digest(alerts) != original["alerts_sha256"]:
            raise ValueError(f"{name}: unexpected baseline export")
        removed = REMOVED.get(name, [])
        kept = list(alerts)
        for _, *key in removed:
            kept.remove(next(e for e in kept if identity(e) == tuple(key)))
        results[name] = compare(captures.sample(row, revision, False), engine, kept)
        expected_python, expected_go = list(removed), []
        if name == "fri-ddos":
            # Since 0.16.2, answered handshakes no longer contribute to SYN flood.
            # Check both interval IDs and the shift on the identical 100 ms input.
            key = ("syn_flood", "high", "172.16.0.1", "192.168.10.50", 80)
            expected_python.insert(1, ("369", *key))
            expected_go.append(("528", *key))
            if (results[name]["shift_us_on_common_input"] != [{"rule": "syn_flood", "go_minus_python_us": 29274}]
                    or results[name]["delta_us_vs_legacy"] != [{"rule": "syn_flood", "go_minus_python_us": 19285}]):
                raise ValueError(f"{name}: unexpected flood timestamp")
        if results[name]["only_python_v2"] != expected_python or results[name]["only_go_v2"] != expected_go:
            raise ValueError(f"{name}: different alerts on common input: {results[name]}")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "intervals.pcap"
        rule_capture(path)
        fixture = compare(path, engine)
        udp = uniform_udp(Path(tmp) / "uniform.pcap", engine)
        if len(fixture["by_rule"]) != 9:
            raise ValueError("Not all rules exercised")
        for field, src in (("only_go_v2", "192.0.2.6"), ("only_python_v2", "192.0.2.7")):
            difference, = fixture[field]
            if difference[1] != "tcp_flag_anomaly" or difference[3] != src:
                raise ValueError(f"Unexpected flag result: {difference}")
    print(json.dumps({"dev": results, "fixture": fixture, "uniform_udp": udp}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

"""Check v2 flow intervals against the development captures without transmitting frames."""

import hashlib
import json
import subprocess
from collections import defaultdict
from pathlib import Path

from scripts import captures


AGENT = captures.ROOT / "build/ml-nids-agent"
WINDOW_US = 100_000


def reference(path: Path):
    from scapy.all import IP, TCP, UDP, ICMP, Padding, PcapReader

    # Independent byte counts from the on-wire lengths, before Scapy
    # re-serializes application data. Only the small development slices fit here.
    expected = defaultdict(list)
    legacy = padding = changed = reordered = max_backstep = latest = 0
    protocols = set()
    with PcapReader(str(path)) as reader:
        for frame in reader:
            at = int(frame.time * 1_000_000)
            if latest > at:
                reordered += 1
                max_backstep = max(max_backstep, latest - at)
            latest = max(latest, at)
            if IP not in frame:
                continue
            ip = frame[IP]
            segment = ip.payload
            src_port = dst_port = None
            if isinstance(segment, (TCP, UDP)):
                src_port, dst_port = segment.sport, segment.dport
            if isinstance(segment, TCP):
                size = ip.len - 4 * (ip.ihl + segment.dataofs)
                protocol = "TCP"
            elif isinstance(segment, UDP):
                size = segment.len - 8
                protocol = "UDP"
            elif isinstance(segment, ICMP):
                size = ip.len - 4 * ip.ihl - 8
                protocol = "ICMP"
            else:
                size, protocol = 0, "OTHER"
            key = (at - at % WINDOW_US, ip.src, ip.dst, protocol, src_port, dst_port)
            expected[key].append((at, size))
            # Re-serialize the transport payload to quantify the historical
            # Scapy length difference without importing the coursework agent.
            old_size = len(bytes(segment.payload)) if protocol != "OTHER" else 0
            pad = len(bytes(ip[Padding])) if Padding in ip else 0
            legacy += old_size
            padding += pad
            if old_size != size + pad:
                changed += 1
                protocols.add(segment.payload.name)
    return expected, {
        "mvp_payload_bytes": legacy, "padding_bytes": padding,
        "other_length_differences": changed, "affected_protocols": sorted(protocols),
        "reordered_frames": reordered, "max_backstep_us": max_backstep,
    }


def run(path, speed):
    args = [AGENT, "-pcap", path, "-sensor-id", "dev", "-run-id", path.stem, "-speed", str(speed)]
    result = subprocess.run(args, capture_output=True, timeout=60, env={"TZ": "UTC"})
    if result.returncode:
        raise RuntimeError(result.stderr.decode())
    return result.stdout, json.loads(result.stderr)


def check(row, path, original):
    speeds = [1, 10, 0] if row["episode"] == "fri-scan" else [0]
    output, summary = run(path, speeds[0])
    for speed in speeds[1:]:
        if run(path, speed) != (output, summary):
            raise ValueError(f"{path.stem}: replay changed at speed {speed}")
    if (summary["frames"], summary["packets"]) != (original["frames"], original["ipv4"]):
        raise ValueError(f"{path.stem}: frame or IPv4 count differs from the baseline")
    expected, details = reference(path)
    windows = {key[0] for key in expected}
    count = total = packets = 0
    for line in output.splitlines():
        for flow in json.loads(line)["intervals"]:
            start = flow["start_us"]
            key = (start, flow["src_ip"], flow["dst_ip"], flow["protocol"],
                   flow.get("src_port"), flow.get("dst_port"))
            samples = expected.pop(key)
            timestamps, sizes = zip(*samples)
            stats = flow["stats"]
            if (flow["end_us"], flow["first_seen_us"], flow["last_seen_us"],
                stats["packet_count"], stats["payload_bytes"], stats["payload_min"], stats["payload_max"]) != (
                    start + WINDOW_US, min(timestamps), max(timestamps), len(samples),
                    sum(sizes), min(sizes), max(sizes)):
                raise ValueError(f"{path.stem}: measurements differ for {key}")
            count += 1
            total += sum(sizes)
            packets += len(samples)
    if expected or (len(windows), count, total, packets) != (
        summary["windows"], summary["intervals"], summary["payload_bytes"], summary["packets"]
    ):
        raise ValueError(f"{path.stem}: incomplete output")
    return {**summary, **details, "speeds": speeds, "ndjson_sha256": hashlib.sha256(output).hexdigest()}


def check_reference(report, expected):
    """Compare every stage 3 measurement, allowing newer agent counters."""
    if report.keys() != expected.keys():
        raise ValueError("different development captures in go-agent.json")
    for episode, fields in expected.items():
        for key, value in fields.items():
            if key not in report[episode] or report[episode][key] != value:
                raise ValueError(f"{episode}: {key} differs from go-agent.json")


def main():
    report = {}
    for row, revision, original in captures.development().values():
        path = captures.sample(row, revision, fetch=False)
        report[row["episode"]] = check(row, path, original)
    print(json.dumps(report, indent=2, sort_keys=True))
    check_reference(report, json.loads(captures.MANIFEST.with_name("go-agent.json").read_text()))


if __name__ == "__main__":
    main()

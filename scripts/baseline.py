"""Reproduce the coursework rule verdicts from small offline CIC-IDS2017 slices."""

import argparse
import hashlib
import json
import platform
import re
from collections import Counter
from datetime import datetime
from importlib.metadata import version
from itertools import combinations
from pathlib import Path

import requests

from analyzer.rules import RuleEngine


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/experiments/cic2017.json"
CACHE = ROOT / "data/baseline"
MIRROR = "https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve"
HEADER = 92  # Section and interface blocks of these five PCAPNG files


def epoch(value):
    if not value.endswith("Z"):
        raise ValueError(f"Expected UTC: {value}")
    return datetime.fromisoformat(value[:-1] + "+00:00").timestamp()


def validate(episodes):
    if not episodes:
        raise ValueError("Empty manifest")
    for row in episodes:
        if not re.fullmatch(r"[a-z0-9-]+", row["episode"]):
            raise ValueError("Invalid episode name")
        if not re.fullmatch(r"[a-zA-Z-]+\.pcap", row["file"]):
            raise ValueError("Invalid source name")
        if row["split"] not in {"dev", "validation", "test"}:
            raise ValueError("Invalid split")
        if row["label"] not in {"benign", "background"} and not all(
            row.get(k) for k in ("src_ip", "dst_ip", "protocol")
        ):
            raise ValueError("Missing episode endpoints")
        if epoch(row["start"]) >= epoch(row["end"]):
            raise ValueError("Empty time interval")
        if row["offset"] < HEADER or not 0 < row["length"] <= 16 * 1024**2:
            raise ValueError("Invalid byte range")
        if not re.fullmatch(r"[a-f0-9]{64}", row["sha256"]):
            raise ValueError("Missing or invalid checksum")
    for a, b in combinations(episodes, 2):
        if a["episode"] == b["episode"] or a["sha256"] == b["sha256"]:
            raise ValueError("Duplicate episode or capture")
        if max(epoch(a["start"]), epoch(b["start"])) < min(epoch(a["end"]), epoch(b["end"])):
            raise ValueError("Overlapping observation windows")
        if a["file"] == b["file"] and max(a["offset"], b["offset"]) < min(
            r["offset"] + r["length"] for r in (a, b)
        ):
            raise ValueError("Overlapping packet ranges")


def byte_range(url, start, length):
    span = f"{start}-{start + length - 1}"
    headers = {"Range": f"bytes={span}", "Accept-Encoding": "identity"}
    with requests.get(url, headers=headers, stream=True, timeout=(10, 60)) as response:
        response.raise_for_status()
        if response.status_code != 206 or not response.headers.get("Content-Range", "").startswith(
            f"bytes {span}/"
        ):
            raise ValueError(f"Server did not confirm requested byte range {span}")
        data = response.raw.read(length + 1)
        if len(data) != length:
            raise ValueError(f"Incomplete or oversized range {span}")
        return data


def sample(row, revision, fetch):
    path = CACHE / (row["episode"] + ".pcapng")
    if path.exists():
        data = path.read_bytes()
    elif fetch:
        url = f"{MIRROR}/{revision}/pcap/{row['file']}"
        data = byte_range(url, 0, HEADER) + byte_range(url, row["offset"], row["length"])
    else:
        raise FileNotFoundError(f"{path} missing. Run python -m scripts.baseline --fetch")
    if len(data) != HEADER + row["length"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {path}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(data)
    return path


def summaries(packets, start):
    """Run the original aggregator in capture order, with a deterministic flush clock."""
    from agent import sniffer

    if (sniffer.BATCH_INTERVAL, sniffer.BATCH_MAX_SIZE) != (1.5, 500):
        raise ValueError("Use MVP defaults BATCH_INTERVAL=1.5 and BATCH_MAX_SIZE=500")
    deadline = start + sniffer.BATCH_INTERVAL
    if sniffer.flows or sniffer.flush_event.is_set():
        raise RuntimeError("Run the offline baseline in a separate process")
    try:
        for packet in packets:
            ts = packet["timestamp"]
            while ts >= deadline:
                yield from sniffer._drain_flows()
                deadline += sniffer.BATCH_INTERVAL
            sniffer._update_flow(packet)
            if sniffer.flush_event.is_set():
                sniffer.flush_event.clear()
                yield from sniffer._drain_flows()
                deadline = ts + sniffer.BATCH_INTERVAL
        yield from sniffer._drain_flows()
    finally:
        sniffer.flows.clear()
        sniffer.flush_event.clear()


def digest(records):
    encoded = json.dumps(records, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def replay(row, path, export=False):
    from agent import sniffer
    from scapy.utils import PcapReader

    start, end = epoch(row["start"]), epoch(row["end"])
    match = {k: row[k] for k in ("src_ip", "dst_ip", "dst_port", "protocol") if k in row}
    packets = []
    frames = 0
    with PcapReader(str(path)) as reader:
        for frame in reader:
            frames += 1
            if not start <= float(frame.time) < end:
                raise ValueError(f"Packet outside {row['episode']}")
            packet = sniffer._packet_to_dict(frame)
            if packet:
                packets.append(packet)
    if not packets:
        raise ValueError(f"No IPv4 packets in {path}")
    result = {"frames": frames, "ipv4": len(packets), "duration_s": end - start}
    if match:
        matched = sum(all(p.get(k) == v for k, v in match.items()) for p in packets)
        if not matched:
            raise ValueError(f"No traffic for declared endpoints: {path}")
        result["matching_packets"] = matched
    if row["split"] != "dev":
        return result  # No rule output or tuning on reserved episodes.

    flows = list(summaries(packets, start))
    engine = RuleEngine()
    alerts = []
    for flow in flows:
        for alert in engine.process_packet(flow):
            alerts.append(alert)
            if row["label"] == alert["rule"] == "port_scan" and all(
                flow.get(k) == v for k, v in match.items()
            ):
                result.setdefault("first_port_scan", alert)
    if row["label"] == "port_scan" and "first_port_scan" not in result:
        raise ValueError("Reference port scan was not detected")
    result.update(
        flows=len(flows),
        flows_sha256=digest(flows),
        alerts_sha256=digest(alerts),
        by_rule=dict(Counter(a["rule"] for a in alerts)),
    )
    if export:
        (CACHE / (row["episode"] + ".json")).write_text(
            json.dumps({"packets": flows, "alerts": alerts}, sort_keys=True) + "\n", encoding="utf-8"
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Download missing slices only")
    parser.add_argument("--export", action="store_true", help="Save dev flow inputs and alerts locally")
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    episodes = manifest["episodes"]
    validate(episodes)
    report = {
        "python": platform.python_version(),
        "packages": {pkg: version(pkg) for pkg in ("requests", "scapy")},
        "code_sha256": {
            p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
            for p in ("agent/sniffer.py", "analyzer/rules.py")
        },
        "manifest_sha256": digest(manifest),
        "episodes": {},
    }
    for row in episodes:
        path = sample(row, manifest["revision"], args.fetch)
        report["episodes"][row["episode"]] = replay(row, path, args.export)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

"""Audit each external capture against its own annotations, outside fitting and calibration."""
import csv
import json
import shutil
import socket
import struct
import zlib
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

import duckdb
import numpy as np
import zstandard

from ml.training import download, prepare


def summarize(path, models, classes, select=lambda _: "capture"):
    """Bound memory by scoring in chunks. Capture labels are never assigned to individual rows."""
    forest, classifier = models
    buckets = defaultdict(list)
    totals = defaultdict(Counter)
    predictions = defaultdict(Counter)
    stats = {}

    def score(key):
        x = np.asarray(buckets[key])
        probabilities = classifier.predict(x, num_threads=4)
        predictions[key].update(classes[k] for k in probabilities.argmax(axis=1))
        totals[key].update(rows=len(x), anomaly=float(-forest.score_samples(x).sum()),
                           attack=float((1 - probabilities[:, classes.index("benign")]).sum()))
        buckets[key].clear()

    for i, vector in prepare.replay(path, audit=stats):
        if vector is not None and (key := select(i)):
            buckets[key].append(vector)
            if len(buckets[key]) == 4096:
                score(key)
    for key, rows in buckets.items():
        if rows:
            score(key)
    result = {}
    for key, sums in totals.items():
        n = sums["rows"]
        result[key] = dict(rows=n, mean_anomaly=sums["anomaly"] / n,
                           mean_attack=sums["attack"] / n, predicted=predictions[key])
    return {"agent": stats, "groups": result, "status": "scored" if result else "no_usable_vectors"}


def agentic_labels(paths, condition):
    with paths["metadata/captures.csv"].open(encoding="utf-8", newline="") as f:
        labels = {row["pcap_path"]: row for row in csv.DictReader(f)}
    scans = {"run1237": ("Attack 4", "FIN scan"), "run1239": ("Attack 6", "NULL scan"),
             "run1240": ("Attack 7", "TCP SYN port scan (nmap -sS)"), "run1243": ("Attack 10", "UDP scan"),
             "run1244": ("Attack 11", "Xmas scan")}
    for key, path in paths.items():
        if path.suffix != ".pcap":
            continue
        row = labels[key]
        expected = ("benign", "No attack detected", "Benign") if "/benign/" in key else (
            "attack", *scans[path.stem])
        if (row["run_id"] != path.stem or row["traffic_condition"] != condition
                or int(row["file_size_bytes"]) != path.stat().st_size
                or (row["capture_kind"], row["benchmark_label"], row["public_class_name"]) != expected):
            raise ValueError(f"agentic label mismatch: {path.name}")
        yield path, row["public_class_name"]


def agentic(paths, models, classes, tmp):
    checks = {}
    for path, label in agentic_labels(paths, "low_background"):
        checks[path.stem] = dict(label=label, **summarize(path, models, classes))
    return dict(level="capture", captures=checks)


def iot(paths, models, classes, tmp):
    checks = {}
    for label in ("Recon-PingSweep", "DictionaryBruteForce"):
        stem = f"{label}/{label}.pcap"
        pcap = paths["PCAP/" + stem]
        with paths["CSV/CSV/" + stem + ".csv"].open(encoding="utf-8", newline="") as f:
            table = csv.reader(f)
            fields = next(table)
            if not {"Header_Length", "Protocol Type", "IAT"}.issubset(fields):
                raise ValueError(f"unexpected CICIoT columns for {label}")
            count = 0
            for row in table:
                if len(row) != len(fields):
                    raise ValueError(f"malformed CICIoT record for {label}")
                count += 1
            if count == 0:
                raise ValueError(f"no CICIoT rows for {label}")
        # These CSVs have neither time nor flow keys. Row numbers cannot join them to our flows.
        checks[label] = dict(source_rows=count, **summarize(pcap, models, classes))
    return dict(level="scenario_directory", captures=checks)


def frames(src):
    """Little-endian microsecond Ethernet PCAP only, as in the two pinned sources below."""
    number = 0
    while header := src.read(16):
        if len(header) != 16:
            raise ValueError("short PCAP record header")
        sec, us, size, _ = struct.unpack("<4I", header)
        if size > 262144 or us >= 1000000:
            raise ValueError("invalid PCAP record")
        frame = src.read(size)
        if len(frame) != size:
            raise ValueError("short PCAP record")
        number += 1
        yield number, sec * 1000000 + us, header, frame


def ethernet_header(src):
    header = src.read(24)
    if len(header) != 24 or header[:4] != bytes.fromhex("d4c3b2a1") or struct.unpack_from("<I", header, 20)[0] != 1:
        raise ValueError("unexpected external PCAP format")
    return header


def cic2018(paths, models, classes, tmp):
    # First five full minutes after the corrected SSH start, excluding the earlier FTP traffic.
    start, end = 1518631320000000, 1518631620000000  # 2018-02-14 18:02–18:07 UTC
    sample = tmp / "ssh.pcap"
    with next(iter(paths.values())).open("rb") as src, sample.open("wb") as out:
        out.write(ethernet_header(src))
        for _, at, header, frame in frames(src):
            if at >= start - 8_000_000:
                out.write(header)
                out.write(frame)
            if at >= end:
                break
        else:
            raise ValueError("CICIDS2018 capture does not cover the expected period")

    def ssh(i):
        if (start <= i["start_us"] and i["end_us"] <= end and i["protocol"] == "TCP"
                and i["src_ip"] == "13.58.98.64" and i["dst_ip"] == "172.31.69.25" and i["dst_port"] == 22):
            return "SSH-BruteForce"

    result = summarize(sample, models, classes, ssh)
    if not result["groups"]:
        raise ValueError("no CICIDS2018 intervals matching the corrected SSH schedule")
    return dict(level="time_and_endpoints", start_us=start, end_us=end, **result)


def mqtt_labels(events, messages):
    # Only types observable from network behaviour. Overlapping events without an ID are ambiguous.
    rows = duckdb.execute("""
        SELECT m.frame, m.time, m.src, m.dst, m.attack_type, m.event, e.type, e.class
        FROM read_parquet(?) AS m LEFT JOIN read_parquet(?) AS e ON m.event = e.event
        WHERE m.attack AND m.dir = 'up' AND m.attack_type IN ('password-guess','publish-flood')
    """, [str(messages), str(events)]).fetchall()
    wanted = {}
    ambiguous = 0
    for frame, at, src, dst, label, event, kind, category in rows:
        if event is None:
            ambiguous += 1
            continue
        if label != kind or category != "attack" or frame in wanted:
            raise ValueError(f"conflicting MQTT label for frame {frame}")
        wanted[frame] = (round(at * 1_000_000), src, dst, label, event)
    if {r[3] for r in wanted.values()} != {"password-guess", "publish-flood"}:
        raise ValueError("missing MQTT events")
    return wanted, ambiguous


def mqtt_capture(paths, tmp, network, split="train", by_event=False):
    run = json.loads(paths[f"runs/{network}-{split}/run.json"].read_text(encoding="utf-8"))
    wanted, ambiguous = mqtt_labels(paths[f"data/events/{network}/{split}.parquet"],
                                    paths[f"data/messages/{network}/{split}.parquet"])
    count = len(wanted)
    keys = defaultdict(set)
    pcap = tmp / "mqtt.pcap"
    with paths[f"captures/{network}-{split}-tls.pcap.zst"].open("rb") as src, pcap.open("wb") as dst:
        with zstandard.ZstdDecompressor().stream_reader(src) as stream:
            shutil.copyfileobj(stream, dst)
    with pcap.open("rb") as src:
        ethernet_header(src)
        for number, at, _, packet in frames(src):
            if number not in wanted:
                continue
            offset, sender, target, label, event = wanted.pop(number)
            if (at != run["start_us"] + offset or packet[12:15] != b"\x08\x00\x45" or packet[23] != 6
                    or packet[26:34] != socket.inet_aton(sender) + socket.inet_aton(target)):
                raise ValueError(f"MQTT frame/time/address mismatch at {number}")
            sport, dport = struct.unpack_from("!HH", packet, 34)
            if target != run["broker"]["ip"] or dport != run["broker"]["port"]:
                raise ValueError("MQTT broker mismatch")
            keys[at // 100000, sender, target, sport, dport].add((label, event) if by_event else label)
    if wanted:
        raise ValueError("MQTT labels outside capture")

    def select(i):
        if i["protocol"] == "TCP":
            labels = keys.get((i["start_us"] // 100000, i["src_ip"], i["dst_ip"], i["src_port"], i["dst_port"]))
            if labels and len(labels) == 1:
                return next(iter(labels))

    return pcap, select, dict(matched_frames=count, missing_event=ambiguous,
                              conflicting_windows=sum(len(s) != 1 for s in keys.values()))


def mqtt(paths, models, classes, tmp):
    pcap, select, stats = mqtt_capture(paths, tmp, "gynuro")
    result = summarize(pcap, models, classes, select)
    if set(result["groups"]) != {"password-guess", "publish-flood"}:
        raise ValueError("no usable MQTT windows for one or more events")
    return dict(level="windows_containing_annotated_frames", **stats, **result)


def audit(models, classes, fetch, extra=None):
    checks = {"CICIDS2018": cic2018, "CIC-IoT-2023": iot, "agentic-pcap": agentic, "gazi-mqtt-2026": mqtt}
    sources = download.sources()
    if extra:
        sources["agentic-pcap"]["files"].update(extra)
    if sources.keys() != checks.keys():
        raise ValueError("wrong external sources")
    reports = {}
    failed = []
    for name, check in checks.items():
        print(f"Checking {name}", flush=True)
        source = sources[name]
        try:
            paths = download.inputs(name, source, fetch)
            with TemporaryDirectory(dir=prepare.BUILD) as tmp:
                report = check(paths, models, classes, Path(tmp))
            records = report["captures"].values() if "captures" in report else [report]
            if not any(r["groups"] for r in records):
                raise ValueError("no usable model inputs")
            reports[name] = dict(revision=source["revision"], **report)
        except (OSError, ValueError, KeyError, zstandard.ZstdError, duckdb.Error, zlib.error) as error:
            failed.append(name)
            reports[name] = {"revision": source["revision"], "error": str(error)}
            print(f"{name}: {error}", flush=True)
    path = prepare.BUILD / "external-checks.json"
    path.write_text(json.dumps(reports, indent=2, allow_nan=False), encoding="utf-8")
    if failed:
        raise ValueError(f"Failed sources: {', '.join(failed)}. See {path}")
    return reports

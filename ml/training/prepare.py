"""Build development-only feature and label tables from verified CIC-IDS2017 slices."""
import argparse
import csv
import hashlib
import json
import os
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

import requests
from google.protobuf.json_format import Parse

from ml import features
from nids.v1 import predict_pb2 as pb
from scripts import captures

BUILD = captures.ROOT / "build"
SOURCES = captures.MANIFEST.with_name("training-sources.json")
PROTOCOL = {"TCP": 6, "UDP": 17}


def sources():
    dev = captures.development()
    extra = json.loads(SOURCES.read_text())
    if dev.keys() != extra.keys():
        raise ValueError("training sources must match the development split")
    # Check the enlarged ranges against every reserved slice, including warm-up.
    manifest = json.loads(captures.MANIFEST.read_text())
    rows = []
    for row in manifest["episodes"]:
        if row["split"] != "dev":
            continue
        name = row["episode"]
        source = extra[name]
        original, revision, _ = dev[name]
        last_byte = source["offset"] + source["length"]
        if source["offset"] >= original["offset"] or last_byte < original["offset"] + original["length"]:
            raise ValueError("training source must include the original range and its history")
        if source["end"] != original["end"] and row["label"] != "benign":
            raise ValueError("attack time changed")
        start = datetime.fromisoformat(original["start"]) - timedelta(seconds=8)
        row.update(episode="training-" + name, start=start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   end=source["end"], offset=source["offset"], length=source["length"], sha256=source["sha256"])
        rows.append((dict(original, end=source["end"]), row, revision, source))
    captures.validate(manifest["episodes"])
    return rows


def labels_file(source, revision, fetch):
    table = captures.CACHE / source["table"]
    if table.name != source["table"] or not table.name.endswith(".parquet"):
        raise ValueError("invalid label table name")
    if source["label"] == "PortScan" and (captures.CACHE / "scan.parquet").exists():
        table = captures.CACHE / "scan.parquet"  # Stage 1 cache of the same object.
    size = source["table_bytes"]
    if not table.exists():
        if not fetch:
            raise FileNotFoundError(f"{table} missing. Run with --fetch")
        url = f"{captures.MIRROR}/{revision}/traffic_labels/{source['table']}"
        with requests.get(url, stream=True, timeout=(10, 90), headers={"Accept-Encoding": "identity"}) as response:
            response.raise_for_status()
            data = response.raw.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != source["table_sha256"]:
            raise ValueError(f"unexpected download: {table.name}")
        with table.open("xb") as f:
            f.write(data)
    with table.open("rb") as f:
        if table.stat().st_size != size or hashlib.file_digest(f, "sha256").hexdigest() != source["table_sha256"]:
            raise ValueError(f"unexpected contents: {table.name}")
    return table


def reference(table, start, end):
    import duckdb

    # The source contains minute-resolution timestamps on the attack days.
    # No vendor-derived traffic statistics are read into the feature matrix.
    rows = duckdb.execute("""
        SELECT "Timestamp", "Protocol", "Source IP", "Source Port", "Destination IP", "Destination Port", "Label"
        FROM read_parquet(?) WHERE "Timestamp" >= ? AND "Timestamp" < ?
    """, [str(table), start.replace(second=0, tzinfo=None), end.replace(tzinfo=None)]).fetchall()
    lookup = defaultdict(set)
    for at, proto, src, sport, dst, port, label in rows:
        minute = int(at.replace(tzinfo=timezone.utc).timestamp()) // 60
        lookup[minute, proto, src, sport, dst, port].add(label)
    return lookup


def match(i, row, expected, lookup):
    proto = PROTOCOL.get(i["protocol"])
    if not proto:
        return "outside"
    src, dst = i["src_ip"], i["dst_ip"]
    sport, port = i["src_port"], i["dst_port"]
    if row["label"] != "benign" and (
        (src, dst, i["protocol"]) != (row["src_ip"], row["dst_ip"], row["protocol"])
        or port != row.get("dst_port", port)
    ):
        return "outside"
    minute = i["first_seen_us"] // 60_000_000
    direct = lookup.get((minute, proto, src, sport, dst, port), set())
    reverse = lookup.get((minute, proto, dst, port, src, sport), set())
    if not direct:
        return "unmatched"
    if direct != {expected} or reverse - {expected}:
        return "conflicting"
    return "selected"


def aligned(batch, line):
    vectors = {}
    if line != b"null\n":
        request = Parse(line, pb.PredictBatchRequest())
        if request.batch_id != batch["batch_id"]:
            raise ValueError("unexpected batch")
        for item in request.intervals:
            if item.interval_id in vectors:
                raise ValueError("duplicate interval")
            vectors[item.interval_id] = (item.start_us, item.end_us, features.vector(item, request.feature_version))
    for interval in batch["intervals"]:
        item = vectors.pop(interval["interval_id"], None)
        if item and (item[:2] != (interval["start_us"], interval["end_us"]) or interval["partial"]):
            raise ValueError("feature alignment error")
        yield interval, item[2] if item else None
    if vectors:
        raise ValueError("unexpected model input")


def replay(path, *, audit=None, start_us=0, end_us=0, select=None, include_rules=False):
    """Replay the whole history in Go. Decode only requested batches in Python."""
    suffix = ".exe" if os.name == "nt" else ""
    agent = [BUILD / ("ml-nids-agent" + suffix), "-sensor-id", "dev", "-run-id", "replay",
             "-pcap", path, "-speed", "0"]
    if start_us or end_us:
        agent += ["-from-us", str(start_us), "-until-us", str(end_us)]
    analyzer = [BUILD / ("ml-nids-analyzer" + suffix), "-export-training"]
    if include_rules:
        analyzer.append("-include-rules")
    # Preserve Windows' SystemRoot, but never inherit live-capture settings.
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    count = 0
    with TemporaryFile(dir=BUILD) as log, subprocess.Popen(
        agent, stdout=subprocess.PIPE, stderr=log, env=env
    ) as reader:
        with subprocess.Popen(analyzer, stdin=reader.stdout, stdout=subprocess.PIPE, env=env) as export:
            reader.stdout.close()
            for line in export.stdout:
                batch = json.loads(line)
                if include_rules:
                    matches = json.loads(export.stdout.readline())
                    for interval in batch["intervals"]:
                        interval["rules"] = matches.pop(interval["interval_id"], [])
                    if matches:
                        raise ValueError("rule without matching interval")
                reply = export.stdout.readline()
                if not reply:
                    raise ValueError("missing feature batch")
                count += len(batch["intervals"])
                if select is not None and not any(select(i) for i in batch["intervals"]):
                    continue
                for pair in aligned(batch, reply):
                    if select is None or select(pair[0]):
                        yield pair
            if export.wait():
                raise ValueError(f"feature export failed: {path.name}")
        status = reader.wait()
        log.seek(0)
        if status:
            raise ValueError(f"agent failed: {log.read(2048).decode(errors='replace')}")
        stats = json.load(log)
    if stats["interrupted"] or count != stats["intervals"]:
        raise ValueError(f"incomplete agent replay: {path.name}")
    if audit is not None:
        audit.update(stats)
    elif any(stats[k] for k in ("overflow", "late", "malformed", "fragments")):
        raise ValueError(f"incomplete agent replay: {path.name}")


def collect(row, source, capture, table, x, y, nonzero):
    start, end = (datetime.fromisoformat(row[key]) for key in ("start", "end"))
    left, right = (int(t.timestamp() * 1_000_000) for t in (start, end))
    lookup = reference(table, start, end)
    counts = Counter()
    for i, vector in replay(capture):
        if i["start_us"] < left - 8_000_000 or i["end_us"] > right or i["end_us"] - i["start_us"] != 100_000:
            raise ValueError("unexpected observation window")
        if i["end_us"] <= left:
            counts["history"] += 1
            continue
        if vector is None:
            counts["partial" if i["partial"] else "warming"] += 1
            continue
        status = match(i, row, source["label"], lookup)
        counts[status] += 1
        if status == "selected":
            x.writerow(vector)
            y.writerow([row["label"], row["episode"], i["interval_id"]])
            nonzero.update(name for name, v in zip(features.NAMES, vector, strict=True) if v)
    if not counts["selected"]:
        raise ValueError(f"no labelled observations in {row['episode']}")
    return counts


def prepare(fetch=False):
    output = BUILD / "training"
    output.mkdir(exist_ok=True)
    totals, episodes, nonzero = {}, {}, Counter()
    with TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        with (folder / "features.csv").open("w", newline="") as fx, (folder / "labels.csv").open("w", newline="") as fy:
            x, y = csv.writer(fx, lineterminator="\n"), csv.writer(fy, lineterminator="\n")
            x.writerow(features.NAMES)
            y.writerow(["label", "episode", "interval_id"])
            for row, expanded, revision, source in sources():
                capture = captures.sample(expanded, revision, fetch)
                table = labels_file(source, revision, fetch)
                counts = collect(row, source, capture, table, x, y, nonzero)
                episodes[row["episode"]] = counts
                group = totals.setdefault(row["label"], {"episodes": 0, "rows": 0})
                group["episodes"] += 1
                group["rows"] += counts["selected"]
        files = ["features.csv", "labels.csv"]
        report = {"feature_version": features.VERSION, "split": "dev", "window_ms": 100,
                  "rows": sum(c["rows"] for c in totals.values()), "classes": totals, "episodes": episodes,
                  "fields": [dict(f, nonzero=nonzero[f["name"]]) for f in features.schema()],
                  "sha256": {file: hashlib.sha256((folder / file).read_bytes()).hexdigest() for file in files}}
        (folder / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        for file in [*files, "report.json"]:
            (folder / file).replace(output / file)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Download missing verified training inputs")
    report = prepare(parser.parse_args().fetch)
    print(f"{report['rows']} examples in {BUILD / 'training'}")

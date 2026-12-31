"""Reproducible, bounded samples from independently labelled training episodes."""
import hashlib
import json
import random
import shutil
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np

from ml import features
from ml.training import download, external, prepare
from scripts import captures

MANIFEST = download.MANIFEST.with_name("expanded-sources.json")
CACHE = captures.ROOT / "data" / "expanded"
LIMIT = 25_000
HISTORY = 8_000_000
MQTT = "gazi-mqtt-2026"
MQTT_EVENTS = {"brute_force": "password-guess", "dos": "publish-flood"}


def cache_folder():
    digest = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    return prepare.BUILD / "expanded" / f"v{features.VERSION}-{LIMIT}-{digest[:12]}"


def cached(folder, source):
    return all((folder / (row["id"] + ".npz")).is_file() for row in source["episodes"])


def bounds(row):
    return tuple(int(datetime.fromisoformat(row[k]).timestamp() * 1_000_000) for k in ("start", "end"))


def plan():
    spec = json.loads(MANIFEST.read_text())
    # One labelled group per event type, with separate sampling and checkpoints.
    # Keep the original file manifest and IDs so existing password samples remain valid.
    mqtt = spec["training"][MQTT]["episodes"]
    if sorted(r["network"] for r in mqtt) != ["general", "thoracic"] or any(r["label"] != "brute_force" for r in mqtt):
        raise ValueError("unexpected MQTT training networks or labels")
    mqtt += [dict(r, id=r["id"] + "-flood", label="dos") for r in mqtt]
    checks = download.sources()
    checks["agentic-pcap"]["files"].update(spec["extra_agentic_checks"])
    reserved = json.loads(captures.MANIFEST.read_text())["episodes"]
    total = 0
    names = set()
    for name, source in spec["training"].items():
        files = source["files"]
        held = checks.get(name, {}).get("files", {})
        if files.keys() & held.keys():
            raise ValueError(f"{name}: external capture in training")
        size = sum(f["bytes"] for f in files.values())
        total += size + sum(f["bytes"] for f in held.values())
        print(f"{name}: {size:,} bytes for training, {len(source['episodes'])} labelled groups")
        for row in source["episodes"]:
            if row["id"] in names:
                raise ValueError("duplicate training episode")
            names.add(row["id"])
            if name == "cic-ids-2017":
                left, right = bounds(row)
                for other in reserved:
                    if other["split"] != "dev" and other["file"] == Path(row["pcap"]).name:
                        a, b = bounds(other)
                        if left - HISTORY < b and right > a - HISTORY:
                            raise ValueError(f"reserved episode: {other['episode']}")
    if total != spec["download_bytes"]:
        raise ValueError("unexpected download budget")
    print(f"Total with external checks: {total:,} bytes", flush=True)
    return spec


def check_space(spec):
    """Count only missing bytes. Cached ZIP entries are already decompressed."""
    checks = download.sources()
    checks["agentic-pcap"]["files"].update(spec["extra_agentic_checks"])
    missing = 0
    folder = cache_folder()
    for root, sources in ((CACHE, spec["training"]), (download.CACHE, checks)):
        for name, source in sources.items():
            if root == CACHE and cached(folder, source):
                continue
            for key, file in source["files"].items():
                path = root / name / file.get("member", key)
                if path.exists():
                    continue
                missing += file.get("uncompressed", file["bytes"])
                part = path.with_name(path.name + ".part")
                if "member" not in file and part.exists():
                    missing -= min(part.stat().st_size, file["bytes"])
    free = shutil.disk_usage(captures.ROOT).free
    if free < missing:
        raise OSError(f"Need {missing:,} more bytes for the data, only {free:,} free. "
                      "Allow extra space for temporary files.")


def cse_match(i, row):
    return (i["protocol"] == "TCP" and i["src_ip"] in row["sources"] and i["dst_ip"] in row["targets"]
            and i["dst_port"] == row.get("dst_port", i["dst_port"]) and i["src_port"] != 68)


def collect(name, paths, row, tmp):
    """Select labels before sampling. The analyzer always sees the full context."""
    left = right = 0
    info = {}
    select = None
    if name == MQTT:
        if row["network"] not in ("general", "thoracic") or row["label"] not in MQTT_EVENTS:
            raise ValueError("invalid MQTT training group")
        event = MQTT_EVENTS[row["label"]]
        path, mqtt, info = external.mqtt_capture(paths, tmp, row["network"])
        info.update(network=row["network"], event=event)

        def select(i):
            return mqtt(i) == event
    else:
        path = paths[row["pcap"]]
    if "start" in row:
        left, right = bounds(row)
    if name == "cic-ids-2017":
        lookup = prepare.reference(paths[row["table"]], datetime.fromisoformat(row["start"]),
                                   datetime.fromisoformat(row["end"]))
    elif name == "CIC-IoT-2023":
        if path.parent.name != "Benign_Final" or row["label"] != "benign":
            raise ValueError("expected a benign CICIoT capture")
    elif name == "agentic-pcap":
        one = {"metadata/captures.csv": paths["metadata/captures.csv"], row["pcap"]: path}
        labels = list(external.agentic_labels(one, "generated_high_background"))
        if row["label"] != "benign" or labels != [(path, "Benign")]:
            raise ValueError("expected a benign Agentic capture")
    elif name not in (MQTT, "CICIDS2018"):
        raise ValueError(f"unsupported source: {name}")

    sample = np.empty((LIMIT, len(features.NAMES)))
    rng = random.Random("42:" + row["id"])
    counts = Counter()
    senders = set()
    stats = {}
    stream = prepare.replay(path, audit=stats, start_us=max(0, left - HISTORY), end_us=right, select=select)
    for n, (i, vector) in enumerate(stream, 1):
        if n % 250_000 == 0:
            print(f"{row['id']}: {n:,} intervals, {counts['selected']:,} matched", flush=True)
        if i["start_us"] < left or (right and i["end_us"] > right):
            counts["history"] += 1
            continue
        if vector is None:
            counts["partial" if i["partial"] else "warming"] += 1
            continue
        status = "selected"
        if name == "cic-ids-2017":
            status = prepare.match(i, row, row["expected"], lookup)
        elif name == "CICIDS2018":
            if cse_match(i, row):
                senders.add(i["src_ip"])
            else:
                status = "outside"
        counts[status] += 1
        if status != "selected":
            continue
        seen = counts["selected"]
        slot = seen - 1 if seen <= LIMIT else rng.randrange(seen)
        if slot < LIMIT:
            sample[slot] = vector
    if name == MQTT:
        counts["outside"] = stats["intervals"] - sum(counts.values())
        if not counts["selected"]:
            raise ValueError(f"no usable {event} windows in {row['network']}")
    if name == "CICIDS2018" and row["label"] == "ddos" and len(senders) < 2:
        raise ValueError("missing distributed sources for CSE DDoS")
    x = sample[:counts["selected"]].copy()
    return x, dict(agent=stats, counts=counts, rows=len(x), label=row["label"], source=name, **info)


def checkpoint(folder, name, paths, row):
    path = folder / (row["id"] + ".npz")
    if path.exists():
        with np.load(path, allow_pickle=False) as data:
            x, report = data["x"], json.loads(str(data["report"]))
        if (x.shape != (report["rows"], len(features.NAMES)) or report["label"] != row["label"]
                or report["source"] != name or x.dtype != np.float64 or len(x) > LIMIT
                or report["sha256"] != hashlib.sha256(x).hexdigest()):
            raise ValueError(f"invalid checkpoint: {path}")
        # Only the original password checkpoints predate the network/event fields.
        if name == MQTT and (row["label"] == "dos" or "event" in report):
            if (not len(x) or report.get("network") != row["network"]
                    or report.get("event") != MQTT_EVENTS[row["label"]]):
                raise ValueError(f"invalid MQTT checkpoint: {path}")
        return x, report
    with TemporaryDirectory(dir=folder) as temp:
        tmp = Path(temp)
        x, report = collect(name, paths, row, tmp)
        report["sha256"] = hashlib.sha256(x).hexdigest()
        np.savez(tmp / path.name, x=x, report=json.dumps(report))
        (tmp / path.name).replace(path)
    return x, report


def jobs(folder, spec, fetch):
    # Only the parent downloads and verifies shared input files.
    for name, source in spec["training"].items():
        paths = {} if cached(folder, source) else download.inputs(name, source, fetch, CACHE)
        if paths and name == "agentic-pcap":
            metadata = download.sources()[name]
            key = "metadata/captures.csv"
            paths.update(download.inputs(name, dict(metadata, files={key: metadata["files"][key]}), fetch))
        for row in source["episodes"]:
            yield folder, name, paths, row


def episode(job):
    folder, name, paths, row = job
    print(f"Preparing {name} / {row['id']}", flush=True)
    x, report = checkpoint(folder, name, paths, row)
    print(f"{row['id']}: {len(x):,} sampled from {report['counts'].get('selected', 0):,} matched", flush=True)
    return name, row["id"], x, report


def init_worker():
    import duckdb

    # Each worker already runs an agent and analyzer alongside Python.
    duckdb.execute("SET threads = 1")


def samples(tasks, workers):
    if workers == 1:
        yield from map(episode, tasks)
        return
    # Use Windows' start method everywhere. map returns results in manifest order.
    with ProcessPoolExecutor(workers, mp_context=get_context("spawn"), initializer=init_worker) as pool:
        yield from pool.map(episode, tasks)


def training(spec, classes, fetch, workers=1):
    digest = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    folder = cache_folder()
    folder.mkdir(parents=True, exist_ok=True)
    print(f"Preparing up to {workers} episodes at once", flush=True)
    rows, labels, episodes = [], [], {}
    used = Counter()
    for name, key, x, report in samples(jobs(folder, spec, fetch), workers):
        episodes[key] = report
        used[name] += len(x)
        rows.append(x)
        labels.append(np.full(len(x), classes.index(report["label"]), dtype=np.int32))
    for name in spec["training"]:
        if not used[name]:
            raise ValueError(f"no usable training examples from {name}")
    x, y = np.concatenate(rows), np.concatenate(labels)
    if (len(x) <= 10_359 or set(y) != set(range(len(classes))) or not np.isfinite(x).all() or (x < 0).any()):
        raise ValueError("incomplete or invalid expanded training matrix")
    return x, y, dict(source="expanded", split="dev", workers=workers, episodes=episodes, rows=len(y),
                      mqtt_events=MQTT_EVENTS,
                      classes=dict(zip(classes, np.bincount(y).tolist())), manifest_sha256=digest,
                      sampling=dict(method="reservoir", seed="42:<episode>", limit=LIMIT),
                      sha256=dict(features=hashlib.sha256(x).hexdigest(), labels=hashlib.sha256(y).hexdigest()))

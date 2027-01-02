"""Paired offline replay of the coursework and released detectors. No live capture."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
import io
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from ml import features
from ml.service import detector
from ml.training import acceptance, comparison_data, comparison_metrics, cross_network
from scripts.benchmark_rules import BASE

CLOCK = "aa777261e91ee251e04c710c0400d1308927d868"
BUILD = acceptance.BUILD
DISK_RESERVE = 8_000_000_000


def controls():
    specs = json.loads(Path(comparison_data.__file__).with_name("comparison.json").read_text())
    selected = [(name, manifest, row) for split, manifest, name, row in comparison_data.selection()
                if split == "test"]
    actual = [(name, row["sha256"], row["label"]) for name, _, row in selected]
    expected = [(s["name"], s["source_sha256"], s["label"]) for s in specs if s["split"] == "test"]
    if len(actual) != 23 or actual != expected:
        raise ValueError("unexpected control files")
    return selected


def export_mvp(folder):
    for revision, name in [(BASE, "agent/sniffer.py"), (BASE, "analyzer/rules.py"), (CLOCK, "scripts/baseline.py")]:
        target = folder / name
        target.parent.mkdir()
        (target.parent / "__init__.py").touch()
        target.write_bytes(subprocess.check_output(["git", "show", f"{revision}:{name}"]))


def interval(flow):
    # MVP alerts use the last packet time. Require the entire flow for attack attribution.
    start = round(flow["first_seen"] * 1_000_000)
    end = round(flow["last_seen"] * 1_000_000)
    return dict(start_us=min(start, end), end_us=max(start, end) + 1,
                src_ip=flow["src_ip"], dst_ip=flow["dst_ip"], protocol=flow["protocol"],
                dst_port=flow.get("dst_port"), stats={"syn_count": flow["syn_count"]})


def coursework(item, cache, source):
    if str(source) not in sys.path:
        sys.path.insert(0, str(source))
    from agent import sniffer
    from scapy.utils import PcapReader
    baseline = runpy.run_path(str(source / "scripts/baseline.py"))
    engine = baseline["RuleEngine"]()
    cross_network.CACHE = cache
    name, manifest, row = item
    print(name, "MVP start", flush=True)
    stats, counts, rules, scans = Counter(), Counter(), Counter(), Counter()
    stream = io.BytesIO()
    with TemporaryDirectory() as tmp:
        path, select, events, slots, audit = cross_network.record(name, Path(tmp), False, manifest)

        def packets():
            with PcapReader(str(path)) as reader:
                for frame in reader:
                    stats["frames"] += 1
                    packet = sniffer._packet_to_dict(frame)
                    if packet:
                        stats["ipv4"] += 1
                        if not events:
                            select(dict(start_us=round(packet["timestamp"] * 1_000_000)))
                        yield packet

        for j, flow in enumerate(baseline["summaries"](packets(), row["first_us"] / 1_000_000)):
            i = interval(flow)
            ts = round(flow["timestamp"] * 1_000_000)
            label = select(i if events else dict(start_us=ts)) or "outside"
            counts[label] += 1
            hits = [alert["rule"] for alert in engine.process_packet(flow)]
            if hits:
                rules.update(hits)
                if "port_scan" in hits:
                    origin = f'{flow["protocol"]}/{flow["src_port"]}'
                    scans[f'{label} {origin} syn={bool(flow["syn_count"])}'] += 1
                i.pop("stats")
                i.update(interval_id=str(j), first_seen_us=ts, start_us=ts // 1_000_000 * 1_000_000)
                data = dict(batch=str(j), flow=i, label=label, rules=hits, eligible=True)
                stream.write(json.dumps(data).encode() + b"\n")
    grouped = acceptance.group(stream.getvalue())
    print(name, stats["frames"], "MVP frames", sum(counts.values()), "flows", dict(rules), flush=True)
    return dict(grouped, events=events, background_utc_5s=sorted(slots), labelled_counts=counts,
                eligible={}, agent=stats, raw_rules=rules, scan_sources=scans, annotations=audit)


def run_python(cache, jobs):
    with TemporaryDirectory() as tmp:
        source = Path(tmp)
        export_mvp(source)
        rows = controls()
        with ProcessPoolExecutor(jobs) as pool:
            result = pool.map(partial(coursework, cache=cache, source=source), rows)
            return {name: record for (name, _, _), record in zip(rows, result, strict=True)}


def run_go(cache, weights):
    cross_network.CACHE = cache
    model = detector.load(weights)
    if model.boost is None or model.forest is None or acceptance.REFINED["classes"] != detector.RELEASE["classes"]:
        raise ValueError("unexpected models or classes")
    records = {}
    for name, manifest, _ in controls():
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            variants = {folder: (model, len(features.NAMES), detector.RELEASE["thresholds"])}
            acceptance.extract_many(variants, name, folder, record=partial(cross_network.record, manifest=manifest),
                                    confirmation=True)
            records[name] = acceptance.grouped_record(folder, name)
    return records


def paired(python, go):
    rows = controls()
    if set(python) != set(go) or set(go) != {name for name, _, _ in rows}:
        raise ValueError("unpaired files")
    for name, _, row in rows:
        a, b = python[name], go[name]
        if (a["annotations"]["sha256"] != row["sha256"] or b["annotations"] != a["annotations"]
                or a["agent"]["frames"] != b["agent"]["frames"] or a["events"] != b["events"]
                or a["background_utc_5s"] != b["background_utc_5s"]):
            raise ValueError(f"{name}: different input, labels or active time")
    mvp, release = (comparison_metrics.summarize({name: records[name] for name, _, _ in rows})
                    for records in (python, go))
    modes = {"python": mvp["modes"]["R"], "go": release["modes"]["R"], "go_ml": release["modes"]["RIL"]}
    events = [dict(record=a["record"], label=a["label"], python=a["predictions"]["R"],
                   go=b["predictions"]["R"], go_ml=b["predictions"]["RIL"])
              for a, b in zip(mvp["events"], release["events"], strict=True)]
    return dict(frames=sum(r["agent"]["frames"] for r in go.values()), seconds=release["seconds"],
                events=events, modes=modes)


def check_space(cache, missing):
    # Allow room for all raw IP wrappers, one archive and the largest signal export.
    reserve = 0 if cache.is_relative_to("/dev/shm") else DISK_RESERVE
    if (shutil.disk_usage(cache).free < reserve + missing + 2**30
            or shutil.disk_usage(BUILD).free < DISK_RESERVE + 2**20):
        raise OSError("insufficient free space for replay and disk reserve")
    return reserve


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=cross_network.CACHE)
    parser.add_argument("--fetch", action="store_true", help="download missing PCAPs to temporary storage")
    parser.add_argument("--jobs", type=int, default=2, help="parallel coursework replays")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        cache = Path(tmp)
        rows = controls()
        missing = sum(row["bytes"] for name, _, row in rows if not (args.cache / name).exists())
        reserve = check_space(cache, missing)
        for name, _, row in rows:
            path = args.cache / name
            if path.exists():
                (cache / name).symlink_to(path.resolve())
            cross_network.capture(name, row, args.fetch, cache, reserve=reserve)
        python = run_python(cache, args.jobs)
        go = run_go(cache, BUILD / "models-early.zip")
        result = paired(python, go)
    out = BUILD / "coursework-23"
    out.mkdir(exist_ok=True)
    for name, data in [("python", python), ("go", go), ("summary", result)]:
        (out / f"{name}.json").write_text(json.dumps(data, sort_keys=True, allow_nan=False))
    for mode, totals in result["modes"].items():
        print(mode, totals["detected"], "detected,", totals["correct"], "correct,",
              totals["false_cards"], "false cards, macro-F1", totals["macro_f1"])


if __name__ == "__main__":
    main()

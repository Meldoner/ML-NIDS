"""Measure the Python MVP and Go windows on the same prepared summaries (Linux)."""

import argparse
from collections import Counter
from datetime import datetime
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

from scripts import captures

BUILD = captures.ROOT / "build"
GO = BUILD / "rules.test"
BASE = "924fe51183fbd4c2e8941c52be8bf53f4e36d2f2"


def exports(folder):
    samples = {}
    for name, (_, _, original) in captures.development().items():
        rows = json.loads((folder / f"{name}.json").read_text())["packets"]
        if captures.digest(rows) != original["flows_sha256"]:
            raise ValueError(f"{name}: unexpected MVP input")
        # windows.observe expects nondecreasing event times. Preserve ties.
        samples[name] = sorted(rows, key=lambda row: row["timestamp"])
    return samples


def controls():
    def row(src, proto, dst=1, port=None, flags="", packets=1, payload=0):
        return dict(timestamp=10, protocol=proto, src_ip=f"192.0.2.{src}",
                    dst_ip=f"198.51.100.{dst}", dst_port=port, src_port=port,
                    tcp_flags=flags, packet_count=packets, payload_size=payload,
                    syn_count=packets if flags == "S" else 0, ack_count=0)

    return [
        *(row(1, "UDP", dst=i, port=53) for i in range(1, 32)),
        *(row(2, "UDP", port=i) for i in range(1, 22)),
        row(3, "TCP", port=80, flags="S", packets=51),
        row(4, "UDP", port=53, packets=201), row(5, "ICMP", packets=101, payload=1001),
        row(6, "TCP", port=443, flags="F"),
    ]


def python_worker(path):
    baseline = json.loads(captures.MANIFEST.with_name("python-baseline.json").read_text())
    if hashlib.sha256(path.read_bytes()).hexdigest() != baseline["code_sha256"]["analyzer/rules.py"]:
        raise ValueError("Unexpected MVP rules")
    engine = runpy.run_path(str(path))["RuleEngine"]
    samples = json.load(sys.stdin)
    hits = []
    for n, rows in enumerate(samples):
        rules = engine()
        for j, row in enumerate(rows):
            for alert in rules.process_packet(row):
                hits.append([n, j, alert["rule"], alert["severity"]])
    del rules
    gc.collect()
    cpu = time.process_time_ns()
    started = time.perf_counter_ns()
    count = 0
    for rows in samples:
        rules = engine()
        for row in rows:
            count += len(rules.process_packet(row))
    elapsed = time.perf_counter_ns() - started
    cpu = time.process_time_ns() - cpu
    if count != len(hits):
        raise ValueError("Inconsistent alert count")
    peak = int(Path("/proc/self/status").read_text().split("VmHWM:")[1].split()[0])
    print(json.dumps(dict(version=platform.python_version(), wall_ns=elapsed, cpu_ns=cpu,
                          peak_rss_kib=peak, hits=hits)))


def compare(left, right):
    python, go = (Counter(map(tuple, values)) for values in (left, right))
    return {"only_python": list((python - go).elements()), "only_go": list((go - python).elements())}


def run(samples, commands, repeats):
    data = json.dumps(list(samples.values()), allow_nan=False).encode()
    count = sum(map(len, samples.values()))
    runs = []
    hits = {}
    for i in range(repeats):
        run = {}
        for name in (list(commands) if i % 2 == 0 else reversed(commands)):
            raw = subprocess.check_output(commands[name], input=data, timeout=180)
            result = json.loads(raw.splitlines()[0])  # the Go test appends PASS
            alerts = sorted(result.pop("hits"))
            if hits.setdefault(name, alerts) != alerts:
                raise ValueError(f"{name}: inconsistent verdicts in repeat {i + 1}")
            result["summaries_per_s"] = round(count * 1e9 / result["wall_ns"])
            run[name] = result
        runs.append(run)
    return {
        "order": list(samples), "summaries": {k: len(v) for k, v in samples.items()},
        "input_sha256": captures.digest(samples), "hits": hits,
        **compare(hits["python"], hits["go"]), "runs": runs,
        "median_per_s": {k: statistics.median(r[k]["summaries_per_s"] for r in runs) for k in commands},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, default=captures.CACHE)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--output", type=Path, default=BUILD / "acceptance/rules-refined.json")
    parser.add_argument("--python-worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.python_worker:
        return python_worker(args.python_worker)
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    samples = exports(args.exports)
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    limit = 2 * 1024**3
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    os.environ.update(GOMAXPROCS="1", PYTHONHASHSEED="0")
    report = {
        "date": datetime.now().astimezone().isoformat(), "kernel": platform.release(),
        "cpu": next(line.split(":")[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")),
        "memory": Path("/proc/meminfo").read_text().splitlines()[0],
        "logical_cpu": cpu, "address_space_bytes": limit, "python_commit": BASE,
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "go_sha256": hashlib.sha256(GO.read_bytes()).hexdigest(),
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "rules.py"
        path.write_bytes(subprocess.check_output(["git", "show", f"{BASE}:analyzer/rules.py"]))
        commands = {"python": [sys.executable, "-m", "scripts.benchmark_rules", "--python-worker", path],
                    "go": [GO, "-test.run=^TestCompareMVP$", "-compare-mvp"]}
        check = report["controls"] = run({"controls": controls()}, commands, 1)
        if len({h[2] for h in check["hits"]["python"]}) != 9 or check["only_python"] or check["only_go"]:
            raise ValueError(f"Nine-rule control failed: {check}")
        result = report["development"] = run(samples, commands, args.repeats)
    target = args.output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n")
    print(target, result["median_per_s"])
    expected = [(1, 265, "port_scan", "medium"), (2, 65, "port_scan", "medium"),
                (2, 273, "horizontal_scan", "medium"), (2, 705, "multi_target_scan", "medium"),
                (4, 93, "port_scan", "medium"), (4, 390, "port_scan", "medium")]
    if result["only_python"] != expected or result["only_go"]:
        raise SystemExit("Unexpected verdict changes, see report")


if __name__ == "__main__":
    main()

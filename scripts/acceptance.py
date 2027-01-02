"""Measure visible rule and ML signals in a local replay, never on a live interface."""

import argparse
from collections import defaultdict
from datetime import datetime, timedelta
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import secrets
import struct
import subprocess
import tempfile
import time

import requests

from scripts import captures

BUILD = captures.ROOT / "build"
AGENT = BUILD / "ml-nids-agent"
ANALYZER = BUILD / "ml-nids-analyzer"
WEIGHTS = BUILD / "models-early.zip"
DEADLINES = {"rule": 1_000_000, "ml_new": 2_000_000, "ml_update": 2_000_000}


def metrics(base, token):
    r = requests.get(base + "/metrics", headers={"Authorization": "Bearer " + token}, timeout=3)
    r.raise_for_status()
    return {name.removeprefix("ml_nids_"): float(value)
            for line in r.text.splitlines() if line.startswith("ml_nids_") and "{" not in line
            for name, value in [line.split()]}


def threshold(path, rule, i, syn_times=None):
    # A TCP scan counts attempts. ACK-only packets may precede the SYN.
    s = i["stats"]
    scan = rule in ("port_scan", "horizontal_scan", "multi_target_scan")
    if s["packet_count"] == 1 or (scan and i["protocol"] == "UDP"):
        return i["first_seen_us"]
    if ((scan and s["syn_count"] and not any(s[k] for k in ("fin_only_count", "null_flag_count", "xmas_flag_count")))
            or (rule in ("syn_flood", "syn_ack_imbalance") and s["syn_count"] == 1 and not s["ack_count"])):
        from scapy.all import Ether, IP, TCP, RawPcapNgReader

        # Identical PCAPNG cycles use a fixed 15-second time translation.
        offset = 0
        if syn_times is not None:
            base, memo = syn_times
            offset = (i["first_seen_us"] - base) // 15_000_000 * 15_000_000
            key = (i["first_seen_us"] - offset, i["src_ip"], i["dst_ip"], i["src_port"], i["dst_port"])
            if key in memo:
                return memo[key] + offset
        with RawPcapNgReader(str(path)) as reader:
            for raw, meta in reader:
                at = ((meta.tshigh << 32) + meta.tslow) * 1_000_000 // meta.tsresol
                if i["first_seen_us"] <= at <= i["last_seen_us"]:
                    p = Ether(raw)
                    if (IP in p and TCP in p and p[TCP].flags.S and not p[TCP].flags.A
                            and (p[IP].src, p[IP].dst, p[TCP].sport, p[TCP].dport)
                            == (i["src_ip"], i["dst_ip"], i["src_port"], i["dst_port"])):
                        if syn_times is not None:
                            memo[key] = at - offset
                        return at
    raise ValueError(f"{rule}: ambiguous threshold packet in {i['interval_id']}")


def expected_signals(path, episodes, intervals, series_start=None):
    """First rule and first visible positive ML indication per public card."""
    expected = {}
    syn_times = (series_start, {}) if series_start is not None else None
    for e in episodes:
        card = e["episode_id"]
        if e["rule"] and "rule/" + card not in expected:
            i = intervals[e["interval_ids"][0]]
            expected["rule/" + card] = threshold(path, e["rule"], i, syn_times)
        positive = [intervals[a["interval_id"]]["end_us"]
                    for a in e.get("assessments", {}).values() if a["triggered"]]
        if positive and "ml_new/" + card not in expected and "ml_update/" + card not in expected:
            kind = "ml_update" if e["rule"] else "ml_new"
            expected[kind + "/" + card] = min(positive)
    return expected


def agent(path, speed):
    return [AGENT, "-sensor-id", "dev", "-run-id", path.stem, "-pcap", path, "-speed", str(speed)]


def series(source, row, cycles, directory):
    """Repeat one verified PCAPNG using integral 5 s slots, without resetting detectors."""
    if cycles == 1:
        return source, row
    if row["episode"] != "training-fri-scan" or not 2 <= cycles <= 100:
        raise ValueError("use 2..100 cycles of training-fri-scan")
    path = directory / "series.pcapng"
    data = bytearray(source.read_bytes())
    # This pinned file has one little-endian interface with microsecond resolution.
    offsets = []
    pos = captures.HEADER
    while pos < len(data):
        kind, length, interface, high, low = struct.unpack_from("<5I", data, pos)
        if kind != 6 or interface or length < 32 or pos + length > len(data):
            raise ValueError("unexpected PCAPNG block")
        offsets.append((pos+12, (high << 32) + low))
        pos += length
    with path.open("xb") as out:
        out.write(data[:captures.HEADER])
        for cycle in range(cycles):
            for pos, original in offsets:
                at = original + cycle * 15_000_000
                struct.pack_into("<II", data, pos, at >> 32, at & 0xffffffff)
            out.write(memoryview(data)[captures.HEADER:])
    end = datetime.fromisoformat(row["start"]) + timedelta(seconds=cycles * 15)
    return path, dict(row, cycles=cycles, end=end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      series_sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def reference(path, address, series_start=None):
    """Use the same binaries without a replay clock. Drain every ML batch before the next."""
    from scripts.verify_dashboard import server
    intervals = {}
    eligible = 0
    key, token = secrets.token_hex(24), secrets.token_hex(24)
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as batches:
        raw = subprocess.run(agent(path, 0), env={}, stdout=batches, stderr=subprocess.PIPE, check=True, timeout=180)
        stats = json.loads(raw.stderr)
        if stats["interrupted"] or any(stats[k] for k in ("overflow", "malformed", "fragments", "late")):
            raise ValueError(f"Lossy reference: {stats}")
        batches.seek(0)
        with server("", key, stdout=log, ML_GRPC_ADDR=address, METRICS_TOKEN=token) as base, subprocess.Popen(
            [ANALYZER, "-export-training"], stdin=batches, stdout=subprocess.PIPE, env={}
        ) as export, requests.Session() as client:
            for batch in export.stdout:
                inputs = json.loads(export.stdout.readline())
                for i in json.loads(batch)["intervals"]:
                    i["stats"] = {k: i["stats"][k] for k in (
                        "packet_count", "syn_count", "ack_count", "fin_only_count", "null_flag_count", "xmas_flag_count")}
                    intervals[i["interval_id"]] = i
                response = client.post(base + "/api/v2/traffic", data=batch, timeout=5,
                                       headers={"X-API-Key": key, "Content-Type": "application/json"})
                response.raise_for_status()
                if inputs:
                    eligible += len(inputs["intervals"])
                    until = time.monotonic() + 10
                    while metrics(base, token)["ml_scored_intervals_total"] != eligible:
                        if time.monotonic() > until:
                            raise TimeoutError(f"reference batch {inputs['batch_id']}")
                        time.sleep(.005)
            counters = metrics(base, token)
            if (export.wait() or len(intervals) != stats["intervals"] or counters["intervals_total"] != len(intervals)
                    or counters["batches_total"] != stats["batches"] or counters["write_failures_total"]):
                raise ValueError(f"Incomplete reference: {counters}")
        log.seek(0)
        expected = expected_signals(path, map(json.loads, log), intervals, series_start)
    return dict(agent=stats, metrics=counters, expected=expected), intervals


def percentiles(values):
    ordered = sorted(values)
    return {f"p{q}": ordered[math.ceil(q * len(ordered) / 100) - 1] if ordered else None
            for q in (50, 95, 99)}


def summarize(rows):
    summary = {}
    for kind in (*DEADLINES, "ml"):
        items = [r for r in rows if r["key"].startswith("ml_" if kind == "ml" else kind + "/")]
        values = [r["latency_us"] for r in items if r["latency_us"] is not None]
        good = sum(r["on_time"] for r in items)
        summary[kind] = dict(expected=len(items), missing=len(items) - len(values), on_time=good,
                             pass_95=100 * good >= 95 * len(items) if items else None, **percentiles(values))
    return summary


def deadlines(expected, frames, windows, painted):
    rows = []
    for key, at in expected.items():
        kind = key.split("/")[0]
        start = (frames if kind == "rule" else windows).get(at)
        delay = painted[key] - start if key in painted and start is not None else None
        if delay is not None and delay < 0:
            raise ValueError(f"Clock or event mismatch: {key}")
        rows.append(dict(key=key, start_us=start, latency_us=delay,
                         on_time=delay is not None and delay <= DEADLINES[kind]))
    return dict(summary=summarize(rows), events=rows, unexpected=sorted(painted.keys() - expected.keys()))


def trace(lines, intervals, speed, start, end):
    frames, windows = {}, {}
    bins = defaultdict(lambda: [0, 0, set()])
    lag = []
    periods = defaultdict(list)
    for line in lines:
        tag, at, now, *size = line.split()
        at, now = int(at), int(now)
        if tag == "window":
            windows[at] = now
            continue
        if tag != "frame" or not start <= at < end:
            raise ValueError(f"Bad frame trace: {line}")
        if not lag:
            first, origin = at, now
        frames.setdefault(at, now)
        lag.append(round(now - origin - (at - first) / speed))
        periods[(at - start) // 15_000_000].append(lag[-1])
        b = bins[at // 1_000_000]
        b[0] += 1
        b[1] += int(size[0])
    for i in intervals.values():
        bins[i["first_seen_us"] // 1_000_000][2].add(tuple(i.get(k) for k in (
            "src_ip", "dst_ip", "protocol", "src_port", "dst_port")))
    duration = (end - start) / 1e6
    rates = {}
    for key, values in (("frames", [b[0] for b in bins.values()]), ("bytes", [b[1] for b in bins.values()]),
                        ("active_flows", [len(b[2]) for b in bins.values()])):
        rates[key] = dict(mean=sum(values) / duration, peak=max(values))
    elapsed = (max(frames.values()) - origin) / 1e6
    return frames, windows, dict(count=len(lag), duration_s=duration, per_source_second=rates,
                                 arrival_span_s=elapsed, frames_per_wall_s=len(lag)/elapsed if elapsed else None,
                                 lag_us=dict(**percentiles(lag), maximum=max(lag), last=lag[-1]),
                                 per_15s_lag_us=[dict(**percentiles(v), last=v[-1]) for v in periods.values()])


# Confirm the same visible label on two animation frames. The timestamp is
# a conservative proxy for painting, independent of the SSE delivery time.
OBSERVE = """() => {
    window.painted = {};
    window.ticks = {count:0, max_gap_ms:0};
    let last = performance.now();
    let previous = new Set();
    function frame() {
        const tick = performance.now();
        window.ticks.count++;
        window.ticks.max_gap_ms = Math.max(window.ticks.max_gap_ms, tick-last);
        last = tick;
        const current = new Set();
        for (const row of document.querySelectorAll(".row[data-row-id]")) {
            if (row.getBoundingClientRect().top >= window.innerHeight) break;
            const label = row.querySelector(".row-meta");
            const box = label.getBoundingClientRect();
            if (document.hidden || !box.width || !box.height ||
                !label.contains(document.elementFromPoint(box.x + 2, box.y + box.height / 2))) continue;
            const kind = label.textContent.split(" · ")[0];
            if (kind === "Правило" || kind === "Правило + ML") current.add("rule/" + row.dataset.rowId);
            if (kind === "Правило + ML") current.add("ml_update/" + row.dataset.rowId);
            if (kind === "Только ML") current.add("ml_new/" + row.dataset.rowId);
        }
        const now = Math.round((performance.timeOrigin + performance.now()) * 1000);
        for (const key of current) if (previous.has(key)) window.painted[key] ??= now;
        previous = current;
        requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
}"""


def journals(browsers, base, password):
    from playwright.sync_api import expect
    from scripts.verify_dashboard import login

    viewport = {"width": 1440, "height": 3200}
    rules = browsers[0].new_context(viewport=viewport).new_page()
    login(rules, base, password)
    if len(browsers) == 1:
        ml = rules.context.new_page()
    else:
        ml = browsers[1].new_context(viewport=viewport, storage_state=rules.context.storage_state()).new_page()
    ml.goto(base)
    ml.locator("nav").get_by_role("button", name="Аномалии ML", exact=True).click()
    expect(ml.get_by_role("status")).to_have_text("Подключено")
    for page in (rules, ml):
        page.wait_for_function("!document.hidden && document.querySelector('.rows .empty')")
        page.evaluate(OBSERVE)
    return rules, ml


def read_usage(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return ((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
            int(fields[21]) * os.sysconf("SC_PAGE_SIZE") // 1024)


def replay(path, speed, key, base, analyzer):
    # Sample the three local processing components. Chrome and the disposable
    # PostgreSQL container have separate process trees outside this measurement.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        args = agent(path, speed) + ["-post", "-trace-replay"]
        env = {"BACKEND_API_KEY": key, "BACKEND_URL": base + "/api/v2/traffic"}
        pids = {"analyzer": analyzer.pid, "ml_and_runner": os.getpid()}
        before = {name: read_usage(pid)[0] for name, pid in pids.items()}
        before["agent"] = 0
        resources = {}
        started = time.monotonic()
        with subprocess.Popen(args, env=env, stdout=output, stderr=errors) as proc:
            pids["agent"] = proc.pid
            while proc.poll() is None:
                if time.monotonic() - started > 1600:
                    proc.kill()
                    raise TimeoutError(path)
                for name, pid in pids.items():
                    cpu, rss = read_usage(pid)
                    peak = max(rss, resources.get(name, {}).get("peak_rss_kib", 0))
                    resources[name] = dict(cpu_s=round(cpu - before[name], 3), peak_rss_kib=peak)
                time.sleep(.025)
        elapsed = time.monotonic() - started
        errors.seek(0)
        if proc.returncode:
            raise RuntimeError(errors.read().decode())
        output.seek(0)
        return json.load(errors), output.read().decode().splitlines(), elapsed, resources


def trial(browsers, address, path, row, ref, intervals, speed, *, memory_db=False):
    from scripts.verify_dashboard import bootstrap, create_analyst, database, server

    admin, password, key, token = (secrets.token_hex(24) for _ in range(4))
    with database(memory=memory_db) as (url, sql, _):
        bootstrap(url, admin)
        with server(url, key, ML_GRPC_ADDR=address, METRICS_TOKEN=token, with_process=True) as (base, analyzer):
            create_analyst(base, admin, password)
            pages = journals(browsers, base, password)
            try:
                stats, lines, elapsed, resources = replay(path, speed, key, base, analyzer)
                time.sleep(3)  # includes the last ML deadline and a further second for late results
                counters = metrics(base, token)
                rules, ml = (page.evaluate("window.painted") for page in pages)
                ticks = [page.evaluate("window.ticks") for page in pages]
            finally:
                for context in {page.context for page in pages}:
                    context.close()
            postgres = sql("SHOW server_version")
            stored = int(sql("SELECT count(*) FROM episodes"))
    frames, windows, traffic = trace(lines, intervals, speed, *(
        round(captures.epoch(row[k]) * 1e6) for k in ("start", "end")))
    if traffic["count"] != stats["frames"] or len(windows) != stats["windows"]:
        raise ValueError("Incomplete trace")
    # Promotion to the rule journal preserves a prior ML indication.
    for key in ml.keys() & ref["expected"].keys():
        if key.startswith("ml_new/"):
            rules.pop(key.replace("ml_new/", "ml_update/"), None)
    timing = deadlines(ref["expected"], frames, windows, rules | ml)
    differences = {name: counters[name] - ref["metrics"][name] for name in (
        "intervals_total", "batches_total", "alerts_total", "ml_scored_intervals_total",
        "ml_lightgbm_signals_total", "ml_isolation_signals_total") if counters[name] != ref["metrics"][name]}
    return dict(speed=speed, postgres=postgres, wall_s=elapsed, resources=resources, agent=stats, ticks=ticks,
                metrics=counters, traffic=traffic, stored=stored, delta_vs_reference=differences, **timing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--speeds", nargs="+", type=int, default=[1, 5, 10, 20])
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--cycles", type=int, default=1, help="continuous 15 s cycles of training-fri-scan")
    parser.add_argument("--shared-window", action="store_true", help="diagnose background tab throttling")
    parser.add_argument("--memory-db", action="store_true", help="use tmpfs for disposable PostgreSQL data")
    parser.add_argument("--samples", nargs="+", choices=["mon-normal", "training-fri-scan"],
                        default=["mon-normal", "training-fri-scan"])
    args = parser.parse_args()
    if args.cycles != 1 and (not 2 <= args.cycles <= 100 or args.samples != ["training-fri-scan"]):
        parser.error("--cycles requires 2..100 and --samples training-fri-scan")
    if args.repeats < 1 or min(args.speeds) < 1:
        parser.error("speeds and repeats must be positive")

    from playwright.sync_api import sync_playwright
    from ml.service.__main__ import start
    from ml.service.detector import RELEASE, load
    from ml.training.prepare import sources

    samples = {"mon-normal": captures.development()["mon-normal"][:2]}
    samples.update({row["episode"]: (row, revision) for _, row, revision, _ in sources()})
    target = BUILD / "acceptance" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target.mkdir(parents=True)
    print(target, flush=True)
    metadata = dict(date=datetime.now().astimezone().isoformat(), python=platform.python_version(),
                    kernel=platform.release(), cpu=next(
                        line.split(":")[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                        if line.startswith("model name")), cpus=sorted(os.sched_getaffinity(0)),
                    memory=Path("/proc/meminfo").read_text().splitlines()[0],
                    head=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                    sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (AGENT, ANALYZER, WEIGHTS)},
                    release=RELEASE, deadlines_us=DEADLINES, memory_db=args.memory_db)
    service, port = start(load(WEIGHTS), "127.0.0.1:0")
    address = f"127.0.0.1:{port}"
    try:
        with sync_playwright() as pw, tempfile.TemporaryDirectory(dir=None if args.memory_db else target) as tmp:
            browsers = [pw.chromium.launch(channel="chrome") for _ in range(1 if args.shared_window else 2)]
            for name in args.samples:
                row, revision = samples[name]
                path = captures.sample(row, revision, fetch=False)
                path, row = series(path, row, args.cycles, Path(tmp))
                anchor = round(captures.epoch(row["start"]) * 1e6) if args.cycles > 1 else None
                ref, intervals = reference(path, address, anchor)
                print(name, "reference", len(ref["expected"]), flush=True)
                runs = []
                for _ in range(args.repeats):
                    for speed in args.speeds:
                        result = trial(browsers, address, path, row, ref, intervals, speed, memory_db=args.memory_db)
                        runs.append(result)
                        report = dict(metadata, chrome=browsers[0].version, windows=len(browsers),
                                      source=row, reference=ref, runs=runs)
                        (target / f"{name}.json").write_text(json.dumps(report, indent=2) + "\n")
                        print(name, speed, result["summary"], result["traffic"]["lag_us"], flush=True)
            for browser in browsers:
                browser.close()
    finally:
        service.stop(0).wait()


if __name__ == "__main__":
    main()

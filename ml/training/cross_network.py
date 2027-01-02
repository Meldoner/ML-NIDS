"""Frozen, paired network-transfer experiment with an independent forest diagnostic."""
import argparse
from datetime import datetime
from functools import partial
import json
from pathlib import Path
import shutil
import subprocess
import zlib
from tempfile import TemporaryDirectory

from ml.service import detector
from ml.training import acceptance, download, refine, retest, slow, train, transfer
from scripts import captures

CALIBRATION = retest.MANIFEST.with_name("transfer-sources.json")
MANIFEST = retest.MANIFEST.with_name("network-sources.json")
CONFIRMATION = retest.MANIFEST.with_name("confirmation-sources.json")
SLOW = retest.MANIFEST.with_name("slow-sources.json")
TARGETS = retest.MANIFEST.with_name("target-sources.json")
SNAPSHOTS = retest.MANIFEST.with_name("snapshot-sources.json")
EARLY = retest.MANIFEST.with_name("early-sources.json")
HOLDOUT = retest.MANIFEST.with_name("early-validation-sources.json")
SENSORS = retest.MANIFEST.with_name("sensor-sources.json")
VOICE = retest.MANIFEST.with_name("voice-sources.json")
NEW_RULES = (TARGETS, SNAPSHOTS, EARLY, HOLDOUT, SENSORS, VOICE)
SETS = {"calibration": CALIBRATION, "comparison": MANIFEST, "confirmation": CONFIRMATION,
        "slow": SLOW, "targets": TARGETS, "snapshots": SNAPSHOTS, "early": EARLY, "holdout": HOLDOUT,
        "sensors": SENSORS, "voice": VOICE}
SLOW_RELEASE = json.loads(slow.CONFIG.with_name("slow-release.json").read_text())
TRANSFER = json.loads(transfer.RELEASE.read_text())
CACHE = download.CACHE / "transfer"
THRESHOLDS = (0.55, 0.60, 0.65, 0.69)


def sources(manifest=MANIFEST):
    previous = [retest.MANIFEST]
    if manifest != CALIBRATION:
        previous.append(CALIBRATION)
    if manifest in (CONFIRMATION, SLOW, *NEW_RULES):
        previous.append(MANIFEST)
    if manifest in (SLOW, *NEW_RULES):
        previous.append(CONFIRMATION)
    if manifest in NEW_RULES:
        previous.append(SLOW)
        previous.extend(NEW_RULES[:NEW_RULES.index(manifest)])
    files = retest.sources(manifest, previous)
    earlier = [row for path in previous for row in json.loads(path.read_text()).values()]
    seen = {row["url"] for row in earlier}
    ranges = []
    for name, row in files.items():
        if (row["url"] in seen or name in transfer.EXTRA or Path(name).name != name
                or "ports_by_target" in row and set(row["ports_by_target"]) != set(row["destinations"])
                or row["end_us"] <= row["first_us"] or row["label"] not in train.CLASSES):
            raise ValueError(f"{name}: invalid or reused source")
        if manifest == VOICE:
            start = row["deflate_offset"]
            end = start + row["compressed_bytes"]
            if (start < 0 or end <= start or row["label"] != "benign"
                    or any(start < b and a < end for a, b in ranges)):
                raise ValueError(f"{name}: invalid or overlapping voice member")
            ranges.append((start, end))
        # Successive fragments may come from the same MQTT recording.
        if "dosddos-mqtt-iot/" in row["url"]:
            directory = row["url"].rsplit("%2F", 1)[0]
            for other in earlier:
                if (directory == other["url"].rsplit("%2F", 1)[0]
                        and row["first_us"] <= other["end_us"] and other["first_us"] <= row["end_us"]):
                    raise ValueError(f"{name}: overlapping MQTT capture")
        if manifest in NEW_RULES and "iscx-vpn-nonvpn" in row["url"]:
            for other in earlier:
                if ("iscx-vpn-nonvpn" in other["url"] and row["first_us"] <= other["end_us"]
                        and other["first_us"] <= row["end_us"]):
                    raise ValueError(f"{name}: overlapping VPN capture")
        if manifest != VOICE:
            seen.add(row["url"])
        earlier.append(row)
    return files


def capture(name, row, fetch, root=None, *, reserve=0):
    root = root or CACHE
    path = root / name
    if ("offset" in row or row.get("prefix") or "deflate_offset" in row) and not path.exists() and fetch:
        root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=root) as folder:
            tmp = Path(folder) / name
            if "deflate_offset" in row:
                # A VNAT member is a raw DEFLATE stream inside a 34 GB ZIP64 archive.
                data = captures.byte_range(row["url"], row["deflate_offset"], row["compressed_bytes"])
                decoder = zlib.decompressobj(-15)
                raw = decoder.decompress(data, row["bytes"] + 1)
                if not decoder.eof or decoder.unused_data or len(raw) != row["bytes"]:
                    raise ValueError("unexpected compressed capture")
                tmp.write_bytes(raw)
            elif row.get("prefix"):
                tmp.write_bytes(captures.byte_range(row["url"], 0, row["bytes"]))
            else:
                tmp.write_bytes(captures.byte_range(row["url"], 0, 24)
                                + captures.byte_range(row["url"], row["offset"], row["bytes"] - 24))
            download.verify(tmp, row)
            tmp.replace(path)
    return retest.fetch_capture(name, row, fetch, root, reserve=reserve)


def record(name, tmp, fetch, manifest=MANIFEST, *, transient=False, reserve=0):
    row = sources(manifest)[name]
    if (transient or manifest in NEW_RULES) and not (CACHE / name).exists():
        # A fresh comparison need not permanently cache the captures or unpacked archives.
        path = capture(name, row, fetch, tmp / "raw", reserve=reserve)
    else:
        path = capture(name, row, fetch, reserve=reserve)
    if row.get("raw_ip"):
        path = retest.ethernet(path, tmp / name, raw_ip=True)
    start, end = row["first_us"], row["end_us"]
    audit = dict(source=name, sha256=row["sha256"])
    if row["label"] == "benign":
        first, stop = (start + 10_000_000 + 4_999_999) // 5_000_000, end // 5_000_000
        audit["whole_slots"] = max(0, stop-first)
        active = set()

        def background(i):
            slot = i["start_us"] // 5_000_000
            if first <= slot < stop:
                active.add(slot)
                return "background"

        return path, background, {}, active, audit

    def select(i):
        if (start <= i["start_us"] < i["end_us"] <= end
                and i["dst_ip"] in row["destinations"] and i["protocol"] == row["protocol"]
                and ("sources" not in row or i["src_ip"] in row["sources"])
                and ("dst_port" not in row or i.get("dst_port") == row["dst_port"])
                and ("ports_by_target" not in row or i.get("dst_port") == row["ports_by_target"][i["dst_ip"]])
                and ("flag" not in row or i["stats"][row["flag"]])):
            return name

    return path, select, {name: dict(label=row["label"], start_us=start, end_us=end)}, set(), audit


class ForestDiagnostic:
    """One peak per event or per ordinary service group, with no change to the live threshold."""
    def __init__(self):
        self.events = {}
        self.peaks = {}
        self.triggered = set()
        self.eligible_slots = set()

    def observe(self, label, i, score, triggered=False):
        if label == "background":
            slot = i["start_us"] // 5_000_000
            self.eligible_slots.add(slot)
            if score >= min(THRESHOLDS):
                key = (slot, i["src_ip"], i["dst_ip"], i["protocol"], i.get("dst_port"))
                self.peaks[key] = max(score, self.peaks.get(key, 0))
                if triggered:
                    self.triggered.add(key)
        elif label != "outside":
            self.events[label] = max(score, self.events.get(label, 0))

    def result(self):
        return dict(events=self.events, applied_cards=len(self.triggered), eligible_seconds=5*len(self.eligible_slots),
                    cards={str(t): sum(s >= t for s in self.peaks.values()) for t in THRESHOLDS})


def baseline(folder, *, before_scan=False, before_flood=True, targets=False):
    # Compile historical decisions without introducing experiment flags into the live analyzer.
    changes = {"analyzer/windows.go": {"s.contacts < maxContacts": "false"}}
    if targets:  # 0.16.3 had only the repeated-write branch of slow_tcp.
        changes["analyzer/target_rules.go"] = {"if o.syn == 1 && o.ack > 0": "if false && o.ack > 0"}
    else:
        changes["analyzer/windows.go"]["w.targetRules(o, i, dst, matches)"] = "matches"
        changes["agent/stream.go"] = {" && len(data) != ci.CaptureLength": ""}
    if before_flood:
        changes["analyzer/rules.go"] = {"-s.answered1": "", "-s.matched[o.dst]": ""}
    if before_scan:
        changes["analyzer/windows.go"]["w.trackTCP(&o, i)"] = ""
    replacements = {}
    for name, fragments in changes.items():
        path = captures.ROOT / "cmd" / name
        source = path.read_text()
        for fragment, replacement in fragments.items():
            if source.count(fragment) != 1:
                raise ValueError("review the control before comparing these rules")
            source = source.replace(fragment, replacement)
        # A partial package inside build/ must not be discovered by "go test ./...".
        copy = folder / ("_" + path.name)
        copy.write_text(source)
        replacements[str(path)] = str(copy)
    overlay = folder / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    for component in ("agent", "analyzer"):
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-overlay", str(overlay),
                        "-o", folder / f"ml-nids-{component}", f"./cmd/{component}"], cwd=captures.ROOT, check=True)


def evaluate(folder, variant, fetch, manifest, reserve=0):
    control = variant in ("previous", "thresholds")
    latest = manifest in (SLOW, *NEW_RULES)
    early = variant in ("early", "sensor")
    if early and not latest:
        raise ValueError("this release requires slow, targets, snapshots, early, holdout, sensors or voice")
    if manifest in (SENSORS, VOICE) and not early:
        raise ValueError("compare 0.16.4 and 0.16.5 on the sensors or voice set")
    if manifest in (EARLY, HOLDOUT) and not (early or variant == "previous"):
        raise ValueError("use previous, early or sensor on the early or holdout set")
    regression = variant == "candidate"
    if regression and manifest != SLOW:
        raise ValueError("the candidate regression uses the previous slow-attack set")
    if latest and not early and variant not in ("previous", "current", "candidate"):
        raise ValueError("only frozen releases can be compared on this set")
    binaries = acceptance.BUILD
    use_slow = manifest in NEW_RULES or (manifest == SLOW and not control)
    if not early:
        if shutil.disk_usage(folder).free < reserve + 128 * 2**20:
            raise OSError("insufficient free space for control build and reserve")
        binaries = folder / "control"
        binaries.mkdir()
        baseline(binaries, before_scan=control and not latest, before_flood=not use_slow,
                 targets=regression or manifest in (EARLY, HOLDOUT) or (manifest in NEW_RULES and not control))
    destination = folder / variant
    path, release = transfer.WEIGHTS, TRANSFER
    if early:
        path, release = slow.EARLY_WEIGHTS, detector.RELEASE
    elif use_slow:
        path, release = slow.WEIGHTS, SLOW_RELEASE
    elif control and not latest:
        path, release = refine.weights(26), acceptance.REFINED
    model = detector.load(path, release)
    if variant == "thresholds":
        release = dict(release, thresholds=TRANSFER["thresholds"])
    if variant == "initial":
        if manifest != CALIBRATION:
            raise ValueError("the initial thresholds are for development only")
        release = dict(release, thresholds=acceptance.LIMITS)
    if variant == "sensitive":
        release = dict(release, thresholds=dict(release["thresholds"], isolation_forest=0.65))
    diagnostics, grouped = {}, {}
    destination.mkdir()
    files = sources(manifest)
    for name, row in files.items():
        free = shutil.disk_usage(folder).free
        # Raw IP needs a second file with Ethernet headers. ZIP extraction
        # checks the actual remaining space after the download.
        copies = 3 if row.get("raw_ip") else 1
        if free < reserve + copies * row["bytes"] + 32 * 2**20:
            raise OSError(f"{name}: insufficient free space for capture, conversion and reserve")
        print(name, "free bytes", free, flush=True)
        forest = ForestDiagnostic()
        # Multi-million-packet captures can leave gigabytes of intermediate JSON behind.
        with TemporaryDirectory(dir=folder) as temp:
            output = Path(temp) if latest else destination
            acceptance.extract_many({output: (model, 26, release["thresholds"])}, name, folder, fetch,
                                    partial(record, manifest=manifest, reserve=reserve),
                                    binaries=binaries, observe=forest.observe,
                                    reserve=reserve, confirmation=variant == "sensor")
            grouped[name] = acceptance.grouped_record(output, name)
        diagnostics[name] = forest.result()
        if row["label"] == "benign" and not forest.eligible_slots:
            raise ValueError(f"{name}: no usable background")
    report = acceptance.report(destination, model, files, path, manifest, release, binaries, grouped=grouped)
    for name, result in diagnostics.items():
        actual = report["records"][name]["background"]["I"]["cards"]
        if result["applied_cards"] != len(actual):
            raise ValueError(f"{name}: inconsistent forest grouping")
    (destination / "forest.json").write_text(json.dumps(diagnostics, indent=2) + "\n")
    if not control:
        refine.check_limit(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--set", choices=SETS, default="comparison")
    parser.add_argument("--variant", choices=("previous", "thresholds", "initial", "sensitive", "current", "candidate", "early", "sensor"))
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--reserve-gib", type=int, default=14, help="Leave room for other work during replay")
    args = parser.parse_args()
    if args.reserve_gib < 0:
        parser.error("reserve must not be negative")
    root = slow.ROOT if args.set == "slow" else transfer.ROOT
    if SETS[args.set] in NEW_RULES:
        root = acceptance.BUILD / "targets"
    folder = root / datetime.now().strftime("networks-%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    print(folder, flush=True)
    defaults = {"early": "early", "holdout": "early", "sensors": "sensor", "voice": "sensor"}
    variant = args.variant or defaults.get(args.set, "current")
    evaluate(folder, variant, args.fetch, SETS[args.set], args.reserve_gib * 2**30)


if __name__ == "__main__":
    main()

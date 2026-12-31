"""Frozen, paired network-transfer experiment with an independent forest diagnostic."""
import argparse
from datetime import datetime
from functools import partial
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from ml.service import detector
from ml.training import acceptance, download, refine, retest, slow, train, transfer
from scripts import captures

CALIBRATION = retest.MANIFEST.with_name("transfer-sources.json")
MANIFEST = retest.MANIFEST.with_name("network-sources.json")
CONFIRMATION = retest.MANIFEST.with_name("confirmation-sources.json")
SLOW = retest.MANIFEST.with_name("slow-sources.json")
SETS = {"calibration": CALIBRATION, "comparison": MANIFEST, "confirmation": CONFIRMATION, "slow": SLOW}
TRANSFER = json.loads(transfer.RELEASE.read_text())
CACHE = download.CACHE / "transfer"
THRESHOLDS = (0.55, 0.60, 0.65, 0.69)


def sources(manifest=MANIFEST):
    previous = [retest.MANIFEST]
    if manifest != CALIBRATION:
        previous.append(CALIBRATION)
    if manifest in (CONFIRMATION, SLOW):
        previous.append(MANIFEST)
    if manifest == SLOW:
        previous.append(CONFIRMATION)
    files = retest.sources(manifest, previous)
    earlier = [row for path in previous for row in json.loads(path.read_text()).values()]
    seen = {row["url"] for row in earlier}
    for name, row in files.items():
        if (row["url"] in seen or name in transfer.EXTRA or Path(name).name != name
                or row["end_us"] <= row["first_us"] or row["label"] not in train.CLASSES):
            raise ValueError(f"{name}: invalid or reused source")
        # Successive fragments may come from the same MQTT recording.
        if "dosddos-mqtt-iot/" in row["url"]:
            directory = row["url"].rsplit("%2F", 1)[0]
            for other in earlier:
                if (directory == other["url"].rsplit("%2F", 1)[0]
                        and row["first_us"] <= other["end_us"] and other["first_us"] <= row["end_us"]):
                    raise ValueError(f"{name}: overlapping MQTT capture")
        seen.add(row["url"])
        earlier.append(row)
    return files


def capture(name, row, fetch):
    path = CACHE / name
    if "offset" in row and not path.exists() and fetch:
        CACHE.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=CACHE) as folder:
            tmp = Path(folder) / name
            tmp.write_bytes(captures.byte_range(row["url"], 0, 24)
                            + captures.byte_range(row["url"], row["offset"], row["bytes"] - 24))
            download.verify(tmp, row)
            tmp.replace(path)
    return retest.fetch_capture(name, row, fetch, CACHE)


def record(name, tmp, fetch, manifest=MANIFEST):
    row = sources(manifest)[name]
    path = capture(name, row, fetch)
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
                and ("flag" not in row or i["stats"][row["flag"]])):
            return name

    return path, select, {name: dict(label=row["label"], start_us=start, end_us=end)}, set(), audit


class ForestDiagnostic:
    """One peak per event or per ordinary service group, with no change to the live threshold."""
    def __init__(self):
        self.events = {}
        self.peaks = {}
        self.eligible_slots = set()

    def observe(self, label, i, score):
        if label == "background":
            slot = i["start_us"] // 5_000_000
            self.eligible_slots.add(slot)
            if score >= min(THRESHOLDS):
                key = (slot, i["src_ip"], i["dst_ip"], i["protocol"], i.get("dst_port"))
                self.peaks[key] = max(score, self.peaks.get(key, 0))
        elif label != "outside":
            self.events[label] = max(score, self.events.get(label, 0))

    def result(self):
        return dict(events=self.events, eligible_seconds=5*len(self.eligible_slots),
                    cards={str(t): sum(s >= t for s in self.peaks.values()) for t in THRESHOLDS})


def baseline(folder, *, before_scan=False):
    # Compile historical decisions without introducing experiment flags into the live analyzer.
    changes = {"rules.go": ("-s.answered1", "-s.matched[o.dst]")}
    if before_scan:
        changes["windows.go"] = ("w.trackTCP(&o, i)",)
    replacements = {}
    for name, fragments in changes.items():
        path = captures.ROOT / "cmd/analyzer" / name
        source = path.read_text()
        for fragment in fragments:
            if source.count(fragment) != 1:
                raise ValueError("review the control before comparing these rules")
            source = source.replace(fragment, "")
        # A partial package inside build/ must not be discovered by "go test ./...".
        copy = folder / ("_" + name)
        copy.write_text(source)
        replacements[str(path)] = str(copy)
    overlay = folder / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    shutil.copy2(acceptance.BUILD / "ml-nids-agent", folder)
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-overlay", str(overlay),
                    "-o", folder / "ml-nids-analyzer", "./cmd/analyzer"], cwd=captures.ROOT, check=True)


def evaluate(folder, variant, fetch, manifest):
    control = variant in ("previous", "thresholds")
    latest = manifest == SLOW
    if latest and variant not in ("previous", "current"):
        raise ValueError("only the two frozen releases can be compared on this set")
    binaries = acceptance.BUILD
    if control or not latest:
        binaries = folder / "control"
        binaries.mkdir()
        baseline(binaries, before_scan=control and not latest)
    destination = folder / variant
    path, release = transfer.WEIGHTS, TRANSFER
    if latest and not control:
        path, release = slow.WEIGHTS, detector.RELEASE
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
        forest = ForestDiagnostic()
        # Multi-million-packet captures can leave gigabytes of intermediate JSON behind.
        with TemporaryDirectory(dir=folder) as temp:
            output = Path(temp) if latest else destination
            acceptance.extract_many({output: (model, 26, release["thresholds"])}, name, folder, fetch,
                                    partial(record, manifest=manifest), binaries=binaries, observe=forest.observe)
            grouped[name] = acceptance.grouped_record(output, name)
        diagnostics[name] = forest.result()
        if row["label"] == "benign" and not forest.eligible_slots:
            raise ValueError(f"{name}: no usable background")
    report = acceptance.report(destination, model, files, path, manifest, release, binaries, grouped=grouped)
    for name, result in diagnostics.items():
        actual = report["records"][name]["background"]["I"]["cards"]
        if result["cards"][str(release["thresholds"]["isolation_forest"])] != len(actual):
            raise ValueError(f"{name}: inconsistent forest grouping")
    (destination / "forest.json").write_text(json.dumps(diagnostics, indent=2) + "\n")
    if not control:
        refine.check_limit(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--set", choices=SETS, default="comparison")
    parser.add_argument("--variant", choices=("previous", "thresholds", "initial", "sensitive", "current"),
                        default="current")
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    root = slow.ROOT if args.set == "slow" else transfer.ROOT
    folder = root / datetime.now().strftime("networks-%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    print(folder, flush=True)
    evaluate(folder, args.variant, args.fetch, SETS[args.set])


if __name__ == "__main__":
    main()

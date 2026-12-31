"""Offline evaluation of the two models and the actual Go rules on disjoint recordings."""
import argparse
import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import numpy as np

from ml.training import download, expanded, prepare, train, validation
from scripts import captures

BASE = prepare.BUILD / "models-86gb-mqtt.zip"
# Pin the reviewed model manifest, independently of ZIP compression and timestamps.
BASE_MANIFEST_SHA256 = "0bfa777d855a379cbfca1d1965a1dfb18e40434d9cb8c6c933da1f6ffe9d6926"
WITHOUT_SCAN = [c for c in train.CLASSES if c != "port_scan"]
CARD_US = 5_000_000
MODES = ("R", "I", "L", "IL", "RI", "RL", "RIL")


def exclude_scan(x, y):
    index = train.CLASSES.index("port_scan")
    keep = y != index
    return x[keep], np.where(y[keep] > index, y[keep] - 1, y[keep])


def models():
    # Reproduce the approved weights from NPZ, without unpickling a supplied model archive.
    with ZipFile(BASE) as z:
        manifest = z.read("manifest.json")
        if hashlib.sha256(manifest).hexdigest() != BASE_MANIFEST_SHA256:
            raise ValueError("unexpected baseline manifest")
        reference = json.loads(manifest)
        for name, digest in reference["sha256"].items():
            if hashlib.sha256(z.read(name)).hexdigest() != digest:
                raise ValueError(f"baseline mismatch: {name}")
    x, y, data = expanded.training(expanded.plan(), train.CLASSES, False)
    if data["sha256"] != reference["training"]["sha256"]:
        raise ValueError("unexpected training rows")
    params = dict(train.BOOST, feature_contri=reference["lightgbm"]["feature_contri"])
    with TemporaryDirectory(dir=prepare.BUILD) as folder:
        forest, boost = train.fit(x, y, Path(folder), params)
        for name, digest in reference["sha256"].items():
            if train.digest(Path(folder) / name) != digest:
                raise ValueError(f"cannot reproduce {name} with this environment")
    x, y = exclude_scan(x, y)
    reduced = train.classifier(x, y, dict(params, num_class=len(WITHOUT_SCAN)))
    return forest, boost, reduced


@dataclass
class Sample:
    name: str
    seconds: float
    # One row per eligible interval, then maxima per background card or labelled event.
    rows: np.ndarray
    peaks: np.ndarray
    events: list
    details: dict


def card(i):
    return i["src_ip"], i["dst_ip"], i["protocol"], i.get("dst_port"), i["start_us"] // CARD_US


def confirmed(rows, keys):
    """Effective score for two distinct 100 ms ticks in one UTC second, without look-ahead."""
    result = rows.copy()
    current, previous = {}, {}
    last = -1
    for j, (tick, service) in enumerate(keys):
        if tick != last:
            if tick // 1_000_000 != last // 1_000_000:
                previous.clear()
            else:
                for key, peak in current.items():
                    previous[key] = np.maximum(previous.get(key, 0), peak)
            current.clear()
            last = tick
        current[service] = np.maximum(current.get(service, 0), rows[j, 1:])
        result[j, 1:] = np.minimum(previous.get(service, 0), rows[j, 1:])
    return result


def measure(models, name, path, label, expected):
    forest, boost, reduced = models
    stats, groups = {}, {}
    batches, vectors, rules, indices = [], [], [], []
    keys, selected = [], []
    start = end = None

    def score():
        x = np.asarray(vectors)
        scores = [-forest.score_samples(x)]
        for model in (boost, reduced):
            p = model.predict(x, num_threads=4)
            scores.extend([1 - p[:, 0], p.argmax(axis=1)])
        batches.append(np.column_stack(scores))
        vectors.clear()

    for i, vector in prepare.replay(path, audit=stats, include_rules=True):
        if vector is None:
            continue
        service = card(i)
        key = label(i) if label else service
        if key is not None:
            if start is None:
                start = i["start_us"]
            end = i["end_us"]
            indices.append(groups.setdefault(key, len(groups)))
            selected.append(len(keys))
        keys.append((i["start_us"], service))
        rules.append(len(i["rules"]))
        vectors.append(vector)
        if len(vectors) == 8192:
            score()
    if vectors:
        score()
    if not groups or (label and Counter(k[0] for k in groups) != expected):
        raise ValueError(f"{name}: missing labelled events or model inputs")
    if stats["overflow"] or stats["queue_dropped_intervals"]:
        raise ValueError(f"{name}: dropped intervals")
    scores = np.concatenate(batches)
    rows = np.column_stack((rules, scores[:, [0, 1, 3]]))
    if not np.isfinite(rows).all():
        raise ValueError("nonfinite model output")
    seconds = 0 if label else (end - start) / 1e6
    info = dict(start_us=start, end_us=end, selected=len(indices), outside=stats["intervals"] - len(indices),
                frames=stats["frames"], partial=stats["partial_intervals"], late=stats["late"],
                fragments=stats["fragments"], malformed=stats["malformed"])
    indices = np.asarray(indices)
    classes = scores[selected][:, [2, 4]]

    def aggregate(values):
        eligible = values[selected]
        peaks = np.zeros((len(groups), 4))
        np.maximum.at(peaks, indices, eligible)
        events = []
        if label:
            for (kind, key), idx in groups.items():
                mask = indices == idx
                part = eligible[mask]
                predicted = classes[mask]
                events.append(dict(label=kind, id=key, windows=len(part),
                                   predicted=train.CLASSES[int(predicted[part[:, 2].argmax(), 0])],
                                   without_scan=WITHOUT_SCAN[int(predicted[part[:, 3].argmax(), 1])]))
        return Sample(name, seconds, eligible, peaks, events, info)

    return aggregate(rows), aggregate(confirmed(rows, keys))


def tune(samples, column):
    """Use only the calibration partition. A card already raised by R costs no extra alert."""
    if any(e["label"] == "port_scan" for s in samples for e in s.events):
        raise ValueError("scan scenarios are reserved for transfer")
    attacks = np.concatenate([s.peaks for s in samples if s.events])
    negative = np.concatenate([s.peaks for s in samples if not s.events])
    negative = negative[negative[:, 0] == 0]
    hours = sum(s.seconds for s in samples) / 3600
    if hours < 1:
        raise ValueError("insufficient labelled background")

    def options(index, grid):
        for threshold in grid:
            extra = np.flatnonzero(negative[:, index] >= threshold)
            if len(extra) <= hours:
                yield threshold, set(extra), attacks[:, index] >= threshold

    forest = list(options(1, [i / 100 for i in range(30, 81)]))
    boost = list(options(column, [i / 100 for i in range(50, 100)]
                         + [0.995, 0.999, 0.9995, 0.9999, 0.99995, 0.99999, 0.999999]))
    best = None
    for f, false_f, hit_f in forest:
        for b, false_b, hit_b in boost:
            extra = len(false_f | false_b)
            if extra > hours:
                continue
            hits = hit_f | hit_b
            rank = (sum(hits & (attacks[:, 0] == 0)), sum(hits), sum(hit_f) + sum(hit_b), -extra, -len(false_f), -f, b)
            if best is None or rank > best:
                best = rank
    if best is None:
        raise ValueError("no threshold pair meets the hourly limit")
    return dict(isolation_forest=-best[-2], lightgbm=best[-1])


def signals(values, thresholds, column):
    return {"R": values[:, 0] > 0, "I": values[:, 1] >= thresholds["isolation_forest"],
            "L": values[:, column] >= thresholds["lightgbm"]}


def outcomes(sample, thresholds, column):
    hit = signals(sample.peaks, thresholds, column)
    if sample.events:
        return [dict(id=e["id"], label=e["label"], windows=e["windows"],
                     detected_by="".join(k for k, v in hit.items() if v[j]),
                     peak_isolation_forest=float(sample.peaks[j, 1]),
                     peak_lightgbm=float(sample.peaks[j, column]),
                     predicted=e["predicted" if column == 2 else "without_scan"] if hit["L"][j] else None)
                for j, e in enumerate(sample.events)]
    raw = signals(sample.rows, thresholds, column)
    counts = dict(R=int(sample.rows[:, 0].sum()), I=int(raw["I"].sum()), L=int(raw["L"].sum()))
    result = {}
    for mode in MODES:
        active = np.logical_or.reduce([hit[k] for k in mode])
        cards = int(active.sum())
        result[mode] = dict(cards=cards, extra=int((active & ~hit["R"]).sum()),
                            repeats=sum(counts[k] for k in mode) - cards)
    return result


def summarize(samples, thresholds, column):
    hours = sum(s.seconds for s in samples) / 3600
    events, background = [], {}
    for sample in samples:
        result = outcomes(sample, thresholds, column)
        if sample.events:
            events.extend(dict(record=sample.name, **e) for e in result)
        else:
            background[sample.name] = result
    modes = {}
    for mode in MODES:
        hits = [e for e in events if set(e["detected_by"]) & set(mode)]
        counts = Counter()
        for result in background.values():
            counts.update(result[mode])
        modes[mode] = dict(detected=len(hits), added=sum("R" not in e["detected_by"] for e in hits),
                           **counts, cards_per_hour=counts["cards"] / hours, extra_per_hour=counts["extra"] / hours)
    return dict(thresholds=thresholds, hours=hours, attacks=len(events), modes=modes, events=events, background=background)


def combine(single, repeated, column, high):
    """Keep immediate anomaly scores. LightGBM can also fire on two moderate scores."""
    result = []
    for a, b in zip(single, repeated, strict=True):
        rows, peaks = a.rows.copy(), a.peaks.copy()
        for values, confirmed_values in ((rows, b.rows), (peaks, b.peaks)):
            low = values[:, column] < high
            values[low, column] = confirmed_values[low, column]
        events = [event if a.peaks[i, column] >= high else b.events[i] for i, event in enumerate(a.events)]
        result.append(Sample(a.name, a.seconds, rows, peaks, events, a.details))
    return result


def compare(single, repeated, column, frozen=None):
    if frozen:
        policy = frozen["policy"]
        cutoffs = frozen["thresholds"]
        samples = single if policy == "single" else repeated
        if policy == "combined":
            samples = combine(single, repeated, column, cutoffs["lightgbm_immediate"])
        return dict(policy=policy, **summarize(samples, cutoffs, column))

    fast = tune(single, column)
    slow = tune(repeated, column)
    choices = [dict(policy="single", **summarize(single, fast, column)),
               dict(policy="repeat", **summarize(repeated, slow, column))]
    if fast["lightgbm"] > slow["lightgbm"]:
        joint = dict(fast, lightgbm_immediate=fast["lightgbm"], lightgbm=slow["lightgbm"])
        samples = combine(single, repeated, column, fast["lightgbm"])
        choices.append(dict(policy="combined", **summarize(samples, joint, column)))
    eligible = [c for c in choices if c["modes"]["RIL"]["extra_per_hour"] <= 1]
    # Stable first maximum prefers the simpler policy on ties.
    best = max(eligible, key=lambda x: (x["modes"]["RIL"]["added"], x["modes"]["IL"]["detected"],
                                        -x["modes"]["RIL"]["extra"]))
    best["comparison"] = [dict(policy=c["policy"], thresholds=c["thresholds"], modes=c["modes"]) for c in choices]
    return best


def freeze(report, digest):
    """Keep only the inputs needed to repeat transfer without the detailed report."""
    settings = dict(source=report["source"], records=list(report["records"]),
                    without_scan_sha256=report["without_scan_sha256"], calibration_sha256=digest)
    for name in ("full", "without_scan"):
        settings[name] = {key: report[name][key] for key in ("policy", "thresholds")}
    return settings


def run(transfer, fetch, root):
    phase = "transfer" if transfer else "calibration"
    source = dict(archive=train.digest(BASE), validation=train.digest(validation.MANIFEST),
                  external=train.digest(download.MANIFEST), cic=train.digest(captures.MANIFEST), card_us=CARD_US)
    settings = prepare.BUILD / "thresholds.json"
    if transfer:
        frozen = json.loads(settings.read_text())
        if frozen["source"] != source:
            raise ValueError("incompatible calibration")
    fitted = models()
    source_model = hashlib.sha256(fitted[2].model_to_string().encode()).hexdigest()
    if transfer and frozen["without_scan_sha256"] != source_model:
        raise ValueError("different reduced classifier")
    single, repeated = [], []
    for record in validation.records(root, fetch, transfer):
        print(f"{phase}: {record[0]}", flush=True)
        a, b = measure(fitted, *record)
        single.append(a)
        repeated.append(b)
    report = dict(phase=phase, source=source, without_scan_sha256=source_model,
                  records={s.name: dict(seconds=s.seconds, **s.details) for s in single})
    if transfer:
        if set(report["records"]).intersection(frozen["records"]):
            raise ValueError("recording used in calibration")
        report["calibration_sha256"] = frozen["calibration_sha256"]
    for name, column in (("full", 2), ("without_scan", 3)):
        result = compare(single, repeated, column, frozen[name] if transfer else None)
        report[name] = result
        print(name, result["policy"], result["thresholds"], result["modes"]["RIL"], flush=True)
    report["created_utc"] = datetime.now(timezone.utc).isoformat()
    dest = prepare.BUILD / f"{phase}.json"
    data = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode()
    dest.write_bytes(data)
    if not transfer:
        digest = hashlib.sha256(data).hexdigest()
        settings.write_text(json.dumps(freeze(report, digest), indent=2) + "\n")
        bundle(report, digest)


def bundle(report, digest):
    # Preserve the measured weights and the original development archive.
    target = prepare.BUILD / "models-calibrated.zip"
    with ZipFile(BASE) as src, ZipFile(target, "w", ZIP_DEFLATED) as out:
        manifest = json.loads(src.read("manifest.json"))
        manifest.update(thresholds=report["full"]["thresholds"], calibration_sha256=digest,
                        calibrated_utc=report["created_utc"], comparison=">=", card_window_us=CARD_US,
                        policy=report["full"]["policy"], confirmation_window_us=1_000_000)
        out.writestr("manifest.json", json.dumps(manifest, indent=2, allow_nan=False))
        for filename in manifest["sha256"]:
            out.writestr(filename, src.read(filename))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["calibration", "transfer"])
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--cache", type=Path, default=download.CACHE)
    args = parser.parse_args()
    run(args.phase == "transfer", args.fetch, args.cache)

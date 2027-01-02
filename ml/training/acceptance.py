"""Evaluate a frozen release. The original stage 16 inputs are now development data."""
import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile

import numpy as np

from ml import features
from ml.service import detector
from ml.training import evaluate, final_data, prepare
from ml.training.train import digest

BUILD = prepare.BUILD
WEIGHTS = BUILD / "models-refined.zip"
RECORDS = ("thu-scan", "loic-udp", "hulk", "general", "thoracic",
           "CTU-Normal-18", "CTU-Normal-26", "CTU-Normal-28", "CTU-Normal-7")
REFINED = json.loads(Path(__file__).with_name("refined-release.json").read_text())
LIMITS = REFINED["thresholds"]


def vectors(batch, request):
    """Fast projection of the analyzer's protojson. 64-bit counts arrive as decimal strings."""
    if request and (request["batch_id"] != batch["batch_id"] or request["feature_version"] != features.VERSION):
        raise ValueError("mismatched feature export")
    inputs = {i["interval_id"]: i for i in request["intervals"]} if request else {}
    if request and len(inputs) != len(request["intervals"]):
        raise ValueError("duplicate model inputs")
    for i in batch["intervals"]:
        item = inputs.pop(i["interval_id"], None)
        if item and (int(item["start_us"]) != i["start_us"] or int(item["end_us"]) != i["end_us"] or i["partial"]):
            raise ValueError("misaligned features")
        yield i, [float(item[block][field.name]) for block, field in features.FIELDS] if item else None
    if inputs:
        raise ValueError("orphaned model inputs")


def replay(path, audit, binaries=None, *, confirmation=False):
    binaries = binaries or BUILD
    extra = ["-include-confirmation"] if confirmation else []
    with TemporaryFile() as log, subprocess.Popen(
        [binaries / "ml-nids-agent", "-sensor-id", "test", "-run-id", "offline", "-pcap", path, "-speed", "0"],
        stdout=subprocess.PIPE, stderr=log, env={}
    ) as reader, subprocess.Popen(
        [binaries / "ml-nids-analyzer", "-export-training", "-include-rules", *extra],
        stdin=reader.stdout, stdout=subprocess.PIPE, env={}
    ) as analyzer:
        reader.stdout.close()
        count = 0
        for line in analyzer.stdout:
            batch = json.loads(line)
            rules = json.loads(analyzer.stdout.readline())
            answered = set(json.loads(analyzer.stdout.readline())) if confirmation else set()
            request = json.loads(analyzer.stdout.readline())
            for i, vector in vectors(batch, request):
                if i["interval_id"] in answered:
                    if vector is None:
                        raise ValueError("confirmation context without model input")
                    answered.remove(i["interval_id"])
                    i["prior_syns_answered"] = True
                count += 1
                yield batch["batch_id"], i, rules.pop(i["interval_id"], []), vector
            if rules or answered:
                raise ValueError("unmatched rules or confirmation context")
        if analyzer.wait() or reader.wait():
            log.seek(0)
            raise ValueError(f"replay failure: {log.read(1024)}")
        log.seek(0)
        audit.update(json.load(log))
    if audit["interrupted"] or count != audit["intervals"] or audit["overflow"]:
        raise ValueError(f"incomplete replay: {audit}")


def candidates(model, chunk, width=26, limits=LIMITS, observe=None):
    minimum = min(row["repeat"] for row in limits["lightgbm"].values())
    valid = [x for *_, x in chunk if x is not None]
    if valid:
        x = np.asarray(valid)[:, :width]
        if not np.isfinite(x).all() or (x < 0).any():
            raise ValueError("invalid feature value")
        forest = detector.predict(model.forest, detector.FOREST, x)
        light = detector.predict(model.boost, detector.BOOST, x)
        if forest is None or light is None:
            raise ValueError("both models must be available")
        scores = iter(zip(forest, light, strict=True))
    for batch, i, rules, label, x in chunk:
        result = {}
        if x is not None:
            anomaly, probabilities = next(scores)
            triggered = detector.forest_signal(x, anomaly, limits)
            if observe:
                observe(label, i, float(anomaly), triggered)
            score = 1 - float(probabilities[0])
            if triggered:
                result["isolation"] = float(anomaly)
            if score >= minimum:
                predicted = REFINED["classes"][probabilities.argmax()]
                immediate, pending = detector.light_signal(predicted, score, limits)
                if immediate or pending:
                    result.update(light=score, predicted=predicted, immediate=immediate)
                    if i.get("prior_syns_answered"):
                        result["prior_syns_answered"] = True
        if rules or result:
            flow = {k: i[k] for k in ("interval_id", "start_us", "first_seen_us", "protocol", "src_ip", "dst_ip")}
            if "dst_port" in i:
                flow["dst_port"] = i["dst_port"]
            yield dict(batch=batch, flow=flow, label=label, rules=rules, eligible=x is not None, **result)


def extract_many(variants, name, folder, fetch=False, record=final_data.record, *,
                 binaries=None, observe=None, reserve=0, confirmation=False):
    from itertools import batched

    agent, counts, eligible = {}, Counter(), Counter()
    with TemporaryDirectory(dir=folder) as tmp:
        path, select, events, slots, audit = record(name, Path(tmp), fetch)
        print(name, "scoring", flush=True)

        def rows():
            for batch, i, rules, x in replay(path, agent, binaries, confirmation=confirmation):
                key = select(i) or "outside"
                counts[key] += 1
                if x is not None:
                    eligible[key] += 1
                yield batch, i, rules, key, x

        with ExitStack() as stack:
            outputs = {}
            for dest in variants:
                dest.mkdir(parents=True, exist_ok=True)
                outputs[dest] = stack.enter_context((dest / f"{name}.ndjson").open("w"))
            for chunk in batched(rows(), 16384):
                if reserve and shutil.disk_usage(folder).free < reserve + 32 * 2**20 * len(outputs):
                    raise OSError(f"{name}: insufficient free space for signal export and reserve")
                for dest, (model, width, limits) in variants.items():
                    for candidate in candidates(model, chunk, width, limits, observe):
                        outputs[dest].write(json.dumps(candidate, separators=(",", ":"), allow_nan=False) + "\n")
        if (events and not any(counts[key] for key in events)) or (slots and not eligible["background"]):
            raise ValueError(f"{name}: no frames matched the labels")
        for dest in variants:
            info = dict(events=events, background_utc_5s=sorted(slots), labelled_counts=counts,
                        eligible=eligible, agent=agent, annotations=audit,
                        sha256=digest(dest / f"{name}.ndjson"))
            (dest / f"{name}.json").write_text(json.dumps(info, indent=2) + "\n")
        print(name, agent["frames"], "frames", sum(eligible.values()), "eligible", len(slots)*5, "benign s", flush=True)


MODES = evaluate.MODES
GROUPER = BUILD / "rules.test"


def group(signals, *, grouper=None):
    # This Go test binary calls the analyzer's lightSignal, group, rule and merge.
    source = {"input": signals} if isinstance(signals, bytes) else {"stdin": signals}
    result = subprocess.check_output([grouper or GROUPER, "-test.run=^TestCompareModes$", "-compare-modes"],
                                     **source, timeout=300)
    return json.JSONDecoder().raw_decode(result.decode())[0]


def kind(rules, predicted):
    if predicted:
        return predicted
    if any(r in rules for r in ("port_scan", "horizontal_scan", "multi_target_scan")):
        return "port_scan"
    if "slow_tcp" in rules or any(r.endswith("_flood") for r in rules):
        return "flood"  # report detections separately from exact DoS/DDoS classification
    return "untyped"


def classify(mode, hits):
    if not any(k in hits.get("first_us", {}) for k in mode):
        return None
    return kind(hits.get("rules", {}) if "R" in mode else {},
                hits.get("predicted") if "L" in mode else None)


def by_class(events, mode, false_cards):
    rows = {}
    for name in detector.RELEASE["classes"][1:]:
        true = [e for e in events if e["label"] == name]
        sent = [e for e in events if e["predictions"][mode] == name]
        tp = sum(e["label"] == name for e in sent)
        fp = len(sent) - tp + false_cards[name]
        fn = len(true) - tp
        found = sum(e["predictions"][mode] is not None for e in true)
        rows[name] = dict(episodes=len(true), detected=found, missed=len(true)-found,
                          wrong_or_untyped=found-tp, false_cards=false_cards[name],
                          tp=tp, fp=fp, fn=fn, precision=tp/(tp+fp) if tp+fp else None,
                          recall=tp/len(true) if true else None,
                          f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)
    return rows


def summarize(records):
    events = []
    for name, record in records.items():
        for key, event in record["events"].items():
            hits = record["hits"].get(key, {})
            windows = record["labelled_counts"].get(key, 0)
            events.append(dict(record=name, id=key, **event, windows=windows,
                               eligible=record["eligible"].get(key, 0), hits=hits,
                               predictions={mode: classify(mode, hits) for mode in MODES}))
    labelled = [e for e in events if e["windows"]]
    seconds = sum(len(r["background_utc_5s"]) * 5 for r in records.values())
    modes = {}
    for mode in MODES:
        baseline_mode = mode if "R" in mode else "R" + mode
        false_cards = Counter()
        extra = total = raw = 0
        profiles = {}
        for name, record in records.items():
            n = len(record["background_utc_5s"])
            if not n:
                continue
            data = record["background"][mode]
            cards = data["cards"]
            raw += data["signals"]
            total += len(cards)
            additional = sum(not c["rule"] for c in record["background"][baseline_mode]["cards"].values())
            extra += additional
            for card in cards.values():
                false_cards[kind([card["rule"]], card["predicted"])] += 1
            profiles[name] = dict(seconds=n*5, cards=len(cards), additional=additional,
                                  additional_per_hour=additional*720/n)
        hits = [e for e in labelled if e["predictions"][mode]]
        modes[mode] = dict(episodes=len(labelled), detected=len(hits), missed=len(labelled)-len(hits),
                           extra_detections=sum(not e["predictions"]["R"] for e in hits),
                           lost_vs_rules=sum(bool(e["predictions"]["R"]) and not e["predictions"][mode] for e in labelled),
                           correct=sum(e["predictions"][mode] == e["label"] for e in hits),
                           false_cards=total, merged_signals=raw-total, additional=extra,
                           additional_per_hour=extra*3600/seconds if seconds else None,
                           limit_met=extra*3600 <= seconds if seconds else None,
                           by_label=false_cards, by_profile=profiles,
                           by_class=by_class(labelled, mode, false_cards),
                           errors=[(e["record"], e["id"], e["label"], e["predictions"][mode])
                                   for e in labelled if e["predictions"][mode] != e["label"]])
    return dict(events=events, seconds=seconds, modes=modes, scheduled=len(events),
                unmatched=[(e["record"], e["id"]) for e in events if not e["windows"]])


def unknown_scan(folder, fetch):
    """Reproduce stage 12's separate, pre-calibrated family holdout on a fresh capture."""
    frozen = json.loads((BUILD / "thresholds.json").read_text())
    fitted = evaluate.models()
    model_sha = hashlib.sha256(fitted[2].model_to_string().encode()).hexdigest()
    if (model_sha != frozen["without_scan_sha256"] or frozen["without_scan"]["policy"] != "combined"
            or frozen["source"]["archive"] != digest(evaluate.BASE)):
        raise ValueError("unexpected holdout model or calibration")
    thresholds = frozen["without_scan"]["thresholds"]
    with TemporaryDirectory(dir=folder) as tmp:
        path, select, _, _, _ = final_data.record("thu-scan", Path(tmp), fetch)

        def label(i):
            if event := select(i):
                return "port_scan", event

        a, b = evaluate.measure(fitted, "thu-scan", path, label, {"port_scan": 1})
    sample, = evaluate.combine([a], [b], 3, thresholds["lightgbm_immediate"])
    result = dict(sha256=model_sha, thresholds=thresholds, details=sample.details,
                  max_single=float(a.peaks[0, 3]), max_pair=float(b.peaks[0, 3]),
                  events=evaluate.outcomes(sample, thresholds, 3))
    (folder / "without-scan.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result)


def grouped_record(folder, name):
    info = json.loads((folder / f"{name}.json").read_text())
    path = folder / f"{name}.ndjson"
    if digest(path) != info["sha256"]:
        raise ValueError(f"{name}: mismatched signals")
    with path.open("rb") as src:
        return dict(info, **group(src))


def report(folder, model, names=RECORDS, weights=WEIGHTS, manifest=final_data.MANIFEST,
           release=REFINED, binaries=None, *, grouped=None):
    binaries = binaries or BUILD
    records = {name: grouped_record(folder, name) if grouped is None else grouped[name] for name in names}
    splits = model.boost.feature_importance(importance_type="split").tolist()
    data = dict(date=datetime.now().astimezone().isoformat(), release=release, records=records,
                lightgbm_splits=dict(zip(model.boost.feature_name(), splits, strict=True)),
                head=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                sha256={p.name: digest(p) for p in (weights, GROUPER, manifest,
                                                     binaries / "ml-nids-agent", binaries / "ml-nids-analyzer")},
                **summarize(records))
    target = folder / "report.json"
    target.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")
    print(target, data["seconds"], "seconds of background", data["unmatched"], "unmatched events")
    for mode, totals in data["modes"].items():
        print(mode, *(totals[k] for k in ("detected", "episodes", "extra_detections",
                                         "false_cards", "additional", "additional_per_hour")))
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--without-scan", action="store_true",
                        help="only repeat the separate stage 12 holdout using the local training cache")
    args = parser.parse_args()
    folder = BUILD / "acceptance" / datetime.now().strftime("quality-%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    if args.without_scan:
        unknown_scan(folder, args.fetch)
        return
    model = detector.load(WEIGHTS, REFINED)
    for name in RECORDS:
        extract_many({folder: (model, 26, LIMITS)}, name, folder, args.fetch)
    report(folder, model)


if __name__ == "__main__":
    main()

"""Score the same supervised candidates through the 0.16.5 Go confirmation and card logic."""
import io
import json
import os

import numpy as np

from ml import features
from ml.service import detector
from ml.training import acceptance, train

ROOT = acceptance.BUILD / "compare"
GROUPER = ROOT / "group.exe" if os.name == "nt" else acceptance.GROUPER
CLASSES = train.CLASSES
# Scale distance to 1, preserving the order of repeat and immediate thresholds.
FACTORS = (1, 0.1, 10, 100)


def thresholds(factor):
    base = detector.RELEASE["thresholds"]["lightgbm"]
    return {name: {key: 1 - factor * (1 - value) for key, value in pair.items()}
            for name, pair in base.items()}


def load_record(path, spec):
    if train.digest(path) != spec["sha256"]:
        raise ValueError(f"{path.name}: comparison checksum mismatch")
    with np.load(path, allow_pickle=False) as data:
        info = json.loads(str(data["info"]))
        x = data["x"].T.copy()
        context, isolation = data["context"], data["isolation"]
    if (any(info[key] != spec[key] for key in ("split", "name", "source_sha256", "label"))
            or info["schema"] != features.schema() or info["thresholds"] != detector.RELEASE["thresholds"]
            or info["isolation_sha256"] != detector.RELEASE["sha256"][detector.FOREST]
            or x.dtype != np.float64 or x.shape != (len(isolation), len(features.NAMES))
            or not len(x) or not np.isfinite(x).all() or (x < 0).any()
            or context.shape[0] != 11 or context.dtype != np.int64 or context[8].sum() != len(x)
            or not np.isfinite(isolation).all() or (isolation < 0).any() or (isolation > 1).any()):
        raise ValueError(f"{path.name}: invalid comparison record")
    return info, x, context, isolation


def signals(info, context, isolation, scores, predicted, factor):
    """Expand only positive or pending rows. Include rule hits during warm-up."""
    limits = thresholds(factor)
    repeat = np.array([2.] + [limits[k]["repeat"] for k in CLASSES[1:]])
    immediate = np.array([2.] + [limits[k]["immediate"] for k in CLASSES[1:]])
    eligible = context[8].astype(bool)
    light = scores >= repeat[predicted]
    include = np.array([bool(hits) for hits in info["rules"]])[context[7]]
    include[eligible] |= (isolation > 0) | light
    indices = np.cumsum(eligible) - 1
    stream = io.BytesIO()
    for j in np.flatnonzero(include):
        start, delta, batch, src, dst, proto, port, rules, ready, labelled, answered = context[:, j].tolist()
        flow = dict(interval_id=str(j), start_us=start, first_seen_us=start + delta,
                    src_ip=str(src), dst_ip=str(dst), protocol=info["protocols"][proto])
        if port >= 0:
            flow["dst_port"] = port
        label = "background" if info["label"] == "benign" else info["name"]
        row = dict(flow=flow, batch=str(batch), eligible=bool(ready),
                   label=label if labelled else "outside", rules=info["rules"][rules])
        if ready:
            i = indices[j]
            if isolation[i]:
                row["isolation"] = float(isolation[i])
            if light[i]:
                row.update(predicted=CLASSES[predicted[i]], light=float(scores[i]),
                           immediate=bool(scores[i] >= immediate[predicted[i]]),
                           prior_syns_answered=bool(answered))
        stream.write(json.dumps(row, separators=(",", ":"), allow_nan=False).encode() + b"\n")
    return stream.getvalue()


def summarize(records):
    result = acceptance.summarize(records)
    if result["unmatched"] or not result["seconds"] or not result["events"]:
        raise ValueError("incomplete attack or background evaluation")
    for mode, totals in result["modes"].items():
        classes = [row for row in totals["by_class"].values() if row["episodes"]]
        totals["macro_f1"] = sum(row["f1"] for row in classes) / len(classes)
        matrix = {name: dict.fromkeys([*CLASSES[1:], "flood", "untyped", "missed"], 0)
                  for name in CLASSES[1:]}
        for event in result["events"]:
            matrix[event["label"]][event["predictions"][mode] or "missed"] += 1
        totals["confusion"] = matrix
    return result


def evaluate(specs, predict, factors):
    groups = {f: {} for f in factors}
    confusion = np.zeros((len(CLASSES), len(CLASSES)), dtype=np.int64)
    for spec in specs:
        name = spec["name"]
        info, x, context, isolation = load_record(ROOT / "data" / (name + ".npz"), spec)
        probabilities = predict(x)
        if (probabilities.shape != (len(x), len(CLASSES)) or not np.isfinite(probabilities).all()
                or probabilities.min() < 0 or probabilities.max() > 1
                or not np.allclose(probabilities.sum(axis=1), 1)):
            raise ValueError("invalid classifier probabilities")
        predicted = probabilities.argmax(axis=1)
        scores = 1 - probabilities[:, 0]
        labelled = context[9, context[8].astype(bool)].astype(bool)
        confusion[CLASSES.index(info["label"])] += np.bincount(predicted[labelled], minlength=len(CLASSES))
        for factor in factors:
            stream = signals(info, context, isolation, scores, predicted, factor)
            grouped = acceptance.group(stream, grouper=GROUPER)
            groups[factor][name] = dict(grouped, **{k: info[k] for k in (
                "background_utc_5s", "events", "labelled_counts", "eligible")})
        print(name, len(x), "inputs", flush=True)
    return {f: dict(summarize(records), raw_window_confusion=confusion.tolist())
            for f, records in groups.items()}


def choose(calibration):
    # Test records are read only after selection. Reject all policies over the joint budget.
    valid = [f for f, report in calibration.items() if report["modes"]["RIL"]["limit_met"] is True]
    if not valid:
        return None

    def rank(f):
        stats = calibration[f]["modes"]
        return (stats["L"]["macro_f1"], stats["RIL"]["detected"], -stats["RIL"]["additional"], f == 1, -f)

    return max(valid, key=rank)

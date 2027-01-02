"""Reproducible cross-network fit. Windows needs only the numeric training file."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import numpy as np

from ml import features
from ml.training import train

BUILD = Path(__file__).resolve().parents[2] / "build"
ROOT = BUILD / "transfer"
DATA = ROOT / "training.npz"
WEIGHTS = BUILD / "models-transfer.zip"
EXTRA = ("CTU-Normal-14.pcap", "CTU-Normal-21.pcap", "capture_1w.pcap",
         "bruteforce.pcapng", "capture_flood.pcap", "capture_malariaDoS.pcap")
CONFIG = Path(__file__).with_name("transfer.json")
RELEASE = CONFIG.with_name("transfer-release.json")


def sample(name, folder, fetch):
    from ml.training import acceptance, retest

    if name not in EXTRA:
        raise ValueError("outside the training split")
    path, select, events, slots, _ = retest.record(name, folder, fetch)
    label = "benign" if slots else events[name]["label"]
    key = "background" if slots else name
    # Cap each recording before class balancing. Sample independently of model decisions.
    limit = 50_000 if slots else 25_000
    rng = np.random.default_rng(42)
    rows = np.empty((limit, len(features.NAMES)))
    count = 0
    for _, interval, _, x in acceptance.replay(path, {}):
        if x is None or select(interval) != key:
            continue
        j = count if count < limit else rng.integers(count + 1)
        if j < limit:
            rows[j] = x
        count += 1
    if not count:
        raise ValueError(f"{name}: no labelled examples")
    print(name, label, count, min(limit, count), flush=True)
    return rows[:count].copy(), label, count


def prepare(fetch):
    from ml.training import refine, retest

    ROOT.mkdir(exist_ok=True, parents=True)
    x, y, base = refine.training()
    rows, labels = [x], [y]
    audit = dict(base=base, extra={}, manifest=train.digest(retest.MANIFEST))
    for name in EXTRA:
        with TemporaryDirectory(dir=ROOT) as temp:
            values, label, count = sample(name, Path(temp), fetch)
        rows.append(values)
        labels.append(np.full(len(values), train.CLASSES.index(label), dtype=np.int32))
        audit["extra"][name] = dict(rows=len(values), available=count, label=label)
    x, y = np.concatenate(rows), np.concatenate(labels)
    audit.update(sha256=dict(x=hashlib.sha256(x).hexdigest(), y=hashlib.sha256(y).hexdigest()),
                 classes=dict(zip(train.CLASSES, np.bincount(y).tolist())), features=features.schema())
    with TemporaryDirectory(dir=ROOT) as temp:
        path = Path(temp) / DATA.name
        np.savez_compressed(path, x=x, y=y, audit=json.dumps(audit))
        path.replace(DATA)
    print(DATA, len(x), audit["classes"], audit["sha256"], flush=True)


def training(path):
    with np.load(path, allow_pickle=False) as archive:
        x, y = archive["x"], archive["y"]
        audit = json.loads(str(archive["audit"]))
    if (x.dtype != np.float64 or y.dtype != np.int32 or x.shape != (len(y), len(features.NAMES))
            or y.ndim != 1 or not np.isfinite(x).all() or (x < 0).any()
            or set(np.unique(y)) != set(range(len(train.CLASSES)))
            or audit["features"] != features.schema() or set(audit["extra"]) != set(EXTRA)
            or audit["sha256"] != dict(x=hashlib.sha256(x).hexdigest(), y=hashlib.sha256(y).hexdigest())
            or audit["classes"] != dict(zip(train.CLASSES, np.bincount(y).tolist()))):
        raise ValueError("invalid transfer training data")
    return x, y, audit


def fit(path=DATA, target=WEIGHTS, *, supplement=None, sources=None, release_path=RELEASE):
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    release = json.loads(release_path.read_text(encoding="utf-8"))
    x, y, audit = training(path)
    if audit["sha256"] != config["training"]:
        raise ValueError("unapproved training split")
    params = dict(train.BOOST, **config["boost"])
    p99 = np.quantile(x[y == 0], .99, axis=0, method="higher")
    limits = {n: float(p99[features.NAMES.index(n)]) for n in
              ("packet_count", "source_hosts", "source_ports", "service_short_tcp_per_sec", "target_packets")}
    with TemporaryDirectory(dir=target.parent) as temp:
        folder = Path(temp)
        forest, boost = train.fit(x, y, folder, params, supplement=supplement)
        if supplement is not None:
            from ml.training import slow

            rows, labels = supplement
            audit["lightgbm_supplement"] = dict(sha256=slow.digest(rows, labels), sources=sources or slow.SOURCES,
                                                 rows=len(labels), seed=42)
        files = ("isolation-forest.joblib", "lightgbm.txt")
        probe = x[np.random.default_rng(42).choice(len(x), 1024, replace=False)]
        scores = np.column_stack((-forest.score_samples(probe), boost.predict(probe, num_threads=1)))
        info = dict(classes=train.CLASSES, feature_version=features.VERSION, features=features.schema(),
                    thresholds=release["thresholds"], policy="same_class", comparison=">=",
                    confirmation_window_us=1_000_000, benign_p99=limits,
                    training=audit, system=platform.system(), python=platform.python_version(),
                    lightgbm=dict(params, rounds=train.ROUNDS), isolation_forest=train.FOREST,
                    sha256={k: train.digest(folder / k) for k in files},
                    probe_sha256=hashlib.sha256(np.round(scores, 10).tobytes()).hexdigest())
        with ZipFile(folder / target.name, "w", ZIP_DEFLATED) as z:
            for name in files:
                z.write(folder / name, name)
            z.writestr("manifest.json", json.dumps(info, indent=2))
        (folder / target.name).replace(target)
    print(target, info["sha256"], limits, "probe", info["probe_sha256"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["prepare", "train"])
    parser.add_argument("--fetch", action="store_true")
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument("--early", action="store_true", help="Use the 0.16.4 LightGBM supplement")
    variants.add_argument("--slow", action="store_true", help="Prepare or fit the supplementary LightGBM examples")
    args = parser.parse_args()
    if args.slow or args.early:
        from ml.training import slow

        if args.phase == "prepare":
            slow.prepare(args.fetch, args.early)
        else:
            slow.fit(args.early)
    elif args.phase == "prepare":
        prepare(args.fetch)
    else:
        fit()


if __name__ == "__main__":
    main()

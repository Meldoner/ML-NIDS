"""Rebuild the two feature-width experiments from development recordings only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile
import argparse
import hashlib
import json

import numpy as np

from ml import features
from ml.service import detector
from ml.training import acceptance, expanded, final_data, retest, train

BUILD = acceptance.BUILD
ROOT = BUILD / "refine"
EXTRA = ("CTU-Normal-7", "CTU-Normal-26", "general")
VALIDATION = ("CTU-Normal-18", "CTU-Normal-28", "thu-scan", "loic-udp", "hulk", "thoracic")


def background(name, fetch=False):
    """Uniform reservoir over complete, labelled benign intervals, independent of model scores."""
    if name not in EXTRA:
        raise ValueError("not a training record")
    ROOT.mkdir(exist_ok=True, parents=True)
    target = ROOT / (name + ".npz")
    size = 100_000
    data = np.empty((size, len(features.NAMES)))
    count = 0
    rng = np.random.default_rng(42)
    with TemporaryDirectory(dir=ROOT) as tmp:
        path, select, _, _, _ = final_data.record(name, Path(tmp), fetch)
        for _, i, _, x in acceptance.replay(path, {}):
            if x is None or select(i) != "background":
                continue
            j = count if count < size else rng.integers(count+1)
            if j < size:
                data[j] = x
            count += 1
        if not count:
            raise ValueError("empty background")
        x = data[:count]
        digest = hashlib.sha256(x).hexdigest()
        np.savez(Path(tmp) / target.name, x=x, sha256=digest, source=train.digest(final_data.MANIFEST))
        (Path(tmp) / target.name).replace(target)
    print(name, count, len(x), digest, flush=True)


def training():
    x, y, original = expanded.training(expanded.plan(), train.CLASSES, False)
    extra = {}
    for name in EXTRA:
        with np.load(ROOT / (name + ".npz"), allow_pickle=False) as data:
            rows = data["x"]
            if (data["source"] != train.digest(final_data.MANIFEST)
                    or hashlib.sha256(rows).hexdigest() != data["sha256"]
                    or not 0 < len(rows) <= 100_000 or rows.shape[1] != len(features.NAMES)
                    or not np.isfinite(rows).all() or (rows < 0).any()):
                raise ValueError(f"invalid development sample: {name}")
            extra[name] = rows
    inputs = np.concatenate([x, *extra.values()])
    labels = np.pad(y, (0, len(inputs)-len(y)))
    return inputs, labels, dict(original=original["sha256"], extra={k: len(v) for k, v in extra.items()},
                                rows=len(inputs), sha256=hashlib.sha256(inputs).hexdigest())


def fit():
    x, y, training_info = training()
    print(training_info, flush=True)
    p99 = np.quantile(x[y == 0], .99, axis=0, method="higher")
    for width in (22, 26):
        out = ROOT / str(width)
        out.mkdir(exist_ok=True)
        train.fit(x[:, :width].copy(), y, out, train.BOOST)
        info = dict(training=training_info, features=features.schema()[:width], classes=train.CLASSES,
                    feature_version=features.VERSION, lightgbm=dict(train.BOOST, rounds=train.ROUNDS),
                    isolation_forest=train.FOREST, purpose="development",
                    benign_p99={n: float(p99[features.NAMES.index(n)]) for n in acceptance.REFINED["benign_p99"]},
                    sha256={k: train.digest(out / k) for k in (detector.FOREST, detector.BOOST)})
        (out / "fit.json").write_text(json.dumps(info, indent=2) + "\n")
        print(width, info["sha256"], info["benign_p99"], flush=True)


def weights(width):
    return acceptance.WEIGHTS if width == 26 else ROOT / "flow-only.zip"


def checksums(width):
    return json.loads(Path(__file__).with_name("refinement.json").read_text())["sha256"][str(width)]


def bundle(width):
    out = ROOT / str(width)
    info = json.loads((out / "fit.json").read_text())
    approved = checksums(width)
    if info["sha256"] != approved or any(train.digest(out / k) != v for k, v in approved.items()):
        raise ValueError(f"{width}: weights differ from the reviewed fit")
    if width == 26 and any(info[k] != acceptance.REFINED[k] for k in ("classes", "sha256", "benign_p99")):
        raise ValueError("unexpected serving configuration")
    info.update(policy="same_class", comparison=">=", confirmation_window_us=1_000_000,
                thresholds=acceptance.LIMITS)
    with TemporaryDirectory(dir=ROOT) as tmp:
        path = Path(tmp) / weights(width).name
        with ZipFile(path, "w", ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps(info, indent=2))
            for name in approved:
                z.write(out / name, name)
        path.replace(weights(width))


def load(width):
    if width == 26:
        return detector.load(weights(width), acceptance.REFINED)
    with ZipFile(weights(width)) as z:
        info = json.loads(z.read("manifest.json"))
        if (info["policy"] != "same_class" or info["comparison"] != ">=" or info["confirmation_window_us"] != 1_000_000
                or info["thresholds"] != acceptance.LIMITS or info["features"] != features.schema()[:width]
                or info["classes"] != train.CLASSES or info["sha256"] != checksums(width)):
            raise ValueError("incompatible comparison archive")
        return detector.Detector(*(detector.load_model(z, name, checksums(width)[name])
                                   for name in (detector.FOREST, detector.BOOST)))


def check_limit(report):
    """Apply the shared hourly budget to the serving configuration after grouping."""
    hybrid = report["modes"]["RIL"]
    if report["unmatched"] or hybrid["limit_met"] is not True:
        raise ValueError(f"incomplete retest or ML budget exceeded: {hybrid['additional']} additional cards "
                         f"in {report['seconds']} seconds, unmatched: {report['unmatched']}")


def compare(test, fetch):
    from datetime import datetime

    phase = "retest" if test else "development"
    folder = ROOT / datetime.now().strftime(phase+"-%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    variants = {folder / str(w): (load(w), w, acceptance.LIMITS) for w in (22, 26)}
    manifest = retest.MANIFEST if test else final_data.MANIFEST
    names = list(retest.sources()) if test else acceptance.RECORDS
    print(folder, train.digest(manifest), train.digest(acceptance.WEIGHTS), flush=True)
    for name in names:
        acceptance.extract_many(variants, name, folder, fetch, retest.record if test else final_data.record)
    for dest, (model, width, _) in variants.items():
        release = dict(acceptance.REFINED, sha256=checksums(width), input_width=width)
        report = acceptance.report(dest, model, names, weights(width), manifest, release)
        if test and width == 26:
            check_limit(report)
        if not test:
            subset = acceptance.summarize({name: report["records"][name] for name in VALIDATION})
            (dest / "validation.json").write_text(json.dumps(subset, indent=2, allow_nan=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["train", "development", "retest"])
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    if args.phase == "train":
        for name in EXTRA:
            background(name, args.fetch)
        fit()
        for width in (22, 26):
            bundle(width)
    else:
        compare(args.phase == "retest", args.fetch)


if __name__ == "__main__":
    main()

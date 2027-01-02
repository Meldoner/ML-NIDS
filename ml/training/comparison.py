"""Reproducible, offline comparison of three classifiers, separate from the deployed release."""
import argparse
import csv
from datetime import datetime
import hashlib
from importlib.metadata import version
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from zipfile import ZIP_DEFLATED, ZipFile

import numpy as np

from ml import features
from ml.service import detector
from ml.training import comparison_metrics as metrics, slow, train, transfer

VERSION = "0.16.6"
RESERVE = 14 * 2**30
CONFIG = Path(__file__).with_name("comparison.json")
MODELS = ("lightgbm", "random_forest", "mlp")
RF = dict(n_estimators=80, max_leaf_nodes=2048, min_samples_leaf=5, max_samples=0.5,
          n_jobs=4, random_state=42)
MLP = dict(hidden_layer_sizes=(64, 32), activation="relu", solver="adam", batch_size=1024,
           max_iter=100, random_state=42, early_stopping=False, tol=1e-4, n_iter_no_change=10)


def check_space(path, size=0):
    import shutil

    if shutil.disk_usage(path).free < RESERVE + size + 32 * 2**20:
        raise OSError("insufficient free disk space for comparison and 14 GiB reserve")


def matrix():
    config = json.loads(transfer.CONFIG.read_text())
    x, y, audit = transfer.training(transfer.DATA)
    if audit["sha256"] != config["training"]:
        raise ValueError("unapproved training split")
    extra, labels = slow.supplement(slow.EARLY_DATA, early=True)
    return np.concatenate((x, extra)), np.concatenate((y, labels))


def fit(name, x, y):
    if name == "lightgbm":
        params = dict(train.BOOST, **json.loads(transfer.CONFIG.read_text())["boost"])
        model = train.classifier(x, y, params)
        return model, dict(params, rounds=train.ROUNDS)
    weights = len(y) / (len(train.CLASSES) * np.bincount(y))
    if name == "random_forest":
        from sklearn.ensemble import RandomForestClassifier

        model = RandomForestClassifier(**RF).fit(x, y, sample_weight=weights[y])
        model.n_jobs = 1
        return model, RF
    if name == "mlp":
        from sklearn.neural_network import MLPClassifier
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import FunctionTransformer, StandardScaler

        model = make_pipeline(FunctionTransformer(np.log1p), StandardScaler(), MLPClassifier(**MLP))
        model.fit(x, y, mlpclassifier__sample_weight=weights[y])
        return model, dict(MLP, preprocessing=["log1p", "StandardScaler"], iterations=model[-1].n_iter_,
                           reached_cap=model[-1].n_iter_ == MLP["max_iter"],
                           loss_curve=model[-1].loss_curve_, final_loss=float(model[-1].loss_))
    raise ValueError("unknown classifier")


def peak_memory():
    if os.name == "nt":
        import ctypes as ct

        class Counters(ct.Structure):
            _fields_ = [("cb", ct.c_uint32), ("faults", ct.c_uint32), ("peak", ct.c_size_t),
                        ("rest", ct.c_size_t * 7)]

        counters = Counters()
        counters.cb = ct.sizeof(counters)
        if not ct.windll.psapi.GetProcessMemoryInfo(ct.c_void_p(-1), ct.byref(counters), counters.cb):
            raise ct.WinError()
        return counters.peak
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def train_one(name, folder):
    import joblib

    x, y = matrix()
    print(name, "training", len(y), flush=True)
    start = time.perf_counter()
    model, params = fit(name, x, y)
    elapsed = time.perf_counter() - start
    peak = peak_memory()
    if name == "lightgbm":
        data = model.model_to_string().encode()
        predict = lambda values: model.predict(values, num_threads=1)
        filename = "lightgbm.txt"
    else:
        if model.classes_.tolist() != list(range(len(train.CLASSES))):
            raise ValueError("unexpected classifier class order")
        buf = io.BytesIO()
        joblib.dump(model, buf, compress=3)
        data = buf.getvalue()
        predict = model.predict_proba
        filename = name + ".joblib"
    check_space(folder, len(data))
    (folder / filename).write_bytes(data)
    # Same 30 batches, same order and size, warm-up excluded. End-to-end timing is separate.
    probe = x[np.random.default_rng(42).choice(len(x), 15000, replace=False)]
    predict(probe[:500])
    samples, digest = [], hashlib.sha256()
    for inputs in np.split(probe, 30):
        start = time.perf_counter_ns()
        scores = predict(inputs)
        samples.append((time.perf_counter_ns() - start) / 1e6)
        digest.update(np.round(scores, 10).tobytes())
    stats = dict(params=params, train_seconds=elapsed, train_process_peak_bytes=peak,
                 counts=dict(zip(train.CLASSES, np.bincount(y).tolist())), model_file=filename,
                 bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), probe_sha256=digest.hexdigest(),
                 predict_500_ms=dict(zip(("p50", "p95", "p99"), np.percentile(samples, [50, 95, 99]).tolist())),
                 rows_per_second=len(probe) * 1000 / sum(samples), samples_ms=samples)
    print(name, "fit seconds", round(elapsed, 2), "model bytes", len(data), flush=True)
    return predict, stats


def splits():
    rows = json.loads(CONFIG.read_text())
    seen = set()
    parts = {"calibration": [], "test": []}
    for spec in rows:
        name, digest = spec["name"], spec["source_sha256"]
        if (name in seen or digest in seen or name in slow.SOURCES or name in slow.EXTRA
                or name in transfer.EXTRA or name != Path(name).name or spec["split"] not in parts):
            raise ValueError(f"{name}: overlapping or invalid record")
        seen.update((name, digest))
        parts[spec["split"]].append(spec)
    if (set(r["label"] for r in parts["test"]) != set(train.CLASSES)
            or "benign" not in {r["label"] for r in parts["calibration"]}):
        raise ValueError("incomplete comparison split")
    return parts


def save_json(path, data):
    raw = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
    check_space(path.parent, len(raw))
    path.write_bytes(raw + b"\n")


def experiment(name, folder):
    parts = splits()
    check_space(folder)
    predict, training = train_one(name, folder)
    calibration = metrics.evaluate(parts["calibration"], predict, metrics.FACTORS)
    chosen = metrics.choose(calibration)
    # A rejected classifier still gets a diagnostic at the original thresholds.
    factor = chosen if chosen is not None else 1
    print(name, "frozen calibration factor", chosen, flush=True)
    save_json(folder / (name + "-calibration.json"), dict(chosen=chosen, reports=calibration))
    tests = metrics.evaluate(parts["test"], predict, [factor, 1] if name == "lightgbm" and factor != 1 else [factor])
    test = tests[factor]
    accepted = chosen is not None and test["modes"]["RIL"]["limit_met"] is True
    result = dict(name=name, training=training, factor=factor, thresholds=metrics.thresholds(factor),
                  calibration_pass=chosen is not None, test=test, budget_pass=accepted,
                  worker_peak_bytes=peak_memory())
    if name == "lightgbm":
        result["baseline"] = tests[1]
        result["baseline_hash_matches"] = training["sha256"] == detector.RELEASE["sha256"][detector.BOOST]
    save_json(folder / (name + ".json"), result)
    print(name, "budget", accepted, "test ML cards/hour", test["modes"]["RIL"]["additional_per_hour"], flush=True)


def summary_row(result):
    test = result["test"]
    supervised, hybrid = test["modes"]["L"], test["modes"]["RIL"]
    training = result["training"]
    return dict(model=result["name"], factor=result["factor"], budget_pass=result["budget_pass"],
                calibration_pass=result["calibration_pass"], background_s=test["seconds"],
                extra_cards=hybrid["additional"], extra_per_hour=hybrid["additional_per_hour"],
                episodes=hybrid["episodes"], rules=test["modes"]["R"]["detected"],
                detected=supervised["detected"], correct=supervised["correct"],
                macro_f1=supervised["macro_f1"], hybrid_detected=hybrid["detected"],
                hybrid_macro_f1=hybrid["macro_f1"], training_s=training["train_seconds"],
                training_peak_bytes=training["train_process_peak_bytes"], model_bytes=training["bytes"],
                rows_per_second=training["rows_per_second"], p95_ms_500=training["predict_500_ms"]["p95"])


def report(folder):
    results = [json.loads((folder / (name + ".json")).read_text(encoding="utf-8")) for name in MODELS]
    rows = [summary_row(r) for r in results]
    baseline = results[0]["baseline"]
    for result in results:
        test = result["test"]
        if (test["modes"]["RI"] != baseline["modes"]["RI"] or test["seconds"] != baseline["seconds"]
                or [e["id"] for e in test["events"]] != [e["id"] for e in baseline["events"]]):
            raise ValueError("inconsistent fixed detectors or test populations")
    check_space(folder)
    with (folder / "summary.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with (folder / "classes.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["model", "mode", "class", *results[0]["test"]["modes"]["L"]["by_class"]["dos"]])
        for result in results:
            for mode in ("L", "RIL"):
                for label, stats in result["test"]["modes"][mode]["by_class"].items():
                    writer.writerow([result["name"], mode, label, *stats.values()])
    save_json(folder / "summary.json", dict(
        version=VERSION, platform=platform.platform(), cpu=platform.processor(), logical_cpus=os.cpu_count(),
        python=platform.python_version(), packages={p: version(p) for p in ("scikit-learn", "numpy", "lightgbm")},
        features=features.schema(), classes=train.CLASSES, calibration_factors=metrics.FACTORS,
        sources_sha256=train.digest(CONFIG), go_sha256=train.digest(metrics.GROUPER),
        training_sha256=json.loads(transfer.CONFIG.read_text())["training"],
        supplemental_sha256=json.loads(slow.CONFIG.read_text())["early_sha256"],
        fixed_release=detector.RELEASE, max_extra_per_hour=1, models=rows))
    # Keep weights local. The return archive contains measurements and provenance only.
    with ZipFile(folder / "results.zip", "w", ZIP_DEFLATED) as archive:
        for path in [*sorted(folder.glob("*.json")), folder / "summary.csv", folder / "classes.csv", CONFIG]:
            archive.write(path, path.name)
    for row in rows:
        print(row["model"], "macro-F1", round(row["macro_f1"], 4), "budget", row["budget_pass"],
              "extra/h", round(row["extra_per_hour"], 3))
    print("Measurements:", folder / "results.zip", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="check inputs and Go grouping without fitting")
    parser.add_argument("--worker", choices=MODELS, help=argparse.SUPPRESS)
    parser.add_argument("--folder", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        experiment(args.worker, args.folder)
        return
    check_space(metrics.ROOT)
    if not acceptance_ready():
        raise ValueError("incompatible Go grouping binary")
    for group in splits().values():
        for spec in group:
            path = metrics.ROOT / "data" / (spec["name"] + ".npz")
            if train.digest(path) != spec["sha256"]:
                raise ValueError(f"{path.name}: comparison checksum mismatch")
    if args.verify:
        print("Verified", matrix()[0].shape, "and all comparison files")
        return
    folder = metrics.ROOT / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir()
    print("ML-NIDS", VERSION, folder, flush=True)
    for name in MODELS:
        subprocess.run([sys.executable, "-u", "-m", "ml.training.comparison", "--worker", name,
                        "--folder", str(folder)], check=True,
                       env=dict(os.environ, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1", MKL_NUM_THREADS="1"))
    report(folder)


def acceptance_ready():
    from ml.training import acceptance

    if os.name == "nt" and train.digest(metrics.GROUPER) != (metrics.ROOT / "group.sha256").read_text().strip():
        raise ValueError("unexpected Go binary checksum")
    empty = acceptance.group(b"", grouper=metrics.GROUPER)
    return set(empty["background"]) == set(acceptance.MODES) and not empty["hits"]


if __name__ == "__main__":
    main()

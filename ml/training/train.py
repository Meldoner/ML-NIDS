"""Fit the two development models and bundle the weights with their input contract."""
import argparse
import csv
import hashlib
import json
import os
import platform
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import numpy as np

from ml import features
from ml.training import prepare

CLASSES = ["benign", "brute_force", "dos", "port_scan", "ddos"]
FOREST = dict(n_estimators=100, random_state=42, n_jobs=1)
BOOST = dict(objective="multiclass", num_class=len(CLASSES), learning_rate=0.1, num_leaves=15,
             seed=42, num_threads=4, deterministic=True, force_col_wise=True, verbosity=-1)
ROUNDS = 60
# Absolute service load varied sharply between MQTT networks. Preserve the v2
# input order and the full Isolation Forest input, but forbid these splits.
EXCLUDED_SPLITS = {"service_short_tcp_per_sec", "target_packets"}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_training(folder):
    # The reference binds both CSVs, including label order, to the verified dev split.
    report = json.loads((folder / "report.json").read_text())
    reference = json.loads(prepare.SOURCES.with_name("training.json").read_text())
    schema = [{k: f[k] for k in ("name", "type")} for f in report["fields"]]
    if (report != reference or report["split"] != "dev" or report["feature_version"] != features.VERSION
            or schema != features.schema() or set(report["classes"]) != set(CLASSES)):
        raise ValueError("unexpected development report or feature version")
    for name in ("features.csv", "labels.csv"):
        if digest(folder / name) != report["sha256"][name]:
            raise ValueError(f"training checksum mismatch: {name}")
    with (folder / "features.csv").open(newline="") as f:
        if next(csv.reader(f)) != features.NAMES:
            raise ValueError("invalid feature order")
        x = np.loadtxt(f, delimiter=",", ndmin=2)
    with (folder / "labels.csv").open(newline="") as f:
        y = np.array([CLASSES.index(r["label"]) for r in csv.DictReader(f)])
    if (x.shape != (report["rows"], len(features.NAMES)) or len(x) != len(y) or
            not np.isfinite(x).all() or (x < 0).any() or set(y) != set(range(len(CLASSES)))):
        raise ValueError("invalid training matrix")
    return x, y, report


def classifier(x, y, params):
    import lightgbm as lgb

    weights = len(y) / (params["num_class"] * np.bincount(y))
    data = lgb.Dataset(x, label=y, feature_name=features.NAMES[:x.shape[1]], weight=weights[y])
    return lgb.train(params, data, num_boost_round=ROUNDS)


def fit(x, y, output, params, *, supplement=None):
    # Spawned replay workers do not need to load the model libraries.
    import joblib
    import lightgbm as lgb
    from sklearn.ensemble import IsolationForest

    normal = x[y == CLASSES.index("benign")]
    forest = IsolationForest(**FOREST).fit(normal)
    if supplement is not None:
        # Only the supervised training set changes. Keep the forest baseline fixed.
        extra, labels = supplement
        x, y = np.concatenate((x, extra)), np.concatenate((y, labels))
    boost = classifier(x, y, params)
    tree_path, boost_path = output / "isolation-forest.joblib", output / "lightgbm.txt"
    joblib.dump(forest, tree_path, compress=3)
    boost_path.write_text(boost.model_to_string(), encoding="utf-8", newline="\n")
    # Read back only files just created in our private temporary directory.
    restored = joblib.load(tree_path)
    reloaded = lgb.Booster(model_str=boost_path.read_text(encoding="utf-8"))
    sample = x[:32]
    np.testing.assert_allclose(restored.score_samples(sample), forest.score_samples(sample))
    np.testing.assert_allclose(reloaded.predict(sample), boost.predict(sample))
    return restored, reloaded


def run(fetch=False, control_only=False, expanded=False, workers=1):
    from ml.training import external, download

    build = prepare.BUILD
    extra = None
    params = BOOST.copy()
    if expanded and not control_only:
        from ml.training import expanded as dataset

        spec = dataset.plan()
        if fetch:
            dataset.check_space(spec)
        x, y, training = dataset.training(spec, CLASSES, fetch, workers)
        params["feature_contri"] = [int(name not in EXCLUDED_SPLITS) for name in features.NAMES]
        name = "models-86gb-mqtt.zip"
        extra = spec["extra_agentic_checks"]
    else:
        print("CIC-IDS2017: preparing verified development data", flush=True)
        prepare.prepare(fetch)
        x, y, report = read_training(build / "training")
        training = dict(source="CIC-IDS2017", split="dev", classes=report["classes"], sha256=report["sha256"])
        name = "control-models.zip" if control_only else "models.zip"
    print(f"Training Isolation Forest and LightGBM on CPU ({len(x)} rows)", flush=True)
    with TemporaryDirectory(dir=build) as temp:
        out = Path(temp)
        models = fit(x, y, out, params)
        audits = {} if control_only else external.audit(models, CLASSES, fetch, extra)
        manifest = {
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "purpose": "development", "thresholds": None, "classes": CLASSES,
            "feature_version": features.VERSION, "features": features.schema(),
            "training": training,
            "isolation_forest": dict(FOREST, training_class="benign", score="-score_samples"),
            "lightgbm": dict(params, rounds=ROUNDS, weighting="balanced", score="1 - P(benign)"),
            "python": platform.python_version(),
            "packages": {k: version(k) for k in ("lightgbm", "scikit-learn", "joblib", "numpy", "scipy")},
            "sha256": {file.name: digest(file) for file in out.iterdir()},
            "sources_sha256": digest(download.MANIFEST) if audits else None,
            "external_checks": audits,
        }
        with ZipFile(out / name, "w", ZIP_DEFLATED) as bundle:
            bundle.writestr("manifest.json", json.dumps(manifest, indent=2, allow_nan=False))
            for file in manifest["sha256"]:
                bundle.write(out / file, file)
        (out / name).replace(build / name)
    print(f"Result: {build / name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Download missing verified inputs")
    parser.add_argument("--expanded", action="store_true", help="Train on the 86 GB selection")
    parser.add_argument("--workers", type=int, default=min(6, max(1, (os.cpu_count() or 1) // 2)),
                        help="Maximum simultaneous episodes during expanded data preparation")
    parser.add_argument("--plan", action="store_true", help="Show expanded input sizes without downloading data")
    parser.add_argument("--control-only", action="store_true", help="Run the small CIC-IDS2017 control only")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    if args.plan:
        from ml.training.expanded import plan

        plan()
        print(f"Maximum simultaneous episodes: {args.workers}")
    else:
        run(args.fetch, args.control_only, args.expanded, args.workers)

"""Measure repetition in the supervised split. Optionally try deduplication on calibration only."""
import argparse
from contextlib import redirect_stdout
import json
import sys

import numpy as np

from ml.training import comparison as run


def inspect(x, y):
    # Compare complete float64 vectors byte for byte. Never merge labels or reorder the retained rows.
    keys = np.ascontiguousarray(x).view(f"V{x.shape[1] * x.itemsize}").ravel()
    unique, group = np.unique(keys, return_inverse=True)
    _, keep = np.unique(group * len(run.train.CLASSES) + y, return_index=True)
    keep.sort()
    conflict = np.bincount(group[keep]) > 1
    classes = {}
    for i, label in enumerate(run.train.CLASSES):
        mask = y == i
        classes[label] = dict(rows=int(mask.sum()), distinct=int(mask[keep].sum()),
                              shared_rows=int(conflict[group[mask]].sum()))
    return dict(rows=len(y), distinct=len(unique), shared=int(conflict.sum()),
                shared_rows=int(conflict[group].sum()), retained=len(keep), classes=classes), keep


def calibrate(x, y):
    model, _ = run.fit("lightgbm", x, y)
    with redirect_stdout(sys.stderr):
        report = run.metrics.evaluate(run.splits()["calibration"],
                                      lambda rows: model.predict(rows, num_threads=1), [1])[1]
    light, hybrid = report["modes"]["L"], report["modes"]["RIL"]
    return dict(episodes=light["episodes"], correct=light["correct"], macro_f1=light["macro_f1"],
                hybrid_detected=hybrid["detected"], background_s=report["seconds"],
                additional=hybrid["additional"], limit_met=hybrid["limit_met"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deduplicate", action="store_true", help="compare two fits at the fixed release thresholds")
    args = parser.parse_args()
    x, y = run.matrix()
    audit, keep = inspect(x, y)
    if args.deduplicate:
        audit["original"] = calibrate(x, y)
        audit["one_per_label_and_vector"] = calibrate(x[keep], y[keep])
    print(json.dumps(audit, indent=2))

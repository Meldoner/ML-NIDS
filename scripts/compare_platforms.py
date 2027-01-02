"""Cross-check two offline comparison reports. Never extract files or load model weights."""
import argparse
import json
from pathlib import Path
from zipfile import ZipFile

from ml.training import comparison as run


def check_split(report, specs):
    expected = {(s["name"], s["label"]) for s in specs if s["label"] != "benign"}
    profiles = {s["name"] for s in specs if s["label"] == "benign"}
    events = report["events"]
    hybrid = report["modes"]["RIL"]
    background = hybrid["by_profile"]
    if (report["unmatched"] or len(events) != len(expected) or hybrid["episodes"] != len(expected)
            or {(e["record"], e["label"]) for e in events} != expected or set(background) != profiles):
        raise ValueError("unexpected episodes or background profiles")
    seconds = extra = 0
    for row in background.values():
        n, cards = row["seconds"], row["additional"]
        if type(n) is not int or n <= 0 or n % 5 or type(cards) is not int or not 0 <= cards <= row["cards"]:
            raise ValueError("invalid background counts")
        seconds += n
        extra += cards
    if (not seconds or seconds != report["seconds"] or extra != hybrid["additional"]
            or extra * 3600 / seconds != hybrid["additional_per_hour"]
            or (extra * 3600 <= seconds) is not hybrid["limit_met"]):
        raise ValueError("inconsistent joint ML budget")


def read(path, platform):
    parts = run.splits()
    with ZipFile(path) as archive:
        def data(name):
            entry = archive.getinfo(name + ".json")
            if entry.file_size > 2**20 or archive.namelist().count(entry.filename) != 1:
                raise ValueError("oversized or duplicate report")
            return archive.read(entry)

        summary = json.loads(data("summary"))
        expected = dict(version=run.VERSION, sources_sha256=run.train.digest(run.CONFIG),
                        training_sha256=json.loads(run.transfer.CONFIG.read_text())["training"],
                        supplemental_sha256=json.loads(run.slow.CONFIG.read_text())["early_sha256"],
                        features=run.features.schema(), classes=run.train.CLASSES, fixed_release=run.detector.RELEASE,
                        calibration_factors=list(run.metrics.FACTORS), max_extra_per_hour=1)
        if (not summary["platform"].startswith(platform + "-") or data("comparison") != run.CONFIG.read_bytes()
                or any(summary[k] != v for k, v in expected.items())):
            raise ValueError(f"{platform}: unexpected experiment or inputs")
        models = {}
        for name in run.MODELS:
            result = json.loads(data(name))
            calibration = json.loads(data(name + "-calibration"))
            reports = {f: calibration["reports"][str(f)] for f in run.metrics.FACTORS}
            for report in reports.values():
                check_split(report, parts["calibration"])
            check_split(result["test"], parts["test"])
            chosen = run.metrics.choose(reports)
            factor = chosen if chosen is not None else 1
            accepted = chosen is not None and result["test"]["modes"]["RIL"]["limit_met"]
            if (result["name"] != name or chosen != calibration["chosen"] or factor != result["factor"]
                    or result["thresholds"] != run.metrics.thresholds(factor)
                    or result["calibration_pass"] is not (chosen is not None) or result["budget_pass"] is not accepted):
                raise ValueError(f"{name}: inconsistent calibration or budget")
            models[name] = dict(result, calibration=calibration)
        if summary["models"] != [run.summary_row(r) for r in models.values()]:
            raise ValueError("inconsistent summary")
    return summary, models


def compare(windows, linux):
    win, a = read(windows, "Windows")
    lin, b = read(linux, "Linux")
    if any(win[k] != lin[k] for k in ("python", "packages")):
        raise ValueError("different Python or package versions")
    checks = {}
    reference = b["lightgbm"]["test"]["modes"]["RI"]
    calibration_reference = b["lightgbm"]["calibration"]["reports"]["1"]["modes"]["RI"]
    for name in run.MODELS:
        w, l = a[name], b[name]
        for result in (w, l):
            if (result["test"]["modes"]["RI"] != reference
                    or any(t["modes"]["RI"] != calibration_reference for t in result["calibration"]["reports"].values())
                    or result["training"]["counts"] != b["lightgbm"]["training"]["counts"]):
                raise ValueError("different reference detectors or training counts")
        # MLP also stores measured losses and the stopping point in params.
        outcomes = {"loss_curve", "final_loss", "iterations", "reached_cap"}
        params = [{k: v for k, v in r["training"]["params"].items() if k not in outcomes} for r in (w, l)]
        if params[0] != params[1]:
            raise ValueError(f"{name}: different training parameters")
        checks[name] = dict(same_weights=w["training"]["sha256"] == l["training"]["sha256"],
                            same_probe=w["training"]["probe_sha256"] == l["training"]["probe_sha256"],
                            same_calibration=w["calibration"] == l["calibration"], same_test=w["test"] == l["test"],
                            budget_both=w["budget_pass"] and l["budget_pass"])
    sha = run.detector.RELEASE["sha256"][run.detector.BOOST]
    matches = all(m["lightgbm"]["training"]["sha256"] == sha and m["lightgbm"]["factor"] == 1 for m in (a, b))
    return dict(checks=checks, lightgbm_matches_release=matches, windows=win["models"], linux=lin["models"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("windows", type=Path)
    parser.add_argument("linux", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.windows, args.linux), indent=2, allow_nan=False))

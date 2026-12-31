"""Re-evaluate the stage 15 release on the same local retest PCAPs (Linux, Go)."""
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import argparse
import json
import os
import shutil
import subprocess

from ml.service import detector
from ml.training import acceptance, final_data, retest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", action="store_true", help="repeat the original nine-record comparison")
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    root = acceptance.BUILD.parent
    weights = acceptance.BUILD / "models-calibrated.zip"
    dest = acceptance.BUILD / "refine" / datetime.now().strftime("previous-%Y%m%d-%H%M%S-%f")
    dest.mkdir(parents=True)
    with TemporaryDirectory(dir=dest) as folder:
        work = Path(folder)
        archive = work / "source.zip"
        subprocess.run(["git", "archive", "-o", archive, "9ff4572", "go.mod", "go.sum", "cmd/analyzer",
                        "internal", "ml/service/release.json"], cwd=root, check=True)
        with ZipFile(archive) as src:
            src.extractall(work)
        shutil.copy(root / "cmd/analyzer/acceptance_test.go", work / "cmd/analyzer")
        (work / "build").mkdir()
        (work / "build/go").symlink_to(root / "build/go", target_is_directory=True)
        (work / "ml-nids-agent").symlink_to(root / "build/ml-nids-agent")
        for command, name in [(["build"], "ml-nids-analyzer"), (["test", "-c"], "rules.test")]:
            subprocess.run(["go", *command, "-mod=readonly", "-trimpath", "-o", name, "./cmd/analyzer"],
                           cwd=work, env=dict(os.environ, CGO_ENABLED="0"), check=True)
        # Use the same agent, offline selection, feature projection and metrics for both releases.
        acceptance.BUILD, acceptance.GROUPER = work, work / "rules.test"
        release = json.loads((work / "ml/service/release.json").read_text())
        with ZipFile(weights) as z:
            model = detector.Detector(*(detector.load_model(z, name, release["sha256"][name])
                                        for name in (detector.FOREST, detector.BOOST)))
        old = release["thresholds"]
        bounds = dict(repeat=old["lightgbm"], immediate=old["lightgbm_immediate"])
        limits = dict(isolation_forest=old["isolation_forest"],
                      lightgbm=dict.fromkeys(release["classes"][1:], bounds))
        dataset = final_data if args.development else retest
        names = acceptance.RECORDS if args.development else list(retest.sources())
        for name in names:
            acceptance.extract_many({dest: (model, 26, limits)}, name, dest, args.fetch, dataset.record)
        acceptance.report(dest, model, names, weights, dataset.MANIFEST, dict(release, analyzer="9ff4572"))


if __name__ == "__main__":
    main()

"""Pack the offline Windows comparison, with the actual Go card grouper."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/ml-nids-compare-0.16.6-win-x64-py313.zip"
RESERVE = 14 * 2**30
FILES = (
    "LICENSE", "scripts/captures.py", "tools/training-requirements.txt", "tools/model-requirements.txt",
    "ml/features.py", "ml/service/detector.py", "ml/service/release.json",
    "build/python/nids/v1/predict_pb2.py", "build/python/nids/v1/predict_pb2_grpc.py",
    "build/transfer/training.npz", "build/slow/early.npz",
    *("ml/training/" + name for name in (
        "acceptance.py", "comparison.py", "comparison_metrics.py", "comparison.json", "train.py",
        "transfer.py", "transfer.json", "slow.py", "slow.json", "refined-release.json", "prepare.py",
        "evaluate.py", "download.py", "expanded.py", "external.py", "validation.py", "final_data.py")),
)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def build_grouper(dest):
    # Compile only the offline test entry point, omitting unrelated Linux-only storage fixtures.
    folder = ROOT / "cmd/analyzer"
    env = dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0")
    ram = Path("/dev/shm")
    use_ram = ram.is_dir() and os.access(ram, os.W_OK) and shutil.disk_usage(ram).free >= 2**30
    if not use_ram and shutil.disk_usage(dest.parent).free < RESERVE + 2**30:
        raise OSError("insufficient space for Go compilation and 14 GiB reserve")
    with TemporaryDirectory(dir=ram if use_ram else dest.parent) as temp:
        env.update(GOTMPDIR=temp, GOCACHE=str(Path(temp) / "cache"))
        sources = subprocess.check_output(["go", "list", "-mod=readonly", "-f", '{{join .GoFiles " "}}', "."],
                                          cwd=folder, env=env, text=True).split()
        subprocess.run(["go", "test", "-c", "-mod=readonly", "-trimpath", "-ldflags=-s -w",
                        "-o", dest, *sources, "acceptance_test.go"], cwd=folder, env=env, check=True)


def pack():
    files = list(FILES)
    for spec in json.loads((ROOT / "ml/training/comparison.json").read_text()):
        path = "build/compare/data/" + spec["name"] + ".npz"
        if digest(ROOT / path) != spec["sha256"]:
            raise ValueError(f"{path}: unexpected comparison data")
        files.append(path)
    size = sum((ROOT / path).stat().st_size for path in files)
    if shutil.disk_usage(OUT.parent).free < RESERVE + size + 64 * 2**20:
        raise OSError("insufficient free disk space for package and 14 GiB reserve")
    with TemporaryDirectory(dir=OUT.parent) as tmp:
        binary = Path(tmp) / "group.exe"
        build_grouper(binary)
        target = Path(tmp) / OUT.name
        with ZipFile(target, "w", ZIP_DEFLATED) as z:
            for name in files:
                z.write(ROOT / name, name)
            z.write(binary, "build/compare/group.exe")
            z.writestr("build/compare/group.sha256", digest(binary))
            z.write(ROOT / "docs/experiments/windows-compare.md", "README.md")
            command = (ROOT / "tools/compare.cmd").read_text().replace("\n", "\r\n")
            z.writestr("compare.cmd", command)
        with ZipFile(target) as z:
            if z.testzip() is not None:
                raise ValueError("comparison archive verification failed")
        target.replace(OUT)
    print(OUT, OUT.stat().st_size, "bytes", digest(OUT))


if __name__ == "__main__":
    pack()

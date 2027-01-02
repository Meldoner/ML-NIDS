"""Package the two Windows binaries and just the files needed for offline training."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build/win-amd64"
OUTPUT = ROOT / "build/ml-nids-training-win-x64-py313-86gb-mqtt.zip"
TRANSFER = ROOT / "build/ml-nids-transfer-win-x64-py313.zip"
EARLY = ROOT / "build/ml-nids-early-win-x64-py313.zip"
SLOW = ROOT / "build/ml-nids-slow-win-x64-py313.zip"


def pack_transfer(*, slow=False, early=False):
    """Re-fit from the verified v2 matrix. No agent, raw PCAPs or external source downloads."""
    data = ROOT / "build/transfer/training.npz"
    if not data.is_file():
        raise FileNotFoundError("Run python -m ml.training.transfer prepare first")
    command = (ROOT / "tools/train.cmd").read_text()
    original = "ml.training.train --fetch --expanded"
    if command.count(original) != 1:
        raise ValueError("unexpected Windows entry point")
    target = EARLY if early else SLOW if slow else TRANSFER
    flag = " --early" if early else " --slow" if slow else ""
    extra = "build/slow/early.npz" if early else "build/slow/supplement.npz"
    if flag and not (ROOT / extra).is_file():
        raise FileNotFoundError(f"Run python -m ml.training.transfer prepare{flag} first")
    command = command.replace(original, "ml.training.transfer train" + flag)
    with ZipFile(target, "w", ZIP_DEFLATED) as z:
        for name in ("LICENSE", "scripts/captures.py", "tools/training-requirements.txt",
                     "tools/model-requirements.txt", "ml/features.py", "ml/training/prepare.py",
                     "ml/training/train.py", "ml/training/transfer.py", "ml/training/transfer.json",
                     "ml/training/transfer-release.json",
                     "build/python/nids/v1/predict_pb2.py", "build/transfer/training.npz"):
            z.write(ROOT / name, name)
        if early:
            z.write(ROOT / "ml/service/release.json", "ml/service/release.json")
        if flag:
            for name in ("ml/training/slow.py", "ml/training/slow.json", extra):
                z.write(ROOT / name, name)
        readme = "windows-early.md" if early else "windows-slow.md" if slow else "windows-transfer.md"
        z.write(ROOT / "docs/experiments" / readme, "README.md")
        z.writestr("train.cmd", command.replace("\n", "\r\n"))
    print(target)


def pack():
    with ZipFile(OUTPUT, "w", ZIP_DEFLATED) as z:
        for name in ("ml-nids-agent.exe", "ml-nids-analyzer.exe", "python/nids/v1/predict_pb2.py"):
            z.write(BIN / name, "build/" + name)
        for name in ("LICENSE", "scripts/captures.py", "tools/training-requirements.txt",
                     "tools/model-requirements.txt", "ml/features.py", "ml/training/prepare.py",
                     "ml/training/download.py", "ml/training/external.py", "ml/training/train.py",
                     "ml/training/expanded.py"):
            z.write(ROOT / name, name)
        for name in ("cic2017", "python-baseline", "training-sources", "training", "external-sources",
                     "expanded-sources"):
            path = f"docs/experiments/{name}.json"
            z.write(ROOT / path, path)
        z.write(ROOT / "docs/experiments/windows-training.md", "README.md")
        z.writestr("train.cmd", (ROOT / "tools/train.cmd").read_text().replace("\n", "\r\n"))
    print(OUTPUT)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--transfer", action="store_true")
    options.add_argument("--slow", action="store_true")
    options.add_argument("--early", action="store_true")
    args = parser.parse_args()
    if args.transfer or args.slow or args.early:
        pack_transfer(slow=args.slow, early=args.early)
    else:
        pack()

"""Package the two Windows binaries and just the files needed for offline training."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build/win-amd64"
OUTPUT = ROOT / "build/ml-nids-training-win-x64-py313-86gb-mqtt.zip"
TRANSFER = ROOT / "build/ml-nids-transfer-win-x64-py313.zip"
SLOW = ROOT / "build/ml-nids-slow-win-x64-py313.zip"


def pack_transfer(*, slow=False):
    """Re-fit from the verified v2 matrix. No agent, raw PCAPs or external source downloads."""
    data = ROOT / "build/transfer/training.npz"
    if not data.is_file():
        raise FileNotFoundError("Run python -m ml.training.transfer prepare first")
    command = (ROOT / "tools/train.cmd").read_text()
    original = "ml.training.train --fetch --expanded"
    if command.count(original) != 1:
        raise ValueError("unexpected Windows entry point")
    target = SLOW if slow else TRANSFER
    if slow and not (ROOT / "build/slow/supplement.npz").is_file():
        raise FileNotFoundError("Run python -m ml.training.transfer prepare --slow first")
    command = command.replace(original, "ml.training.transfer train" + (" --slow" if slow else ""))
    with ZipFile(target, "w", ZIP_DEFLATED) as z:
        for name in ("LICENSE", "scripts/captures.py", "tools/training-requirements.txt",
                     "tools/model-requirements.txt", "ml/features.py", "ml/training/prepare.py",
                     "ml/training/train.py", "ml/training/transfer.py", "ml/training/transfer.json",
                     "ml/training/transfer-release.json",
                     "build/python/nids/v1/predict_pb2.py", "build/transfer/training.npz"):
            z.write(ROOT / name, name)
        if slow:
            for name in ("ml/training/slow.py", "ml/training/slow.json", "build/slow/supplement.npz"):
                z.write(ROOT / name, name)
        readme = "windows-slow.md" if slow else "windows-transfer.md"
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
    args = parser.parse_args()
    if args.transfer or args.slow:
        pack_transfer(slow=args.slow)
    else:
        pack()

"""Package the two Windows binaries and just the files needed for offline training."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build/win-amd64"
OUTPUT = ROOT / "build/ml-nids-training-win-x64-py313-86gb-mqtt.zip"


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
    pack()

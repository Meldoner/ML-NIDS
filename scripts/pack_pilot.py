"""Pack a reviewed source inventory and the two verified 0.16.7 demo inputs."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import shutil
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.16.7"
NAME = "ml-nids-pilot-" + VERSION
RESERVE = 14 * 2**30
INPUTS = {
    "build/models-early.zip": "6e9dec0419f4b299fd8f0c44fd1f7a6c39a67d86f8e1b0db1a8466311cc5e276",
    "data/baseline/training-fri-scan.pcapng": "831cd69ac6bf8aec8e94aee15e9e2fb191b07d1be5e0712141f90eca95f2ad51",
}
REQUIRED = {"Makefile", "README.md", "docs/pilot.md", "ml/service/release.json",
            "deploy/compose/compose.yaml", "tools/check.Dockerfile", "tools/check.Dockerfile.dockerignore"}
FILES = {"LICENSE", "Makefile", "README.md", "go.mod", "go.sum", "pytest.ini", ".gitignore",
         ".github/workflows/check.yml", "deploy/systemd/agent.env.example"}
TYPES = {
    "cmd": ".go", "internal": ".go", "contracts": ".json .yaml .proto", "migrations": ".sql",
    "ml": ".py .json", "scripts": ".py .sh", "tests": ".py .go .json .csv",
    "web": ".html .css .json .ts .tsx", "deploy": ".yaml .yml .json .conf .service .sh",
    "tools": ".Dockerfile .dockerignore .cmd .lock .txt", "docs": ".md .puml .svg .png .html .json",
}


def source(root, name):
    path = root / name
    parts = Path(name).parts
    if (not parts or path.resolve() != path or path.relative_to(root).as_posix() != name
            or not path.is_file() or "\\" in name or "\n" in name or "\r" in name):
        raise ValueError(f"invalid release path: {name}")
    if name not in FILES and name not in INPUTS:
        if (path.suffix not in TYPES.get(parts[0], "").split()
                or any(p.startswith(".") or p in ("node_modules", "__pycache__") for p in parts)):
            raise ValueError(f"unexpected release file: {name}")
    return path


def pack(root, names):
    if not REQUIRED.issubset(names) or len(set(names)) != len(names) or set(names).intersection(INPUTS):
        raise ValueError("incomplete or duplicate source inventory")
    if f"NIDS_VERSION ?= {VERSION}" not in (root / "Makefile").read_text().splitlines():
        raise ValueError("different release version")
    paths = {name: source(root, name) for name in sorted([*names, *INPUTS])}
    out = root / "build" / (NAME + ".tar.gz")
    needed = sum(p.stat().st_size + 2048 for p in paths.values()) + 8 * 2**20
    if shutil.disk_usage(out.parent).free < RESERVE + needed:
        raise OSError("insufficient space to keep 14 GiB free")

    def add(archive, name, data, mode=0o644):
        info = tarfile.TarInfo(f"{NAME}/{name}")
        info.size, info.mode = len(data), mode
        archive.addfile(info, io.BytesIO(data))

    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        target = Path(temp) / out.name
        sums = []
        with target.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as archive:
                for name, path in paths.items():
                    data = path.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    if name in INPUTS and digest != INPUTS[name]:
                        raise ValueError(f"unapproved demo input: {name}")
                    sums.append(f"{digest}  {name}\n")
                    add(archive, name, data, 0o755 if path.stat().st_mode & 0o111 else 0o644)
                add(archive, "SHA256SUMS", "".join(sums).encode())
        checksum = hashlib.sha256(target.read_bytes()).hexdigest()
        if out.exists() and out.read_bytes() != target.read_bytes():
            raise FileExistsError(f"preserve the previous archive before rebuilding: {out}")
        target.replace(out)
        out.with_name(out.name + ".sha256").write_text(f"{checksum}  {out.name}\n")
    return out, checksum


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, help="reviewed list of source paths, one per line")
    args = parser.parse_args()
    path, checksum = pack(ROOT, args.inventory.read_text(encoding="utf-8").splitlines())
    print(path, checksum)

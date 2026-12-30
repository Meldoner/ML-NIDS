"""Verify the development captures for offline Go experiments."""

import argparse
import hashlib
import json
import re
from datetime import datetime
from itertools import combinations
from pathlib import Path

import requests


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/experiments/cic2017.json"
CACHE = ROOT / "data/baseline"
MIRROR = "https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve"
HEADER = 92  # Section and interface blocks of these five PCAPNG files


def epoch(value):
    if not value.endswith("Z"):
        raise ValueError(f"Expected UTC: {value}")
    return datetime.fromisoformat(value[:-1] + "+00:00").timestamp()


def validate(episodes):
    if not episodes:
        raise ValueError("Empty manifest")
    for row in episodes:
        if not re.fullmatch(r"[a-z0-9-]+", row["episode"]):
            raise ValueError("Invalid episode name")
        if not re.fullmatch(r"[a-zA-Z-]+\.pcap", row["file"]):
            raise ValueError("Invalid source name")
        if row["split"] not in {"dev", "validation", "test"}:
            raise ValueError("Invalid split")
        if row["label"] not in {"benign", "background"} and not all(
            row.get(k) for k in ("src_ip", "dst_ip", "protocol")
        ):
            raise ValueError("Missing episode endpoints")
        if epoch(row["start"]) >= epoch(row["end"]):
            raise ValueError("Empty time interval")
        if row["offset"] < HEADER or not 0 < row["length"] <= 16 * 1024**2:
            raise ValueError("Invalid byte range")
        if not re.fullmatch(r"[a-f0-9]{64}", row["sha256"]):
            raise ValueError("Missing or invalid checksum")
    for a, b in combinations(episodes, 2):
        if a["episode"] == b["episode"] or a["sha256"] == b["sha256"]:
            raise ValueError("Duplicate episode or capture")
        if max(epoch(a["start"]), epoch(b["start"])) < min(epoch(a["end"]), epoch(b["end"])):
            raise ValueError("Overlapping observation windows")
        if a["file"] == b["file"] and max(a["offset"], b["offset"]) < min(
            r["offset"] + r["length"] for r in (a, b)
        ):
            raise ValueError("Overlapping packet ranges")


def byte_range(url, start, length):
    span = f"{start}-{start + length - 1}"
    headers = {"Range": f"bytes={span}", "Accept-Encoding": "identity"}
    with requests.get(url, headers=headers, stream=True, timeout=(10, 60)) as response:
        response.raise_for_status()
        if response.status_code != 206 or not response.headers.get("Content-Range", "").startswith(
            f"bytes {span}/"
        ):
            raise ValueError(f"Server did not confirm requested byte range {span}")
        data = response.raw.read(length + 1)
        if len(data) != length:
            raise ValueError(f"Incomplete or oversized range {span}")
        return data


def sample(row, revision, fetch):
    path = CACHE / (row["episode"] + ".pcapng")
    if path.exists():
        data = path.read_bytes()
    elif fetch:
        url = f"{MIRROR}/{revision}/pcap/{row['file']}"
        data = byte_range(url, 0, HEADER) + byte_range(url, row["offset"], row["length"])
    else:
        raise FileNotFoundError(f"{path} missing. Run the capture preparation command with --fetch")
    if len(data) != HEADER + row["length"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {path}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(data)
    return path


def digest(records):
    encoded = json.dumps(records, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def development():
    manifest = json.loads(MANIFEST.read_text())
    validate(manifest["episodes"])
    reference = json.loads(MANIFEST.with_name("python-baseline.json").read_text())
    if digest(manifest) != reference["manifest_sha256"]:
        raise ValueError("The manifest changed since the baseline")
    return {
        row["episode"]: (row, manifest["revision"], reference["episodes"][row["episode"]])
        for row in manifest["episodes"] if row["split"] == "dev"
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Download missing development slices")
    args = parser.parse_args()
    for row, revision, _ in development().values():
        print(sample(row, revision, args.fetch))


if __name__ == "__main__":
    main()

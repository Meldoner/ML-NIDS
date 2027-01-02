"""Fresh, independently labelled profiles for the stage 16 retest."""
from pathlib import Path
import json
import shutil
import struct
from tempfile import TemporaryDirectory
from zipfile import ZipFile, is_zipfile

import requests

from ml.training import download, expanded, final_data, prepare
from scripts import captures

MANIFEST = final_data.MANIFEST.with_name("retest-sources.json")
ROOT = download.CACHE / "retest"


def fetch_capture(name, row, fetch, root=None, *, reserve=0):
    root = root or ROOT
    path = root / name
    if not path.exists() and fetch:
        root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=root) as temp:
            data = Path(temp) / "download"
            with requests.get(row["url"], stream=True, timeout=(15, 120)) as response, data.open("wb") as out:
                response.raise_for_status()
                for block in response.iter_content(2**20):
                    out.write(block)
                    if out.tell() > row["bytes"] + 2**20:
                        raise ValueError("unexpected download size")
            if is_zipfile(data):
                if shutil.disk_usage(root).free < reserve + row["bytes"] + 32 * 2**20:
                    raise OSError(f"{name}: insufficient free space for extraction and reserve")
                unpacked = Path(temp) / "capture"
                with ZipFile(data) as archive:
                    entry, = archive.infolist()
                    if entry.file_size != row["bytes"] or Path(entry.filename).name != name:
                        raise ValueError("unexpected archive")
                    with archive.open(entry) as src, unpacked.open("wb") as out:
                        shutil.copyfileobj(src, out)
                data = unpacked
            download.verify(data, row)
            data.replace(path)
    download.verify(path, row)
    return path


def ethernet(source, target, seconds=None, *, raw_ip=False):
    """Wrap SLL v1 or raw IP packets for replay. Preserve times and network bytes."""
    with source.open("rb") as src, target.open("wb") as out:
        header = src.read(24)
        if header[:4] != bytes.fromhex("d4c3b2a1") or header[20:] != struct.pack("<I", 101 if raw_ip else 113):
            raise ValueError("unexpected PCAP link type or endianness")
        snap = struct.unpack_from("<I", header, 16)[0]
        out.write(header[:16] + struct.pack("<II", snap + 14 if raw_ip else snap, 1))
        start = None
        while raw := src.read(16):
            sec, us, size, wire = struct.unpack("<4I", raw)
            if not (1 if raw_ip else 16) <= size <= min(wire, 262144) or us >= 1_000_000:
                raise ValueError("invalid packet")
            at = sec*1_000_000 + us
            if start is None:
                start = at
            if seconds and at >= start + seconds*1_000_000:
                return target
            packet = src.read(size)
            if len(packet) != size:
                raise ValueError("truncated packet")
            if raw_ip:
                proto = {4: b"\x08\x00", 6: b"\x86\xdd"}.get(packet[0] >> 4)
                if proto is None:
                    raise ValueError("unknown IP version")
                out.write(struct.pack("<4I", sec, us, size+14, wire+14) + bytes(12) + proto + packet)
            else:
                out.write(struct.pack("<4I", sec, us, size-2, wire-2) + bytes(12) + packet[14:])
        if seconds:
            raise ValueError("capture shorter than requested interval")
    return target


def sources(manifest=None, earlier=()):
    files = json.loads((manifest or MANIFEST).read_text())
    manifests = (captures.MANIFEST, prepare.SOURCES, download.MANIFEST, expanded.MANIFEST,
                 download.MANIFEST.with_name("validation-sources.json"), final_data.MANIFEST, *earlier)
    previous = "\n".join(source.read_text() for source in manifests)
    used = set()
    for name, row in files.items():
        if (row["sha256"] in used or row["sha256"] in previous
                or name.startswith("run") and Path(name).stem in previous):
            raise ValueError("duplicate or development record")
        used.add(row["sha256"])
    return files


def record(name, tmp, fetch):
    row = sources()[name]
    path = fetch_capture(name, row, fetch)
    if row.get("sll"):
        path = ethernet(path, tmp / name, row.get("seconds"))
    start, end = row["first_us"], row["end_us"]
    if row["label"] == "benign":
        slots = final_data.clean_slots(start, end, [], [])

        def background(i):
            if i["start_us"] // 5_000_000 in slots:
                return "background"

        return path, background, {}, slots, {"source": name}

    def select(i):
        if (start <= i["start_us"] < i["end_us"] <= end and i["src_ip"] == row["src_ip"]
                and i["dst_ip"] in row["destinations"] and i["protocol"] == row["protocol"]
                and ("dst_port" not in row or i.get("dst_port") == row["dst_port"])
                and ("flag" not in row or i["stats"][row["flag"]])):
            return name

    event = dict(label=row["label"], start_us=start, end_us=end)
    return path, select, {name: event}, set(), {"source": name}

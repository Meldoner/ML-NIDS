"""Label offline replays for calibration or a separate transfer check."""
import json
import lzma
import shutil
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from ml.training import download, expanded, external, prepare
from scripts import captures

MANIFEST = download.MANIFEST.with_name("validation-sources.json")
# Each scan is one scenario, even when it touches three hosts.
SCAN_TARGETS = {"10.10.30.10", "10.10.30.20", "10.10.30.30"}
# Two checksum-verified public files end partway through their last frame.
INCOMPLETE_TAILS = {"2018-09-21-capture.pcap": 381382500,
                    "2019-07-04-16-41-10-192.168.1.158.pcap": 17182474}


def whole_frames(path, tmp):
    offset = INCOMPLETE_TAILS.get(path.name)
    if offset is None:
        return path
    with path.open("rb") as src:
        src.seek(offset)
        _, _, size, _ = struct.unpack("<4I", src.read(16))
        if not 0 < path.stat().st_size - src.tell() < size:
            raise ValueError("unexpected IoT-23 tail")
    copy = tmp / path.name
    shutil.copyfile(path, copy)
    with copy.open("r+b") as out:
        out.truncate(offset)
    return copy


def cic(spec, root, tmp, fetch):
    manifest = json.loads(captures.MANIFEST.read_text())
    captures.validate(manifest["episodes"])
    for row in manifest["episodes"]:
        if row["split"] != "validation" or row["label"] == "background":
            continue
        name = row["episode"]
        source = captures.sample(row, manifest["revision"], fetch)
        history = root / (name + ".history")
        info = spec["history"][name]
        if fetch and not history.exists():
            url = f"{captures.MIRROR}/{manifest['revision']}/pcap/{row['file']}"
            history.write_bytes(captures.byte_range(url, row["offset"] - info["bytes"], info["bytes"]))
        download.verify(history, info)
        data = source.read_bytes()
        path = tmp / source.name
        path.write_bytes(data[:captures.HEADER] + history.read_bytes() + data[captures.HEADER:])
        start, end = expanded.bounds(row)

        def label(i, row=row, start=start, end=end):
            if (start <= i["start_us"] and i["end_us"] <= end and i["src_ip"] == row["src_ip"]
                    and i["dst_ip"] == row["dst_ip"] and i["protocol"] == row["protocol"]
                    and i["dst_port"] == row["dst_port"]):
                return row["label"], row["episode"]

        yield name, path, label, {row["label"]: 1}


def scan(i):
    if i["src_ip"] == "10.10.10.3" and i["dst_ip"] in SCAN_TARGETS:
        return "port_scan", "scan"


def agentic(spec, root, fetch, transfer):
    name = "agentic-pcap"
    source = download.sources()[name]
    files = source["files"]
    files.update(json.loads(expanded.MANIFEST.read_text())["extra_agentic_checks"])
    files.update(spec["agentic"])
    for condition in ("low_background", "generated_high_background"):
        def selected(key):
            if condition == "low_background":
                return ("/attack/" if transfer else "/benign/") in key
            return key.endswith("run1262.pcap" if transfer else "run1260.pcap")

        subset = {k: v for k, v in files.items() if k == "metadata/captures.csv"
                  or (f"/{condition}/" in k and selected(k))}
        paths = download.inputs(name, dict(source, files=subset), fetch, root)
        for path, label in external.agentic_labels(paths, condition):
            if label == "Benign":
                yield path.stem, path, None, {}
            else:
                protocol = "UDP" if label == "UDP scan" else "TCP"
                yield path.stem, path, lambda i, p=protocol: scan(i) if i["protocol"] == p else None, {"port_scan": 1}


def records(root, fetch, transfer):
    """Only enumerate one partition. No scoring or selection based on held-out data."""
    root.mkdir(exist_ok=True, parents=True)
    spec = json.loads(MANIFEST.read_text())
    with TemporaryDirectory(dir=prepare.BUILD) as folder:
        tmp = Path(folder)
        if not transfer:
            yield from cic(spec, root, tmp, fetch)
        source = spec["iot23"]
        files = {k: v for k, v in source["files"].items() if ("Capture-4-1/" not in k) == transfer}
        paths = download.inputs("iot23", dict(source, files=files), fetch, root)
        for key, path in paths.items():
            if path.suffix == ".xz":
                capture = tmp / path.stem
                capture.write_bytes(lzma.decompress(path.read_bytes()))
                path = capture
            yield key.rsplit("/", 1)[0], whole_frames(path, tmp), None, {}

        source = download.sources()[expanded.MQTT]
        if transfer:
            source["files"] = spec["gynuro"]
        paths = download.inputs(expanded.MQTT, source, fetch, root)
        split = "test" if transfer else "train"
        path, lookup, _ = external.mqtt_capture(paths, tmp, "gynuro", split, by_event=True)
        classes = {v: k for k, v in expanded.MQTT_EVENTS.items()}

        def mqtt(i):
            match = lookup(i)
            if match:
                event, key = match
                return classes[event], str(key)

        yield f"gynuro-{split}", path, mqtt, {"dos": 12, "brute_force": 12}
        yield from agentic(spec, root, fetch, transfer)

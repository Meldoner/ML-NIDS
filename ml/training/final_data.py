"""Held-out inputs for the frozen models. No fitting or threshold selection here."""
import hashlib
import json
import struct
import zlib

import requests

from ml.training import download, expanded, external
from scripts import captures

MANIFEST = download.MANIFEST.with_name("acceptance-sources.json")
ROOT = download.CACHE / "acceptance"


def cse_slice(row, out):
    """Stop the pinned ZIP member after the first complete frame past the selected minute."""
    source = download.sources()["CICIDS2018"]
    url = f"https://huggingface.co/datasets/{source['repo']}/resolve/{source['revision']}/{row['key']}"
    start, end = expanded.bounds(row)
    offset = row["offset"]
    header = 30 + len(row["member"])
    span = f"{offset}-{offset + header + row['extra'] + row['compressed'] - 1}"
    headers = {"Range": f"bytes={span}", "Accept-Encoding": "identity"}
    with requests.get(url, headers=headers, stream=True, timeout=(15, 120)) as response:
        response.raise_for_status()
        if response.status_code != 206 or not response.headers["Content-Range"].startswith(f"bytes {span}/"):
            raise ValueError("unexpected archive range")
        prefix = response.raw.read(header)
        if not prefix.endswith(row["member"].encode()) or hashlib.sha256(prefix).hexdigest() != row["header_sha256"]:
            raise ValueError("unexpected archive member")
        if struct.unpack_from("<H", prefix, 28)[0] != row["extra"]:
            raise ValueError("unexpected ZIP64 header")
        response.raw.read(row["extra"])
        decoder = zlib.decompressobj(-15)
        pending = b""
        first = True
        while data := response.raw.read(65536):
            block = pending + decoder.decompress(data, 32 * 1024**2)
            if decoder.unconsumed_tail:
                raise ValueError("oversized compressed block")
            pos = 0
            if first:
                ng = block[:4] == bytes.fromhex("0a0d0d0a")
                if ng:
                    section = struct.unpack_from("<I", block, 4)[0]
                    if struct.unpack_from("<IIH", block, section) != (1, 20, 1):
                        raise ValueError("unexpected interface block")
                    pos = section + 20
                elif block[:4] == bytes.fromhex("d4c3b2a1") and struct.unpack_from("<I", block, 20)[0] == 1:
                    pos = 24
                else:
                    raise ValueError("unexpected PCAP format")
                out.write(block[:pos])
                first = False
            while len(block) - pos >= 20:
                if ng:
                    kind, length, interface, high, low = struct.unpack_from("<5I", block, pos)
                    if kind != 6 or interface or not 32 <= length <= 262200:
                        raise ValueError("invalid enhanced packet block")
                    at = (high << 32) + low
                    after = pos + length
                else:
                    sec, us, size, _ = struct.unpack_from("<4I", block, pos)
                    if size > 262144 or us >= 1000000:
                        raise ValueError("invalid PCAP frame")
                    after = pos + 16 + size
                    at = sec * 1_000_000 + us
                if after > len(block):
                    break
                if at >= start - expanded.HISTORY:
                    out.write(block[pos:after])
                if at >= end:
                    return
                pos = after
            pending = block[pos:]
    raise ValueError("incomplete CSE interval")


def clean_slots(origin, end, attacks, messages):
    """Only whole UTC buckets. Remove both scheduled and observed attacks plus a guard."""
    slots = set(range((origin + 10_000_000 + 4_999_999) // 5_000_000, end // 5_000_000))
    for start, stop in attacks:
        slots.difference_update(range(start // 5_000_000 - 2, stop // 5_000_000 + 3))
    for slot in messages:
        slots.difference_update(range(slot - 2, slot + 3))
    return slots


def mqtt(network, spec, tmp, fetch):
    import duckdb

    name = expanded.MQTT
    source = download.sources()[name]
    files = {k: v for k, v in spec["mqtt"].items() if f"/{network}-test" in k or f"/{network}/test." in k}
    paths = download.inputs(name, dict(source, files=files), fetch)
    path, lookup, audit = external.mqtt_capture(paths, tmp, network, "test", by_event=True)
    metadata = json.loads(paths[f"runs/{network}-test/run.json"].read_text())
    origin, end = metadata["start_us"], metadata["end_us"]
    attacks = []
    events = {}
    kinds = {v: k for k, v in expanded.MQTT_EVENTS.items()}
    for key, start, duration, kind in duckdb.execute("""
        SELECT event, start_s, duration_s, type FROM read_parquet(?) WHERE class='attack'
    """, [str(paths[f"data/events/{network}/test.parquet"])]).fetchall():
        left = origin + round(start * 1e6)
        right = left + round(duration * 1e6)
        attacks.append((left, right))
        if kind in kinds:
            events[str(key)] = dict(label=kinds[kind], start_us=left, end_us=right)
    marked = duckdb.execute("""
        SELECT DISTINCT (? + round(time * 1000000)::BIGINT) // 5000000 FROM read_parquet(?) WHERE attack
    """, [origin, str(paths[f"data/messages/{network}/test.parquet"])]).fetchall()
    clean = clean_slots(origin, end, attacks, (row[0] for row in marked))

    def select(i):
        hit = lookup(i)
        if hit:
            kind, key = hit
            if events[str(key)]["label"] != kinds[kind]:
                raise ValueError("unexpected MQTT event")
            return str(key)
        if i["start_us"] // 5_000_000 in clean:
            return "background"

    return path, select, events, clean, audit


def selected(row, path):
    start, end = expanded.bounds(row)

    def label(i):
        if (start <= i["start_us"] and i["end_us"] <= end and i["src_ip"] in row["sources"]
                and i["dst_ip"] == row["target"] and i["protocol"] == row["protocol"]
                and ("dst_port" not in row or i.get("dst_port") == row["dst_port"])):
            return row["id"]

    return path, label, {row["id"]: dict(label=row["label"], start_us=start, end_us=end)}, set(), {}


def verify_split(spec):
    training = json.loads(expanded.MANIFEST.read_text())["training"]
    checked = json.loads(download.MANIFEST.with_name("validation-sources.json").read_text())
    forbidden = [training[expanded.MQTT]["files"], download.sources()[expanded.MQTT]["files"], checked["gynuro"]]
    for files in forbidden:
        if files.keys() & spec["mqtt"].keys() or (
            {r["sha256"] for r in files.values()} & {r["sha256"] for r in spec["mqtt"].values()}
        ):
            raise ValueError("MQTT inputs overlap past work")
    for row in spec["cse"]:
        for old in training["CICIDS2018"]["episodes"]:
            left, right = expanded.bounds(row)
            a, b = expanded.bounds(old)
            if row["key"] == old["pcap"] and left - expanded.HISTORY < b and right > a - expanded.HISTORY:
                raise ValueError("CSE inputs overlap training")
    if any("Thursday-WorkingHours" in k for k in training["cic-ids-2017"]["files"]):
        raise ValueError("Thursday is in training")


def record(name, tmp, fetch):
    spec = json.loads(MANIFEST.read_text())
    verify_split(spec)
    if name in ("general", "thoracic"):
        return mqtt(name, spec, tmp, fetch)
    if name.startswith("CTU-Normal-"):
        key, = (k for k in spec["ctu"] if k.startswith(name + "/"))
        row = spec["ctu"][key]
        source = dict(base_url="https://mcfp.felk.cvut.cz/publicDatasets", files={key: row})
        paths = download.inputs("acceptance", source, fetch)
        slots = clean_slots(row["first_us"], row["end_us"], [], [])

        def background(i):
            if i["start_us"] // 5_000_000 in slots:
                return "background"

        return paths[key], background, {}, slots, {"key": key}
    if name == "thu-scan":
        manifest = json.loads(captures.MANIFEST.read_text())
        captures.development()  # verify the original split and checksums
        row, = (r for r in manifest["episodes"] if r["episode"] == name and r["split"] == "test")
        data = captures.sample(row, manifest["revision"], fetch).read_bytes()
        history = captures.CACHE / (name + ".history")
        size = spec[name]["bytes"]
        if fetch and not history.exists():
            url = f"{captures.MIRROR}/{manifest['revision']}/pcap/{row['file']}"
            history.write_bytes(captures.byte_range(url, row["offset"] - size, size))
        download.verify(history, spec[name])
        path = tmp / "thu-scan.pcapng"
        path.write_bytes(data[:captures.HEADER] + history.read_bytes() + data[captures.HEADER:])
        return selected(dict(row, id=name, sources=[row["src_ip"]], target=row["dst_ip"]), path)
    row, = (r for r in spec["cse"] if r["id"] == name)
    path = ROOT / (name + ".pcap")
    if fetch and not path.exists():
        ROOT.mkdir(parents=True, exist_ok=True)
        part = tmp / path.name
        with part.open("wb") as out:
            cse_slice(row, out)
        download.verify(part, {"bytes": row["bytes"], "sha256": row["sha256"]})
        part.replace(path)
    download.verify(path, {"bytes": row["bytes"], "sha256": row["sha256"]})
    return selected(row, path)

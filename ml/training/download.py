"""Fetch pinned files and individual ZIP members on the training machine."""
import hashlib
import json
import time
import zlib
from pathlib import Path
from urllib.parse import quote

import requests
from urllib3.exceptions import HTTPError

from scripts import captures

MANIFEST = captures.MANIFEST.with_name("external-sources.json")
CACHE = captures.ROOT / "data" / "external"


def verify(path, spec):
    with path.open("rb") as f:
        if "member" in spec:
            crc = 0
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                crc = zlib.crc32(chunk, crc)
            if path.stat().st_size != spec["uncompressed"] or crc != spec["crc32"]:
                raise ValueError(f"ZIP member size or CRC-32 mismatch: {path}")
        elif (path.stat().st_size != spec["bytes"] or
              hashlib.file_digest(f, "sha256").hexdigest() != spec["sha256"]):
            raise ValueError(f"size or SHA-256 mismatch: {path}")


def transfer(url, spec, out):
    # Resume ordinary files. A DEFLATE member must restart at its own header.
    headers = {"Accept-Encoding": "identity"}
    size = spec["bytes"] - out.tell()
    if size < 0:
        raise ValueError("partial download is larger than expected")
    if not size:
        return
    if "member" in spec or out.tell():
        start = spec.get("offset", 0) + out.tell()
        span = f"{start}-{start + size - 1}"
        headers["Range"] = "bytes=" + span
    with requests.get(url, headers=headers, stream=True, timeout=(15, 120)) as response:
        response.raise_for_status()
        decoder = None
        if "Range" in headers:
            if response.status_code != 206 or not response.headers.get("Content-Range", "").startswith(f"bytes {span}/"):
                raise ValueError("server did not confirm the requested range")
        if "member" in spec:
            header = response.raw.read(30 + len(spec["member"]))
            if (not header.endswith(spec["member"].encode()) or
                    hashlib.sha256(header).hexdigest() != spec["header_sha256"]):
                raise ValueError("unexpected ZIP header")
            size -= len(header)
            decoder = zlib.decompressobj(-15)
        progress = out.tell() + 500_000_000
        while size:
            data = response.raw.read(min(size, 65536 if decoder else 1024 * 1024))
            if not data:
                raise ConnectionError("incomplete download")
            size -= len(data)
            if decoder:
                data = decoder.decompress(data, spec["uncompressed"] - out.tell() + 1)
                if out.tell() + len(data) > spec["uncompressed"]:
                    raise ValueError("oversized ZIP entry")
            out.write(data)
            if not decoder and out.tell() >= progress:
                print(f"  {out.tell():,} / {spec['bytes']:,} bytes", flush=True)
                progress += 500_000_000
        if response.raw.read(1) or (decoder and (not decoder.eof or decoder.unused_data)):
            raise ValueError("unexpected end of download")


def inputs(name, source, fetch, cache=None):
    paths = {}
    for key, spec in source["files"].items():
        path = (cache or CACHE) / name / spec.get("member", key)
        if path.exists():
            print(f"Verifying {name} / {path.name}", flush=True)
            verify(path, spec)
        else:
            if not fetch:
                raise FileNotFoundError(f"{path} missing. Run with --fetch")
            base = source.get("base_url") or f"https://huggingface.co/datasets/{source['repo']}/resolve/{source['revision']}"
            url = f"{base}/{quote(key)}"
            path.parent.mkdir(parents=True, exist_ok=True)
            print(f"Downloading {name} / {path.name} ({spec['bytes']:,} bytes)", flush=True)
            part = path.with_name(path.name + ".part")
            for attempt in range(3):
                try:
                    with part.open("wb" if "member" in spec else "ab") as out:
                        transfer(url, spec, out)
                    break
                except (requests.RequestException, HTTPError, ConnectionError) as exc:
                    if attempt == 2:
                        raise
                    print(f"Retrying {path.name} ({type(exc).__name__})", flush=True)
                    time.sleep(2 ** attempt)
            verify(part, spec)
            part.replace(path)
        paths[key] = path
    return paths


def sources():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))

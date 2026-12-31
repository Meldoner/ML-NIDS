import hashlib
import io
import zlib
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from ml.training import download


def test_single_zip_member_requires_range_header_and_crc(tmp_path, monkeypatch):
    header = bytes(30) + b"pcap/entry"
    content = b"sample" * 100
    raw = header + zlib.compress(content, wbits=-15)
    spec = dict(member="pcap/entry", offset=123, bytes=len(raw), uncompressed=len(content),
                header_sha256=hashlib.sha256(header).hexdigest(), crc32=zlib.crc32(content))
    response = SimpleNamespace(status_code=200, raw=io.BytesIO(raw), headers={}, raise_for_status=lambda: None)
    monkeypatch.setattr(download.requests, "get", lambda *a, **k: nullcontext(response))
    with pytest.raises(ValueError, match="range"):
        download.transfer("url", spec, io.BytesIO())
    response.status_code = 206
    response.headers["Content-Range"] = f"bytes 123-{122 + len(raw)}/500"
    output = io.BytesIO()
    download.transfer("url", spec, output)
    assert output.getvalue() == content
    path = tmp_path / "capture"
    path.write_bytes(output.getvalue())
    download.verify(path, spec)
    path.write_bytes(bytes(len(content)))
    with pytest.raises(ValueError, match="CRC"):
        download.verify(path, spec)


def test_external_cache_rejects_corruption(tmp_path, monkeypatch):
    monkeypatch.setattr(download, "CACHE", tmp_path)
    source = {"files": {"a.pcap": {"bytes": 1, "sha256": hashlib.sha256(b"a").hexdigest()}}}
    with pytest.raises(FileNotFoundError):
        download.inputs("iot", source, False)
    (tmp_path / "iot").mkdir()
    path = tmp_path / "iot/a.pcap"
    path.write_bytes(b"b")
    with pytest.raises(ValueError, match="SHA-256"):
        download.inputs("iot", source, True)
    path.write_bytes(b"a")
    assert download.inputs("iot", source, False)["a.pcap"] == path


def test_resume_checks_range_and_hash_before_publish(tmp_path, monkeypatch):
    part = tmp_path / "source/capture.part"
    part.parent.mkdir()
    part.write_bytes(b"abc")
    spec = dict(bytes=6, sha256=hashlib.sha256(b"abcdef").hexdigest())
    source = dict(repo="a/b", revision="123", files={"capture": spec})
    response = SimpleNamespace(status_code=206, raw=io.BytesIO(b"def"), headers={}, raise_for_status=lambda: None)

    def get(url, headers, **options):
        assert headers["Range"] == "bytes=3-5"
        return nullcontext(response)

    monkeypatch.setattr(download.requests, "get", get)
    with pytest.raises(ValueError, match="range"):
        download.inputs("source", source, True, tmp_path)
    assert part.read_bytes() == b"abc" and not part.with_suffix("").exists()
    response.headers["Content-Range"] = "bytes 3-5/6"
    path = download.inputs("source", source, True, tmp_path)["capture"]
    assert not part.exists() and path.read_bytes() == b"abcdef"


def test_expanded_plan_counts_only_selected_files():
    import json

    spec = json.loads(download.MANIFEST.with_name("expanded-sources.json").read_text())
    checks = download.sources()
    checks["agentic-pcap"]["files"].update(spec["extra_agentic_checks"])
    training = spec["training"]
    assert training.keys() == checks.keys() | {"cic-ids-2017"}
    assert sum(len(s["episodes"]) for s in training.values()) == 24
    for name, source in training.items():
        if name in checks:
            assert source["revision"] == checks[name]["revision"]
            assert not (checks[name]["files"].keys() & source["files"].keys())
    sizes = [f["bytes"] for s in (*training.values(), *checks.values()) for f in s["files"].values()]
    assert sum(sizes) == spec["download_bytes"] == 85_999_543_532

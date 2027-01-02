from contextlib import nullcontext
import hashlib
import io
import json
import struct
from types import SimpleNamespace
from zipfile import ZipFile

import numpy as np
import pytest

from ml import features
from ml.service import detector
from ml.training import acceptance, refine, retest, train


@pytest.mark.parametrize("compressed", [True, False])
def test_retest_download_verifies_unpacked_bytes_before_cache(tmp_path, monkeypatch, compressed):
    name = "sample.pcap"
    payload = b"capture"
    raw = io.BytesIO()
    if compressed:
        with ZipFile(raw, "w") as archive:
            archive.writestr(name, payload)
    else:
        raw.write(payload)
    response = SimpleNamespace(raise_for_status=lambda: None, iter_content=lambda n: [raw.getvalue()])
    monkeypatch.setattr(retest.requests, "get", lambda *args, **kwargs: nullcontext(response))
    monkeypatch.setattr(retest, "ROOT", tmp_path)
    row = dict(url="https://example.invalid", bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    if compressed:
        with pytest.raises(OSError, match="extraction and reserve"):
            retest.fetch_capture(name, row, True, reserve=retest.shutil.disk_usage(tmp_path).total)
        assert not (tmp_path / name).exists()
    with pytest.raises(ValueError, match="SHA-256"):
        retest.fetch_capture(name, dict(row, sha256="0"*64), True)
    assert not (tmp_path / name).exists()
    assert retest.fetch_capture(name, row, True).read_bytes() == payload
    (tmp_path / name).write_bytes(payload + b"?")
    with pytest.raises(ValueError, match="SHA-256"):
        retest.fetch_capture(name, row, False)


def test_sll_keeps_timestamps_network_bytes_and_cutoff(tmp_path):
    source, target = tmp_path / "cooked", tmp_path / "ethernet"
    header = struct.pack("<I16xI", 0xa1b2c3d4, 113)
    first = struct.pack("<4I", 10, 123, 20, 32) + bytes(14) + b"\x08\x00data"
    cutoff = struct.pack("<4I", 11, 123, 16, 16) + bytes(16)
    source.write_bytes(header + first + cutoff)
    retest.ethernet(source, target, 1)
    assert target.read_bytes() == (struct.pack("<I16xI", 0xa1b2c3d4, 1) +
                                   struct.pack("<4I", 10, 123, 18, 30) + bytes(12) + b"\x08\x00data")
    with pytest.raises(ValueError, match="shorter"):
        retest.ethernet(source, target, 2)
    source.write_bytes(header + first[:-1])
    with pytest.raises(ValueError, match="truncated"):
        retest.ethernet(source, target)


def test_retest_split_includes_only_unused_recordings(tmp_path, monkeypatch):
    assert set(refine.VALIDATION).isdisjoint(refine.EXTRA)
    assert set(acceptance.RECORDS) == set(refine.EXTRA + refine.VALIDATION)
    files = retest.sources()
    assert sum(row["label"] == "benign" for row in files.values()) == 7
    assert len(files) == len(set(r["sha256"] for r in files.values())) == 14
    path = tmp_path / "sources.json"
    monkeypatch.setattr(retest, "MANIFEST", path)
    old = json.loads(refine.final_data.MANIFEST.read_text())["cse"][0]
    for key, row in [("renamed", old), ("copy", files["run1241.pcap"]), ("run1257.pcap", {"sha256": "f"*64})]:
        path.write_text(json.dumps({**files, key: row}))
        with pytest.raises(ValueError, match="duplicate or development"):
            retest.sources()
    with pytest.raises(ValueError, match="training record"):
        refine.background("CTU-Normal-28")


def test_retest_does_not_label_other_flows_in_attack_recording(monkeypatch, tmp_path):
    monkeypatch.setattr(retest, "fetch_capture", lambda *args: None)
    name = "run1241.pcap"
    row = retest.sources()[name]
    _, select, events, slots, _ = retest.record(name, tmp_path, False)
    flow = dict(start_us=row["first_us"], end_us=row["first_us"] + 100_000, dst_ip=row["destinations"][0],
                src_ip=row["src_ip"], dst_port=row["dst_port"], protocol=row["protocol"])
    assert not slots and events[select(flow)]["label"] == "dos"
    for bad in (dict(dst_port=443), dict(src_ip="192.0.2.1"), dict(end_us=row["end_us"] + 1)):
        assert select(dict(flow, **bad)) is None


def test_same_training_rows_and_feature_prefix_for_both_widths(tmp_path, monkeypatch):
    x = np.arange(260, dtype=float).reshape(10, 26)
    y = np.arange(10) % 5
    monkeypatch.setattr(refine, "ROOT", tmp_path)
    monkeypatch.setattr(refine, "training", lambda: (x, y, {}))
    refine.fit()
    assert refine.checksums(26) == acceptance.REFINED["sha256"]
    for width in (22, 26):
        root = tmp_path / str(width)
        info = json.loads((root / "fit.json").read_text())
        assert info["features"] == features.schema()[:width]
        assert info["lightgbm"] == dict(train.BOOST, rounds=train.ROUNDS)
        monkeypatch.setattr(refine, "checksums", lambda n: info["sha256"])
        if width == 26:
            monkeypatch.setattr(acceptance, "WEIGHTS", tmp_path / "models.zip")
            for key in ("benign_p99", "sha256"):
                monkeypatch.setitem(acceptance.REFINED, key, info[key])
        refine.bundle(width)
        model = refine.load(width)
        assert model.forest.n_features_in_ == model.boost.num_feature() == width
        assert model.boost.feature_name() == features.NAMES[:width]
        if width == 22:
            with pytest.raises(ValueError, match="schema"):
                detector.load(refine.weights(22))

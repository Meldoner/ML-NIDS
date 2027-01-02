import hashlib
import json
import struct
import zlib

import numpy as np
import pytest

from ml import features
from ml.service import detector
from ml.training import cross_network as trial, retest, slow, train, transfer


def test_transfer_training_binds_rows_labels_and_schema(tmp_path):
    path = tmp_path / "training.npz"
    x = np.arange(130, dtype=np.float64).reshape(5, 26)
    y = np.arange(5, dtype=np.int32)
    info = dict(sha256=dict(x=hashlib.sha256(x).hexdigest(), y=hashlib.sha256(y).hexdigest()),
                features=features.schema(), extra=dict.fromkeys(transfer.EXTRA), classes=dict.fromkeys(train.CLASSES, 1))
    np.savez(path, x=x, y=y, audit=json.dumps(info))
    assert transfer.training(path)[2] == info
    with pytest.raises(ValueError, match="unapproved training split"):
        transfer.fit(path, tmp_path / "never.zip")
    for rows, labels in [(x[:, :-1], y), (x, y[::-1]), (x+1, y), (x, y.astype(np.int64))]:
        np.savez(path, x=rows, y=labels, audit=json.dumps(info))
        with pytest.raises(ValueError, match="invalid transfer"):
            transfer.training(path)


def test_separate_recordings_and_verified_limits(tmp_path):
    previous = retest.sources()
    dev = trial.sources(trial.CALIBRATION)
    held = trial.sources()
    confirm = trial.sources(trial.CONFIRMATION)
    assert len(held) == 16 and len(dev) == 18 and len(confirm) == 5
    assert set(held).isdisjoint(confirm)
    assert set(transfer.EXTRA) < previous.keys()
    assert not (set(held) & (set(dev) | set(previous)))
    assert not {r["url"] for r in held.values()} & {r["url"] for r in dev.values()}
    assert {"port_scan", "benign", "ddos", "dos"} <= {r["label"] for r in held.values()}
    bad = tmp_path / "reused.json"
    bad.write_text(json.dumps({"copy.pcap": next(iter(dev.values()))}))
    with pytest.raises(ValueError, match="duplicate"):
        trial.sources(bad)
    mqtt = dev["NormalData50.pcap"]
    bad.write_text(json.dumps({"part.pcap": dict(mqtt, sha256="0"*64, url=mqtt["url"]+"2")}))
    with pytest.raises(ValueError, match="overlapping MQTT"):
        trial.sources(bad)
    with pytest.raises(ValueError, match="outside"):
        transfer.sample(next(iter(held)), tmp_path, False)
    config = json.loads(transfer.CONFIG.read_text())
    release = json.loads(transfer.RELEASE.read_text())
    assert config["training"].keys() == {"x", "y"}
    assert release == trial.TRANSFER
    assert release["classes"] == detector.RELEASE["classes"]
    assert release["thresholds"]["isolation_forest"] in trial.THRESHOLDS


def test_background_only_counts_active_whole_buckets(monkeypatch, tmp_path):
    monkeypatch.setattr(trial, "capture", lambda *args, **kwargs: None)
    row = dict(first_us=1, end_us=40_000_001, label="benign", sha256="fake")
    monkeypatch.setattr(trial, "sources", lambda _: {"test": row})
    _, select, _, slots, audit = trial.record("test", tmp_path, False)
    for start in [10, 15, 15, 35, 40]:
        select(dict(start_us=start*1_000_000))
    assert slots == {3, 7} and audit["whole_slots"] == 5


def test_network_selection_never_credits_an_unrelated_connection(monkeypatch, tmp_path):
    monkeypatch.setattr(trial, "capture", lambda *args, **kwargs: None)
    name = "scan1251.pcap"
    row = trial.sources()[name]
    _, select, _, _, _ = trial.record(name, tmp_path, False)
    flow = dict(start_us=row["first_us"], end_us=row["first_us"] + 100_000, dst_ip=row["destinations"][0],
                src_ip=row["sources"][0], protocol="TCP", stats={"syn_count": 1})
    assert select(flow) == name
    for changes in (dict(stats={"syn_count": 0}), dict(src_ip="other"), dict(dst_ip="other"),
                    dict(protocol="UDP"), dict(end_us=row["end_us"]+1)):
        assert select(dict(flow, **changes)) is None


def test_forest_diagnostic_is_inclusive_and_groups_only_same_service():
    audit = trial.ForestDiagnostic()
    i = dict(src_ip="a", dst_ip="b", protocol="TCP", dst_port=80, start_us=0)
    audit.observe("background", i, .65)
    audit.observe("background", i, .66)
    audit.observe("background", dict(i, dst_port=443), .69)
    audit.observe("background", dict(i, start_us=5_000_000), .61)
    audit.observe("outside", i, 1)
    audit.observe("attack", i, .66)
    audit.observe("attack", i, .60)
    result = audit.result()
    assert result["cards"] == {"0.55": 3, "0.6": 3, "0.65": 2, "0.69": 1}
    assert result["eligible_seconds"] == 10 and result["events"] == {"attack": .66}


def test_slow_split_is_new_and_only_boost_weights_change():
    test = trial.sources(trial.SLOW)
    assert len(test) == 16 and sum(r["label"] == "benign" for r in test.values()) == 8
    assert set(test).isdisjoint(slow.SOURCES)
    old, new = trial.TRANSFER, trial.SLOW_RELEASE
    assert old["sha256"]["lightgbm.txt"] != new["sha256"]["lightgbm.txt"]
    assert dict(old, sha256=dict(old["sha256"], **{"lightgbm.txt": new["sha256"]["lightgbm.txt"]})) == new
    assert len(slow.labels()) == 77_000
    assert set(slow.SOURCES) <= (trial.sources().keys() | retest.sources().keys())


def test_target_series_and_victim_services(tmp_path, monkeypatch):
    main = trial.sources(trial.TARGETS)
    confirmation = trial.sources(trial.SNAPSHOTS)
    assert len(main) == 19 and len(confirmation) == 4
    assert set(main).isdisjoint(confirmation)
    assert (main.keys() | confirmation.keys()).isdisjoint(trial.sources(trial.SLOW))
    assert sum(r["label"] == "benign" for r in (main | confirmation).values()) == 16
    name = "DDoS-SlowLoris.pcap"
    row = main[name]
    monkeypatch.setattr(trial, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(trial, "capture", lambda name, row, fetch, root, **kwargs: root / name)
    path, select, _, _, _ = trial.record(name, tmp_path, False, trial.TARGETS)
    assert path == tmp_path / "raw" / name
    for dst, port in row["ports_by_target"].items():
        i = dict(start_us=row["first_us"], end_us=row["first_us"] + 100_000, dst_ip=dst, dst_port=port,
                 src_ip=row["sources"][0], protocol="TCP")
        assert select(i) == name
        assert select(dict(i, dst_port=80 if port != 80 else 8008)) is None
        assert select(dict(i, src_ip="other")) is None


def test_prefix_download_verifies_before_publishing(tmp_path, monkeypatch):
    raw = b"fixture"
    row = dict(url="fixture-url", bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), prefix=True)
    calls = []

    def fetch(url, offset, size):
        calls.append((url, offset, size))
        return raw

    monkeypatch.setattr(trial.captures, "byte_range", fetch)
    with pytest.raises(ValueError):
        trial.capture("test", dict(row, sha256="0"*64), True, tmp_path)
    assert not (tmp_path / "test").exists()
    assert trial.capture("test", row, True, tmp_path).read_bytes() == raw
    assert calls == [(row["url"], 0, len(raw))]*2


def test_replay_checks_disk_before_downloading(tmp_path, monkeypatch):
    monkeypatch.setattr(detector, "load", lambda *args: None)
    monkeypatch.setattr(trial, "sources", lambda _: {"small.pcap": dict(bytes=1024)})
    with pytest.raises(OSError, match="small.pcap: insufficient free space"):
        trial.evaluate(tmp_path, "early", True, trial.TARGETS, trial.shutil.disk_usage(tmp_path).total)


def test_supplement_verifies_features_and_label_order(tmp_path, monkeypatch):
    monkeypatch.setattr(slow, "SOURCES", {"one": ("benign", 1), "two": ("dos", 2)})
    x = np.arange(78, dtype=np.float64).reshape(3, 26)
    y = slow.labels()
    config = tmp_path / "slow.json"
    config.write_text(json.dumps({"sha256": slow.digest(x, y)}))
    monkeypatch.setattr(slow, "CONFIG", config)
    path = tmp_path / "sample.npz"
    np.savez(path, x=x, y=y)
    np.testing.assert_array_equal(slow.supplement(path)[1], y)
    for data, labels in [(x, y[::-1]), (x+1, y), (x, y.astype(np.float32)), (x[:, :-1], y)]:
        np.savez(path, x=data, y=labels)
        with pytest.raises(ValueError, match="invalid LightGBM supplement"):
            slow.supplement(path)


def test_raw_ip_preserves_datagrams_lengths_and_time(tmp_path):
    src, dst = tmp_path / "vpn", tmp_path / "wrapped"
    header = struct.pack("<I12xII", 0xa1b2c3d4, 65535, 101)
    entry = struct.pack("<4I", 12, 345, 3, 200)
    src.write_bytes(header + entry + b"\x45ab" + entry + b"\x60cd")
    retest.ethernet(src, dst, raw_ip=True)
    wrapped = struct.pack("<4I", 12, 345, 17, 214) + bytes(12)
    assert dst.read_bytes() == (struct.pack("<I12xII", 0xa1b2c3d4, 65549, 1)
                                + wrapped + b"\x08\x00\x45ab" + wrapped + b"\x86\xdd\x60cd")
    src.write_bytes(header + entry + b"\x00ab")
    with pytest.raises(ValueError, match="IP version"):
        retest.ethernet(src, dst, raw_ip=True)


def test_early_holdout_and_frozen_models():
    calibration = trial.sources(trial.EARLY)
    assert len(calibration) == 16 and sum(r["label"] == "benign" for r in calibration.values()) == 8
    holdout = trial.sources(trial.HOLDOUT)
    assert len(holdout) == 18 and sum(r["label"] == "benign" for r in holdout.values()) == 10
    assert set(holdout).isdisjoint(calibration)
    for manifest in trial.NEW_RULES:
        assert set(trial.sources(manifest)).isdisjoint(slow.EXTRA)
    sources = trial.sources() | trial.sources(trial.CONFIRMATION) | trial.sources(trial.SLOW)
    assert all(sources[name]["label"] == label for name, (label, _) in slow.EXTRA.items())
    assert len(slow.labels(True)) == 210_936
    np.testing.assert_array_equal(slow.labels(True)[:77_000], slow.labels())
    old, new = trial.SLOW_RELEASE, detector.RELEASE
    assert old["sha256"]["lightgbm.txt"] != new["sha256"]["lightgbm.txt"]
    thresholds = dict(old["thresholds"], isolation_bulk=dict(min_bytes=262144, min_mean=1024, threshold=.78))
    assert dict(old, thresholds=thresholds,
                sha256=dict(old["sha256"], **{"lightgbm.txt": new["sha256"]["lightgbm.txt"]})) == new


def test_early_sample_checks_background_and_repeats(tmp_path, monkeypatch):
    name = "vpn_ftps_A.pcap"
    monkeypatch.setattr(slow, "EXTRA", {name: ("benign", 3)})
    monkeypatch.setattr(slow.shutil, "disk_usage", lambda _: type("Disk", (), {"free": 15 * 2**30}))
    monkeypatch.setattr(trial, "record", lambda *args, **kwargs: (None, lambda i: i, {}, set(), {}))

    def replay(*args):
        yield "batch", None, [], [99] * 26
        yield "batch", "background", [], None
        for n in range(10):
            yield "batch", "background", [], [n] * 26

    monkeypatch.setattr(trial.acceptance, "replay", replay)
    rows, count = slow.sample(name, tmp_path, False)
    assert count == 10 and rows.shape == (3, 26) and rows.max() < 10
    np.testing.assert_array_equal(rows, slow.sample(name, tmp_path, False)[0])
    monkeypatch.setattr(slow.shutil, "disk_usage", lambda _: type("Disk", (), {"free": 14 * 2**30}))
    with pytest.raises(OSError, match="reserve"):
        slow.sample(name, tmp_path, False)


def test_sensor_series_is_disjoint_from_development():
    sensors = trial.sources(trial.SENSORS)
    assert {name for name, row in sensors.items() if row["label"] == "benign"} == {
        "Water_Level.pcap", "Temperature_and_Humidity.pcap"}
    assert sum(row["label"] == "dos" for row in sensors.values()) == 4
    assert sum(row["label"] == "ddos" for row in sensors.values()) == 4
    for manifest in (trial.SLOW, trial.TARGETS, trial.SNAPSHOTS, trial.EARLY, trial.HOLDOUT):
        assert set(sensors).isdisjoint(trial.sources(manifest))


def test_voice_ranges_are_independent_and_verified(tmp_path, monkeypatch):
    voice = trial.sources(trial.VOICE)
    assert len(voice) == 6 and sum(bool(row.get("raw_ip")) for row in voice.values()) == 3
    assert all(row["label"] == "benign" for row in voice.values())
    raw = b"voice fixture"
    compressed = zlib.compress(raw)[2:-4]
    row = dict(url="fixture-url", deflate_offset=100, compressed_bytes=len(compressed),
               bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    def fetch(url, offset, size):
        assert (url, offset, size) == ("fixture-url", 100, len(compressed))
        return compressed

    monkeypatch.setattr(trial.captures, "byte_range", fetch)
    with pytest.raises(ValueError, match="compressed capture"):
        trial.capture("test", dict(row, bytes=2), True, tmp_path)
    with pytest.raises(ValueError, match="SHA-256"):
        trial.capture("test", dict(row, sha256="0"*64), True, tmp_path)
    assert not (tmp_path / "test").exists()
    assert trial.capture("test", row, True, tmp_path).read_bytes() == raw

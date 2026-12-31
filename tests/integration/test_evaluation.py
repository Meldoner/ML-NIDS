"""Small labelled examples for the offline seven-way comparison."""
import json
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("duckdb")
pytest.importorskip("zstandard")

from ml.training import evaluate as ev


def test_card_identity_and_raw_repeats():
    i = dict(src_ip="a", dst_ip="b", src_port=1, dst_port=443, protocol="TCP", start_us=4_900_000)
    assert ev.card(i) == ev.card(dict(i, src_port=2))
    for other in (dict(dst_port=80), dict(src_ip="c"), dict(dst_ip="d"), dict(protocol="UDP"),
                  dict(start_us=5_000_000)):
        assert ev.card(i) != ev.card(dict(i, **other))
    rows = np.array([[2, .5, .99, .2], [0, .6, .99, .2], [0, .6, .99, .2], [0, .5, .1, .2]])
    peaks = np.vstack([rows[:2].max(axis=0), rows[2], rows[3]])
    sample = ev.Sample("quiet", 7200, rows, peaks, [], {})
    thresholds = dict(isolation_forest=.6, lightgbm=.99)
    report = ev.summarize([sample], thresholds, 2)
    assert set(report["modes"]) == {"R", "I", "L", "RI", "RL", "IL", "RIL"}
    assert report["modes"]["RIL"] == dict(cards=2, extra=1, repeats=5, detected=0, added=0,
                                         cards_per_hour=1, extra_per_hour=.5)
    assert report["modes"]["R"]["cards"] == 1
    assert report["modes"]["IL"]["cards"] == 2


def test_joint_budget_and_holdout():
    # One false card per hour leaves room for one of two disjoint ML-only alerts.
    bg = np.array([[0, .6, .2, .1], [0, .2, .99, .1], [1, .8, 1, 1]])
    attacks = np.array([[0, .6, .3, .3], [0, .2, .99, .9], [1, .1, .99, .9]])
    events = [dict(id=str(n), label="dos", windows=1, predicted="dos", without_scan="dos") for n in range(3)]
    samples = [ev.Sample("bg", 3600, bg, bg, [], {}), ev.Sample("attacks", 0, attacks, attacks, events, {})]
    cutoffs = ev.tune(samples, 2)
    result = ev.summarize(samples, cutoffs, 2)
    assert result["modes"]["RIL"]["extra_per_hour"] == 1
    assert result["modes"]["RIL"]["added"] == 1
    assert result["modes"]["L"]["detected"] == 2
    assert ev.tune(samples, 3)["lightgbm"] == .9
    samples[0].seconds = 3599
    with pytest.raises(ValueError, match="insufficient"):
        ev.tune(samples, 2)
    events[0]["label"] = "port_scan"
    with pytest.raises(ValueError, match="reserved"):
        ev.tune(samples, 2)


def test_scan_removed_and_classes_remapped():
    x = np.arange(10).reshape(5, 2)
    reduced, y = ev.exclude_scan(x, np.arange(5, dtype=np.int32))
    np.testing.assert_array_equal(reduced, x[[0, 1, 2, 4]])
    assert [ev.WITHOUT_SCAN[k] for k in y] == ["benign", "brute_force", "dos", "ddos"]


def test_measure_excludes_warmup_and_counts_event_once(monkeypatch):
    def replay(path, audit, include_rules):
        assert include_rules
        audit.update(intervals=4, frames=5, overflow=0, queue_dropped_intervals=0,
                     late=0, partial_intervals=1, fragments=0, malformed=0)
        for t in (0, 10, 20, 30):
            i = dict(start_us=t*1_000_000, end_us=t*1_000_000 + 100_000, rules=["r"] if t < 15 else [],
                     src_ip="a", dst_ip="b", protocol="TCP", dst_port=80)
            yield i, [t] if t in (10, 20) else None

    class Model:
        def score_samples(self, x):
            return -x[:, 0] / 30

        def predict(self, x, num_threads):
            return np.array([[.9, .1], [.05, .95]])

    monkeypatch.setattr(ev.prepare, "replay", replay)
    models = (Model(),) * 3
    quiet, _ = ev.measure(models, "quiet", None, None, {})
    assert quiet.seconds == 10.1 and quiet.details["outside"] == 2
    sample, _ = ev.measure(models, "attack", None, lambda i: ("dos", "a"), {"dos": 1})
    events = ev.outcomes(sample, dict(isolation_forest=.6, lightgbm=.9), 2)
    assert len(events) == 1 and events[0]["detected_by"] == "RIL"
    assert events[0]["predicted"] == "brute_force" and events[0]["windows"] == 2
    with pytest.raises(ValueError, match="missing"):
        ev.measure(models, "attack", None, lambda i: ("dos", "a"), {"dos": 2})


def test_transfer_rejects_changed_archive_before_fitting(monkeypatch, tmp_path):
    base = tmp_path / "weights.zip"
    base.write_bytes(b"changed")
    (tmp_path / "thresholds.json").write_text(json.dumps({"source": {"archive": "prior"}}))
    monkeypatch.setattr(ev, "BASE", base)
    monkeypatch.setattr(ev.prepare, "BUILD", tmp_path)
    with pytest.raises(ValueError, match="incompatible calibration"):
        ev.run(True, False, tmp_path)


def test_baseline_requires_reviewed_manifest(monkeypatch, tmp_path):
    base = tmp_path / "weights.zip"
    with ZipFile(base, "w") as archive:
        archive.writestr("manifest.json", "{}")
    monkeypatch.setattr(ev, "BASE", base)
    with pytest.raises(ValueError, match="unexpected baseline manifest"):
        ev.models()


def test_transfer_without_detailed_reports(monkeypatch, tmp_path):
    base = tmp_path / "weights.zip"
    with ZipFile(base, "w") as archive:
        archive.writestr("manifest.json", '{"sha256": {}}')
    monkeypatch.setattr(ev, "BASE", base)
    monkeypatch.setattr(ev.prepare, "BUILD", tmp_path)
    monkeypatch.setattr(ev, "models", lambda: (None, None, SimpleNamespace(model_to_string=lambda: "reduced")))

    def records(root, fetch, transfer):
        prefix = "new" if transfer else "old"
        yield prefix + "-attack", True
        yield prefix + "-bg", False

    def measure(models, name, attack):
        if attack:
            data = np.array([[0, .6, .99, .95]])
            events = [dict(id="1", label="dos", windows=1, predicted="dos", without_scan="dos")]
        else:
            data = np.array([[1, .7, .99, .98], [0, .1, .1, .1]])
            if name == "new-bg":
                data[1, 1] = .7
            events = []
        sample = ev.Sample(name, 0 if attack else 7200, data, data, events, {})
        return sample, sample

    monkeypatch.setattr(ev.validation, "records", records)
    monkeypatch.setattr(ev, "measure", measure)
    ev.run(False, False, tmp_path)
    report = tmp_path / "calibration.json"
    digest = ev.train.digest(report)
    report.unlink()
    settings = json.loads((tmp_path / "thresholds.json").read_text())
    assert settings["calibration_sha256"] == digest
    with ZipFile(tmp_path / "models-calibrated.zip") as archive:
        assert json.loads(archive.read("manifest.json"))["calibration_sha256"] == digest
    ev.run(True, False, tmp_path)
    result = json.loads((tmp_path / "transfer.json").read_text())
    assert result["calibration_sha256"] == digest
    for key in ("full", "without_scan"):
        assert settings[key] == {k: result[key][k] for k in ("policy", "thresholds")}
        metrics = result[key]["modes"]["RIL"]
        assert metrics["detected"] == 1 and metrics["cards"] == 2
        assert metrics["extra"] == 1 and metrics["extra_per_hour"] == .5
    monkeypatch.setattr(ev.validation, "records", lambda *_: records(tmp_path, False, False))
    with pytest.raises(ValueError, match="used in calibration"):
        ev.run(True, False, tmp_path)


def test_confirmation_is_causal_per_detector_service_and_second():
    rows = np.array([[0, .8, .2, .4], [0, .7, .9, .8], [1, .9, .9, .5],
                     [0, .4, .8, .9], [0, .7, .9, .8]])
    keys = [(0, "a"), (0, "a"), (100_000, "b"), (900_000, "a"), (1_000_000, "a")]
    confirmed = ev.confirmed(rows, keys)
    np.testing.assert_array_equal(confirmed[:, 0], rows[:, 0])
    assert not confirmed[[0, 1, 2, 4], 1:].any()
    np.testing.assert_allclose(confirmed[3, 1:], [.4, .8, .8])
    # Different models cannot confirm one another's signals.
    separate = np.array([[0, .8, 0, 0], [0, 0, .9, .9]])
    assert not ev.confirmed(separate, [(0, "a"), (100_000, "a")]).any()


def test_combined_preserves_immediate_alerts_and_uses_frozen_cutoffs():
    raw = np.array([[0, .3, .999, .8], [0, .3, .96, .7], [0, .68, .99, .7], [0, .3, .99, .7]])
    repeats = np.array([[0, 0, 0, 0], [0, .3, .95, .7], [0, 0, 0, 0], [0, .2, .93, .6]])
    single = ev.Sample("quiet", 3600, raw, raw, [], {})
    slow = ev.Sample("quiet", 3600, repeats, repeats, [], {})
    frozen = dict(policy="combined", thresholds=dict(isolation_forest=.68, lightgbm=.95, lightgbm_immediate=.995))
    report = ev.compare([single], [slow], 2, frozen)
    assert report["modes"]["I"]["cards"] == 1
    assert report["modes"]["L"]["cards"] == 2
    assert report["modes"]["RIL"]["extra_per_hour"] == 3  # Never retune to meet the cap here.
    assert report["thresholds"] == frozen["thresholds"]


def test_truncated_last_frame_only_in_temporary_copy(monkeypatch, tmp_path):
    import struct

    from ml.training import validation

    entry = struct.pack("<4I", 1, 0, 4, 4)
    data = b"header" + entry + b"ab"
    path = tmp_path / "source.pcap"
    path.write_bytes(data)
    folder = tmp_path / "work"
    folder.mkdir()
    assert validation.whole_frames(path, folder) == path
    monkeypatch.setattr(validation, "INCOMPLETE_TAILS", {path.name: 6})
    assert validation.whole_frames(path, folder).read_bytes() == b"header"
    assert path.read_bytes() == data
    path.write_bytes(data + b"cd")
    with pytest.raises(ValueError, match="unexpected"):
        validation.whole_frames(path, folder)

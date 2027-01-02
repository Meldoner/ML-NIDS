import json
from types import SimpleNamespace
import warnings

import numpy as np
import pytest

from ml import features
from ml.service import detector
from ml.training import acceptance, comparison as run, comparison_data as data, comparison_metrics as metrics
from scripts import pack_compare


def test_comparison_catalog_bound_to_source_splits_and_training_exclusions(tmp_path, monkeypatch):
    parts = run.splits()
    actual = [r for part in parts.values() for r in part]
    assert [len(group) for group in parts.values()] == [11, 23]
    assert [(r["split"], r["name"], r["source_sha256"], r["label"]) for r in actual] == [
        (s, n, r["sha256"], r["label"]) for s, _, n, r in data.selection()]
    assert len({r["sha256"] for r in actual}) == len(actual)
    assert metrics.thresholds(1) == detector.RELEASE["thresholds"]["lightgbm"]
    monkeypatch.setattr(run, "CONFIG", tmp_path / "comparison.json")
    for record in (dict(actual[0], split="test", name="copy.pcap"),
                   dict(actual[0], name="vpn_ftps_A.pcap", source_sha256="1"*64)):
        run.CONFIG.write_text(json.dumps(actual + [record]))
        with pytest.raises(ValueError, match="overlapping"):
            run.splits()


def test_comparison_disk_limit_and_checksum(tmp_path, monkeypatch):
    monkeypatch.setattr(data.shutil, "disk_usage", lambda _: SimpleNamespace(free=run.RESERVE + 32*2**20))
    run.check_space(tmp_path)
    with pytest.raises(OSError, match="14 GiB"):
        run.check_space(tmp_path, 1)
    path = tmp_path / "sample.npz"
    path.write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="checksum"):
        metrics.load_record(path, {"sha256": "0"*64})


def test_fixed_go_budget_includes_both_models_and_uses_elapsed_time():
    def report(seconds):
        cards = {"rule": dict(rule="syn_flood", predicted="dos"),
                 "forest": dict(rule="", predicted=""), "classifier": dict(rule="", predicted="dos")}
        bg = {mode: dict(signals=3, cards=cards) for mode in acceptance.MODES}
        return metrics.summarize({"capture": dict(
            events={"episode": dict(label="dos")}, hits={}, labelled_counts={"episode": 1}, eligible={},
            background_utc_5s=list(range(seconds // 5)), background=bg)})

    boundary = report(7200)
    rejected = report(7195)
    assert boundary["modes"]["RIL"]["additional_per_hour"] == 1
    assert boundary["modes"]["L"]["confusion"]["dos"]["missed"] == 1
    assert boundary["modes"]["L"]["macro_f1"] == 0
    rejected["modes"]["L"]["macro_f1"] = 1
    assert metrics.choose({1: boundary, 10: rejected}) == 1
    assert metrics.choose({10: rejected}) is None


@pytest.mark.parametrize("calibration_pass,test_pass", [(False, True), (True, False), (True, True)])
def test_budget_failure_cannot_promote_candidate(tmp_path, monkeypatch, calibration_pass, test_pass):
    monkeypatch.setattr(run, "train_one", lambda *args: (None, {}))
    monkeypatch.setattr(run, "check_space", lambda *args: None)
    monkeypatch.setattr(run, "splits", lambda: dict(calibration="tune", test="held"))
    calls = []

    def evaluate(split, model, factors):
        calls.append(split)
        allowed = calibration_pass if split == "tune" else test_pass
        if split == "held":
            assert (tmp_path / "mlp-calibration.json").is_file()
            assert factors == ([10] if calibration_pass else [1])
        return {f: dict(modes=dict(L=dict(macro_f1=1 if f == 10 else 0),
                                   RIL=dict(detected=3, additional=0, additional_per_hour=0, limit_met=allowed))) for f in factors}

    monkeypatch.setattr(metrics, "evaluate", evaluate)
    run.experiment("mlp", tmp_path)
    result = json.loads((tmp_path / "mlp.json").read_text())
    assert result["budget_pass"] is (calibration_pass and test_pass)
    assert calls == ["tune", "held"]


def test_three_classifiers_keep_order_and_fit_scaler_on_training_only(monkeypatch):
    from sklearn.exceptions import ConvergenceWarning

    monkeypatch.setitem(run.RF, "n_estimators", 2)
    monkeypatch.setitem(run.MLP, "max_iter", 2)
    monkeypatch.setitem(run.MLP, "batch_size", 64)
    x = np.random.default_rng(42).random((600, len(features.NAMES)))
    y = np.arange(len(x)) % len(metrics.CLASSES)
    for name in run.MODELS:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ConvergenceWarning)
            model, _ = run.fit(name, x, y)
        if name == "lightgbm":
            scores = model.predict(x[:20], num_threads=1)
        else:
            assert model.classes_.tolist() == list(range(len(metrics.CLASSES)))
            scores = model.predict_proba(x[:20])
        if name == "mlp":
            np.testing.assert_allclose(model[1].mean_, np.log1p(x).mean(axis=0))
        assert scores.shape == (20, 5)
        np.testing.assert_allclose(scores.sum(axis=1), 1)


def test_comparison_windows_files_and_offline_entry_point():
    for path in pack_compare.FILES:
        if not path.endswith(".npz"):
            assert (pack_compare.ROOT / path).is_file()
    command = (pack_compare.ROOT / "tools/compare.cmd").read_text()
    assert "ml.training.comparison %*" in command and "--fetch" not in command
    assert "14 GiB reserve" in command

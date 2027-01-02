import json

import pytest

from scripts import captures, verify_agent


MANIFEST = json.loads(captures.MANIFEST.read_text())
REFERENCE = json.loads(captures.MANIFEST.with_name("python-baseline.json").read_text())


def test_reference_and_splits_agree():
    rows = MANIFEST["episodes"]
    captures.validate(rows)
    assert captures.digest(MANIFEST) == REFERENCE["manifest_sha256"]
    assert {row["episode"] for row in rows} == REFERENCE["episodes"].keys()
    for row in rows:
        result = REFERENCE["episodes"][row["episode"]]
        assert ("by_rule" in result) == (row["split"] == "dev")
        assert result["duration_s"] == captures.epoch(row["end"]) - captures.epoch(row["start"])


@pytest.mark.parametrize("field", ["episode", "sha256", "start", "offset"])
def test_reject_leakage_across_splits(field):
    a = MANIFEST["episodes"][0]
    b = dict(a, episode="other", sha256="0" * 64, split="test", offset=a["offset"] + a["length"],
             start=a["end"], end="2017-07-03T16:01:00Z")
    captures.validate([a, b])  # Adjacent half-open intervals are allowed.
    b[field] = a[field]
    with pytest.raises(ValueError, match="Duplicate|Overlapping"):
        captures.validate([a, b])


def test_no_implicit_download_or_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(captures, "CACHE", tmp_path)
    monkeypatch.setattr(captures, "byte_range", lambda *args: pytest.fail("unexpected request"))
    row = MANIFEST["episodes"][0]
    with pytest.raises(FileNotFoundError):
        captures.sample(row, MANIFEST["revision"], fetch=False)
    path = tmp_path / (row["episode"] + ".pcapng")
    path.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="SHA-256"):
        captures.sample(row, MANIFEST["revision"], fetch=True)
    assert path.read_bytes() == b"corrupted"


def test_development_excludes_reserved_captures():
    selected = captures.development()
    assert selected.keys() == {key for key, value in REFERENCE["episodes"].items() if "by_rule" in value}
    for name, (row, revision, result) in selected.items():
        assert row["episode"] == name
        assert revision == MANIFEST["revision"]
        assert result == REFERENCE["episodes"][name]


def test_agent_reference_allows_new_counters_but_requires_every_measurement():
    expected = json.loads(captures.MANIFEST.with_name("go-agent.json").read_text())
    report = {name: dict(fields, queue_depth=0) for name, fields in expected.items()}
    verify_agent.check_reference(report, expected)
    report["fri-scan"]["batches"] += 1
    with pytest.raises(ValueError, match="fri-scan: batches"):
        verify_agent.check_reference(report, expected)
    del report["fri-scan"]["batches"]
    with pytest.raises(ValueError, match="fri-scan: batches"):
        verify_agent.check_reference(report, expected)
    del report["fri-scan"]
    with pytest.raises(ValueError, match="different development captures"):
        verify_agent.check_reference(report, expected)

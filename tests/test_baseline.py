import csv
import json
from pathlib import Path

import pytest

from analyzer.rules import RuleEngine
from scripts import baseline


MANIFEST = json.loads(baseline.MANIFEST.read_text())
REFERENCE = json.loads(baseline.MANIFEST.with_name("python-baseline.json").read_text())


def test_reference_and_splits_agree():
    rows = MANIFEST["episodes"]
    baseline.validate(rows)
    assert baseline.digest(MANIFEST) == REFERENCE["manifest_sha256"]
    assert {row["episode"] for row in rows} == REFERENCE["episodes"].keys()
    for row in rows:
        result = REFERENCE["episodes"][row["episode"]]
        assert ("by_rule" in result) == (row["split"] == "dev")
        assert result["duration_s"] == baseline.epoch(row["end"]) - baseline.epoch(row["start"])


@pytest.mark.parametrize("field", ["episode", "sha256", "start", "offset"])
def test_reject_leakage_across_splits(field):
    a = MANIFEST["episodes"][0]
    b = dict(a, episode="other", sha256="0" * 64, split="test", offset=a["offset"] + a["length"],
             start=a["end"], end="2017-07-03T16:01:00Z")
    baseline.validate([a, b])  # Adjacent half-open intervals are allowed.
    b[field] = a[field]
    with pytest.raises(ValueError, match="Duplicate|Overlapping"):
        baseline.validate([a, b])


def test_no_implicit_download_or_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(baseline, "CACHE", tmp_path)
    monkeypatch.setattr(baseline, "byte_range", lambda *args: pytest.fail("unexpected request"))
    row = MANIFEST["episodes"][0]
    with pytest.raises(FileNotFoundError):
        baseline.sample(row, MANIFEST["revision"], fetch=False)
    path = tmp_path / (row["episode"] + ".pcapng")
    path.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="SHA-256"):
        baseline.sample(row, MANIFEST["revision"], fetch=True)
    assert path.read_bytes() == b"corrupted"


@pytest.mark.parametrize("episode,syn_count", [("fri-scan", 21), ("wed-goldeneye", 0)])
def test_coursework_port_scan_in_both_directions(episode, syn_count):
    # Pin observed MVP behavior, including the unwanted alert on server replies.
    path = Path(__file__).parent / "fixtures/port_scan.csv"
    with path.open(newline="") as file:
        flows = [row for row in csv.DictReader(file) if row["episode"] == episode]
    assert len(flows) == 21
    assert sum(int(row["syn_count"]) for row in flows) == syn_count
    engine = RuleEngine()
    for index, row in enumerate(flows, start=1):
        row.pop("episode")
        row["timestamp"] = float(row["timestamp"])
        for field in ("src_port", "dst_port", "syn_count", "ack_count"):
            row[field] = int(row[field])
        alerts = engine.process_packet(row)
        if index <= 20:
            assert alerts == []
        else:
            assert [a["rule"] for a in alerts] == ["port_scan"]
            assert alerts[0]["metadata"] == {"port_count": 21}
            if episode == "fri-scan":
                assert alerts[0] == REFERENCE["episodes"][episode]["first_port_scan"]
            else:
                assert alerts[0]["src_port"] == 80

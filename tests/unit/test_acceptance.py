import struct
import subprocess

import pytest

from scripts import acceptance, benchmark_rules


@pytest.mark.parametrize("memory", [False, True])
def test_postgres_tmpfs_is_opt_in(monkeypatch, memory):
    from scripts import verify_dashboard

    commands = []

    def output(args, **kwargs):
        commands.append(args)
        return "temporary" if args[1] == "run" else "127.0.0.1:12345"

    monkeypatch.setattr(subprocess, "check_output", output)
    monkeypatch.setattr(subprocess, "run", lambda args, **kwargs: subprocess.CompletedProcess(args, 0))
    with verify_dashboard.database((), **({"memory": True} if memory else {})):
        command = commands[0]
        assert ("--tmpfs" in command) is memory
        if memory:
            assert command[command.index("--tmpfs") + 1] == "/var/lib/postgresql/data:rw,size=2g"


def test_identical_alerts_must_match_by_summary_and_multiplicity():
    hit = [0, 20, "port_scan", "medium"]
    later = [0, 21, "port_scan", "medium"]
    result = benchmark_rules.compare([hit, hit], [hit, later])
    assert result == {"only_python": [tuple(hit)], "only_go": [tuple(later)]}


def test_rule_and_ml_count_once_even_after_promotion():
    intervals = {
        "1": dict(first_seen_us=5, end_us=10, stats={"packet_count": 1}),
        "2": dict(first_seen_us=17, end_us=20, stats={"packet_count": 1}),
    }
    positive = {"lightgbm": {"triggered": True, "interval_id": "1"}}
    ml = dict(episode_id="a", rule="", interval_ids=["1"], assessments=positive)
    promoted = dict(ml, rule="port_scan", interval_ids=["2", "1"])
    rule = dict(episode_id="b", rule="syn_flood", interval_ids=["1"])
    update = dict(rule, assessments={"isolation_forest": {"triggered": True, "interval_id": "2"}})
    expected = acceptance.expected_signals(None, [ml, promoted, rule, update, update], intervals)
    assert expected == {"rule/a": 17, "ml_new/a": 10, "rule/b": 5, "ml_update/b": 20}


def test_deadlines_include_misses_and_accept_exact_limits():
    expected = {f"rule/{i}": 10 for i in range(20)}
    expected.update({"ml_update/1": 20, "ml_new/2": 20})
    shown = {f"rule/{i}": 1_000_100 for i in range(19)}
    shown.update({"ml_update/1": 2_000_101, "ml_new/2": 2_000_100, "rule/extra": 110})
    result = acceptance.deadlines(expected, {10: 100}, {20: 100}, shown)
    rule = result["summary"]["rule"]
    assert rule["pass_95"] and rule["missing"] == 1 and rule["on_time"] == 19
    assert result["summary"]["ml"]["on_time"] == 1
    assert not result["summary"]["ml"]["pass_95"]
    assert result["summary"]["ml"]["p95"] == 2_000_001
    assert result["unexpected"] == ["rule/extra"]
    assert acceptance.deadlines({}, {}, {}, {})["summary"]["rule"]["pass_95"] is None
    with pytest.raises(ValueError, match="Clock"):
        acceptance.deadlines({"rule/a": 10}, {10: 100}, {}, {"rule/a": 99})


def test_missing_start_cannot_pass_even_when_a_row_is_visible():
    result = acceptance.deadlines({"ml_new/a": 20}, {}, {}, {"ml_new/a": 100})
    assert result["summary"]["ml"]["missing"] == 1
    assert result["summary"]["ml"]["pass_95"] is False
    assert result["summary"]["ml"]["p95"] is None


def test_ambiguous_threshold_stops_the_measurement():
    flow = dict(interval_id="7", stats={"packet_count": 3, "syn_count": 2, "ack_count": 0})
    with pytest.raises(ValueError, match="ambiguous threshold"):
        acceptance.threshold(None, "syn_flood", flow)
    flow["stats"].update(fin_only_count=1, null_flag_count=0, xmas_flag_count=0)
    with pytest.raises(ValueError, match="ambiguous threshold"):
        acceptance.threshold(None, "port_scan", dict(flow, protocol="TCP"))


def test_per_second_rates_keep_quiet_seconds_and_deduplicate_flows():
    lines = ["frame 1000 2000 62", "frame 1000 2010 42", "window 100000 52000", "frame 2001000 1002100 70"]
    intervals = {i: {"first_seen_us": at, "src_ip": "192.0.2.1"} for i, at in enumerate((1000, 1000, 2001000))}
    frames, windows, traffic = acceptance.trace(lines, intervals, 2, 0, 3_000_000)
    assert frames[1000] == 2000 and windows[100000] == 52000
    assert traffic["lag_us"]["last"] == 100
    assert traffic["per_source_second"] == {
        "frames": {"mean": 1, "peak": 2}, "bytes": {"mean": 58, "peak": 104},
        "active_flows": {"mean": 2/3, "peak": 1},
    }


def test_long_run_shifts_timestamps_and_keeps_one_header(tmp_path):
    row = dict(episode="training-fri-scan", start="2017-07-07T17:52:00Z")
    source = tmp_path / "source.pcapng"
    header = bytes(acceptance.captures.HEADER)
    block = struct.pack("<8I", 6, 32, 0, 3, 0xffffffff, 0, 0, 32)
    source.write_bytes(header + block)
    path, info = acceptance.series(source, row, 2, tmp_path)
    assert info["end"] == "2017-07-07T17:52:30Z"
    assert path.read_bytes() == header + block + struct.pack("<8I", 6, 32, 0, 4, 14_999_999, 0, 0, 32)
    assert source.read_bytes() == header + block
    with pytest.raises(ValueError, match="training-fri-scan"):
        acceptance.series(source, dict(row, episode="thu-scan"), 2, tmp_path)


def test_lag_across_cycles_uses_one_clock():
    lines = ["frame 1000 2000 62", "frame 15000000 7501800 42", "frame 15000300 7501850 70"]
    _, _, traffic = acceptance.trace(lines, {}, 2, 0, 30_000_000)
    assert [v["last"] for v in traffic["per_15s_lag_us"]] == [0, 200]
    assert traffic["lag_us"]["maximum"] == 300

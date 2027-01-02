import json

from ml.training import acceptance


def test_specific_rule_time_is_separate_from_first_flood(tmp_path):
    rows = []
    for n, rule in enumerate(("syn_flood", "slow_tcp", "slow_tcp")):
        at = (1 + 10*n) * 1_000_000
        flow = dict(interval_id=str(n), start_us=at, first_seen_us=at+1, src_ip="192.0.2.1",
                    dst_ip="192.0.2.2", protocol="TCP", dst_port=80)
        rows.append(dict(batch=str(n), label="event", flow=flow, eligible=True, rules=[rule]))
    path = tmp_path / "signals.ndjson"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    with path.open("rb") as stream:
        hits = acceptance.group(stream)["hits"]["event"]
    assert hits["first_us"] == {"R": 1_000_001}
    assert hits["first_rule_us"] == {"syn_flood": 1_000_001, "slow_tcp": 11_000_001}
    assert hits["rules"] == {"syn_flood": 1, "slow_tcp": 2}
    assert acceptance.kind(["slow_tcp"], None) == "flood"


def test_real_confirmation_grouping_and_promotion(tmp_path):
    rows = []

    def add(tick, label, port=80, rules=(), **scores):
        at = 10_000_000 + tick * 100_000
        flow = dict(interval_id=str(len(rows)), start_us=at, first_seen_us=at+1,
                    src_ip="192.0.2.1", dst_ip="192.0.2.2", protocol="TCP", dst_port=port)
        rows.append(dict(batch=str(tick), label=label, flow=flow, eligible=True, rules=rules, **scores))

    pending = dict(light=0.998, predicted="dos")
    add(0, "same_tick", **pending)
    add(0, "same_tick", **pending)
    add(1, "other_port", port=81, **pending)
    add(1, "other_class", light=0.999, predicted="brute_force")
    add(2, "confirmed", **pending)
    add(10, "new_second", **pending)
    add(11, "forest", isolation=0.7)
    add(50, "background", light=1, predicted="dos", immediate=True)
    add(51, "background", rules=["syn_flood"])
    add(52, "background", rules=["port_scan"], port=82)
    add(53, "background", rules=["port_scan"], port=83)
    add(54, "background", isolation=0.71, port=84)
    path = tmp_path / "signals.ndjson"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    with path.open("rb") as stream:
        result = acceptance.group(stream)
    assert set(result["hits"]) == {"confirmed", "forest"}
    assert result["hits"]["confirmed"]["first_us"] == {"L": 10_200_001}
    assert result["hits"]["forest"]["first_us"] == {"I": 11_100_001}
    bg = result["background"]
    assert {mode: len(bg[mode]["cards"]) for mode in acceptance.MODES} == {
        "R": 2, "I": 1, "L": 1, "IL": 2, "RI": 3, "RL": 2, "RIL": 3}
    promoted = bg["RIL"]["cards"][next(iter(bg["L"]["cards"]))]
    assert promoted["rule"] == "syn_flood" and promoted["predicted"] == "dos"
    assert bg["RIL"]["signals"] == 5


def test_sensor_history_is_separate_from_features_and_matches_confirmation(tmp_path):
    from types import SimpleNamespace
    import numpy as np
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
    from ml.service.detector import RELEASE

    def frame(at, client_port, reply=False):
        a, b = "192.0.2.1", "192.0.2.2"
        src, dst = (b, a) if reply else (a, b)
        ports = (1883, client_port) if reply else (client_port, 1883)
        packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst)
                  / TCP(sport=ports[0], dport=ports[1], flags="PA" if reply else "S"))
        if reply:
            packet = packet / Raw(b"data")
        packet.time = at
        return packet

    path = tmp_path / "session.pcap"
    wrpcap(str(path), [frame(1, 39999), frame(7.11, 40000), frame(7.22, 40000, True),
                       frame(7.33, 40001), frame(7.44, 40001, True), frame(7.55, 40002), frame(8.0, 40003)])
    forest = SimpleNamespace(score_samples=lambda x: -np.full(len(x), .4))
    boost = SimpleNamespace(predict=lambda x, num_threads: np.array(
        [[.0015, 0, .9985, 0, 0] if row[13] else [1, 0, 0, 0, 0] for row in x]))
    model = SimpleNamespace(forest=forest, boost=boost)
    inputs = []
    for enabled in (False, True):
        replay = list(acceptance.replay(path, {}, confirmation=enabled))
        inputs.append([x for _, _, _, x in replay])
        chunk = [(batch, i, rules, "background", x) for batch, i, rules, x in replay]
        rows = list(acceptance.candidates(model, chunk, limits=RELEASE["thresholds"]))
        assert len(rows) == 3
        assert [r.get("prior_syns_answered", False) for r in rows] == [False, enabled, enabled]
        signals = tmp_path / "signals.ndjson"
        signals.write_text("".join(json.dumps(r) + "\n" for r in rows))
        with signals.open("rb") as stream:
            result = acceptance.group(stream)["background"]["RIL"]
        assert len(result["cards"]) == (0 if enabled else 1)
        assert result["signals"] == (0 if enabled else 2)
    assert inputs[0] == inputs[1]
    assert all(len(x) == 26 for x in inputs[0] if x is not None)


def test_compact_comparison_preserves_go_groups_and_moderate_dos():
    from types import SimpleNamespace

    import numpy as np
    from ml.service.detector import RELEASE
    from ml.training import comparison_data, comparison_metrics

    def row(j, hits, ready=True):
        at = 10_000_000 + j*100_000
        flow = dict(interval_id=str(j), start_us=at, first_seen_us=at+1, src_ip="a", dst_ip="b",
                    dst_port=1883, protocol="TCP", prior_syns_answered=j == 2)
        return str(j), flow, hits, [float(j)] * 26 if ready else None

    rows = [row(0, ["syn_flood"], False), row(1, []), row(2, []), row(3, []), row(4, []),
            row(55, ["port_scan"]), row(56, [])]
    forest = SimpleNamespace(score_samples=lambda x: -np.where(x[:, 0] == 4, .75, .1))
    boost = SimpleNamespace(predict=lambda x, num_threads: np.array(
        [[.0015, 0, .9985, 0, 0] if j < 5 else [0, 0, 0, 1, 0] for j in x[:, 0]]))
    model = SimpleNamespace(forest=forest, boost=boost)
    chunk = [(b, i, rules, "background", x) for b, i, rules, x in rows]
    original = list(acceptance.candidates(model, chunk, limits=RELEASE["thresholds"]))
    expected = acceptance.group(b"".join(json.dumps(r).encode()+b"\n" for r in original))
    x, context, isolation, info = comparison_data.encode(rows, lambda i: "background", forest)
    info.update(label="benign", name="example")
    probabilities = boost.predict(x, 1)
    stream = comparison_metrics.signals(info, context.T, isolation, 1-probabilities[:, 0],
                                        probabilities.argmax(axis=1), 1)
    # Pseudonymous addresses and interval IDs change card hashes, not their contents.
    actual = acceptance.group(stream)
    for mode, group in expected["background"].items():
        result = actual["background"][mode]
        assert result["signals"] == group["signals"]
        assert sorted(result["cards"].values(), key=lambda c: c["first_us"]) == sorted(
            group["cards"].values(), key=lambda c: c["first_us"])
    assert len(expected["background"]["RIL"]["cards"]) == 3

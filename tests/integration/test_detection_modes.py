import json

from ml.training import acceptance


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

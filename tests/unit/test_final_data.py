import hashlib
import io
import json
import struct
import zlib

import numpy as np
import pytest
from google.protobuf.json_format import MessageToDict
from nids.v1 import predict_pb2 as pb

from ml import features
from ml.service import detector
from ml.training import acceptance, expanded, final_data, refine


@pytest.mark.parametrize("ng", [True, False])
def test_cse_range_keeps_history_and_one_frame_after_end(monkeypatch, ng):
    row = json.loads(final_data.MANIFEST.read_text())["cse"][0]
    start, end = expanded.bounds(row)
    if ng:
        header = struct.pack("<II20xIIH10x", 0x0a0d0d0a, 28, 1, 20, 1)

        def packet(t):
            return struct.pack("<5I12x", 6, 32, 0, t >> 32, t & 0xffffffff)
    else:
        header = struct.pack("<I16xI", 0xa1b2c3d4, 1)

        def packet(t):
            return struct.pack("<4I4s", *divmod(t, 1_000_000), 4, 4, b"data")

    before = start - expanded.HISTORY
    expected = packet(before) + packet(start) + packet(end)
    raw = header + packet(before-1) + expected + packet(end+1)
    prefix = struct.pack("<28xH", row["extra"]) + row["member"].encode()
    body = zlib.compress(raw, wbits=-15)
    row.update(compressed=len(body), header_sha256=hashlib.sha256(prefix).hexdigest())

    def get(url, headers, **options):
        response = final_data.requests.Response()
        response.status_code = 206
        response.raw = io.BytesIO(prefix + bytes(row["extra"]) + body)
        response.headers["Content-Range"] = headers["Range"].replace("=", " ") + "/99999999999"
        return response

    monkeypatch.setattr(final_data.requests, "get", get)
    out = io.BytesIO()
    final_data.cse_slice(row, out)
    assert out.getvalue() == header + expected
    with pytest.raises(ValueError, match="archive member"):
        final_data.cse_slice(dict(row, header_sha256="changed"), io.BytesIO())


def test_held_out_sources_exclude_training_and_calibration():
    spec = json.loads(final_data.MANIFEST.read_text())
    final_data.verify_split(spec)
    training = json.loads(expanded.MANIFEST.read_text())["training"]
    old = training["CICIDS2018"]["episodes"][0]
    with pytest.raises(ValueError, match="CSE"):
        final_data.verify_split(dict(spec, cse=[dict(old, key=old["pcap"])]))
    with pytest.raises(ValueError, match="MQTT"):
        final_data.verify_split(dict(spec, mqtt=training[expanded.MQTT]["files"]))


def test_background_has_full_slots_and_excludes_both_sources_of_attack_times():
    clean = final_data.clean_slots(1, 100_100_000, [(30_000_000, 35_000_000)], [14])
    assert clean == {3, 10, 11, 17, 18, 19}


def test_episode_requires_whole_interval_and_participants():
    row = json.loads(final_data.MANIFEST.read_text())["cse"][1]
    _, select, events, _, _ = final_data.selected(row, None)
    window = dict(events[row["id"]], src_ip=row["sources"][0], dst_ip=row["target"],
                  dst_port=row["dst_port"], protocol=row["protocol"])
    assert select(window) == row["id"]
    for changed in (dict(src_ip="192.0.2.3"), dict(dst_port=443), dict(end_us=window["end_us"]+1)):
        assert select(dict(window, **changed)) is None


def test_projection_matches_live_detector_including_uint64_and_ineligible_rows():
    req = pb.PredictBatchRequest(batch_id="a", sensor_id="s", run_id="r", feature_version=features.VERSION)
    item = req.intervals.add(interval_id="i", start_us=100_000, end_us=200_000)
    for idx, (block, field) in enumerate(features.FIELDS):
        setattr(getattr(item, block), field.name, idx)
    item.window.target_packets = 2 ** 34
    batch = dict(batch_id="a", intervals=[
        dict(interval_id="warmup"), dict(interval_id="i", start_us=100_000, end_us=200_000, partial=False)])
    wire = MessageToDict(req, preserving_proto_field_name=True)
    (_, skip), (_, x) = acceptance.vectors(batch, wire)
    assert skip is None
    np.testing.assert_array_equal([x], detector.matrix(req))
    with pytest.raises(ValueError, match="orphaned"):
        list(acceptance.vectors(dict(batch, intervals=[]), wire))
    with pytest.raises(ValueError, match="misaligned"):
        list(acceptance.vectors(dict(batch, intervals=[dict(batch["intervals"][1], partial=True)]), wire))


def test_sparse_candidates_keep_weak_scores_and_rules_during_warmup(monkeypatch):
    def predictions(model, name, x):
        assert x[:, 0].tolist() == [1, 2, 3, 4]
        if name == detector.FOREST:
            return np.array([0.69, 0.1, 0.1, 0.1])
        return np.array([[p, 1-p, 0, 0, 0] for p in (0.9, 0.002, 0.0005, 0.9)])

    monkeypatch.setattr(detector, "predict", predictions)
    rows = []
    for j in range(5):
        flow = dict(interval_id=str(j), start_us=j*100_000, first_seen_us=j*100_000+1,
                    src_ip="192.0.2.1", dst_ip="192.0.2.2", protocol="TCP")
        rows.append(("batch", flow, [] if j else ["port_scan"], "outside", [j] if j else None))
    warmup, anomaly, weak, strong = acceptance.candidates(detector.Detector(None, None), rows)
    assert warmup["rules"] == ["port_scan"] and not warmup["eligible"]
    assert anomaly["isolation"] == 0.69 and "light" not in anomaly
    assert weak["light"] == 0.998 and not weak["immediate"]
    assert strong["immediate"] and strong["predicted"] == "brute_force"


def test_limit_counts_ml_only_cards_and_only_reviewed_time():
    rule = dict(rule="syn_flood", predicted="dos")
    extra = dict(rule="", predicted="dos")
    bg = {mode: dict(signals=3, cards={"a": rule, "b": extra}) for mode in acceptance.MODES}
    record = dict(background_utc_5s=list(range(720)), background=bg,
                  events={"1": dict(label="dos"), "2": dict(label="ddos"), "3": dict(label="dos")},
                  hits={"1": dict(first_us={"L": 1}, predicted="dos"),
                        "2": dict(first_us={"R": 2, "L": 2}, rules={"udp_flood": 1}, predicted="dos")},
                  eligible={"1": 10, "2": 1}, labelled_counts={"1": 10, "2": 1, "outside": 999})
    result = acceptance.summarize({"test": record})
    assert result["unmatched"] == [("test", "3")]
    with pytest.raises(ValueError, match="unmatched"):
        refine.check_limit(result)
    record["labelled_counts"]["3"] = 1
    refine.check_limit(acceptance.summarize({"test": record}))
    hybrid = result["modes"]["RIL"]
    assert hybrid["detected"] == 2 and hybrid["extra_detections"] == 1
    assert hybrid["additional_per_hour"] == 1 and hybrid["limit_met"]
    assert hybrid["false_cards"] == 2 and hybrid["merged_signals"] == 1
    assert hybrid["by_class"]["dos"]["precision"] == 1/4
    assert hybrid["by_class"]["ddos"]["fn"] == 1
    record["background_utc_5s"].pop()
    assert not acceptance.summarize({"test": record})["modes"]["RIL"]["limit_met"]
    with pytest.raises(ValueError, match="budget"):
        refine.check_limit(acceptance.summarize({"test": record}))
    record["background_utc_5s"].clear()
    assert acceptance.summarize({"test": record})["modes"]["RIL"]["limit_met"] is None
    with pytest.raises(ValueError, match="incomplete"):
        refine.check_limit(acceptance.summarize({"test": record}))

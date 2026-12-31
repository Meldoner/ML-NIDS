"""Model input parity and conservative labelling without downloading any captures."""
import json
from pathlib import Path

import pytest
from nids.v1 import predict_pb2 as pb

from ml import features
from ml.training import prepare

ROOT = Path(__file__).resolve().parents[2]


def test_feature_schema():
    fields = features.schema()
    names = """flow_duration_ms packet_count payload_bytes packets_per_sec bytes_per_sec
               payload_min payload_max payload_mean payload_std iat_min_ms iat_max_ms iat_mean_ms iat_std_ms
               syn_count syn_ack_count ack_count fin_count rst_count psh_count urg_count null_flag_count
               xmas_flag_count source_hosts source_ports service_short_tcp_per_sec target_packets""".split()
    types = (["double", "uint32", "uint32", "double", "double", "uint32", "uint32"] +
             ["double"] * 6 + ["uint32"] * 11 + ["double", "uint64"])
    assert features.NAMES == names
    assert [field["type"] for field in fields] == types
    report = json.loads((ROOT / "docs/experiments/training.json").read_text())
    assert fields == [{k: f[k] for k in ("name", "type")} for f in report["fields"]]
    assert features.VERSION == report["feature_version"] == 2


def test_replay_and_serving_vector(tmp_path):
    from scapy.all import Ether, IP, TCP, Raw, wrpcap

    def frame(at, flags, size=0, reply=False):
        ip, other = "192.0.2.1", "192.0.2.2"
        src, dst = (other, ip) if reply else (ip, other)
        sport, port = (443, 40000) if reply else (40000, 443)
        pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
               IP(src=src, dst=dst) / TCP(sport=sport, dport=port, flags=flags) / Raw(b"x" * size))
        pkt.time = at
        return pkt

    path = tmp_path / "irrelevant-name.pcap"
    packets = [frame(1, "A"), frame(7.21, "S"), frame(7.32, "R", reply=True),
               frame(7.51, "A", 100), frame(7.53, "PA", 100), frame(7.56, "A", 100), frame(8, "S")]
    wrpcap(str(path), packets)
    rows = list(prepare.replay(path))
    assert rows[0][1] is None and rows[-1][1] is None
    flow, vector = rows[-2]
    assert flow["first_seen_us"] == 7_510_000
    assert vector == [50, 3, 300, 30, 3000, 100, 100, 100, 0, 20, 30, 25, 5,
                      0, 0, 3, 0, 0, 1, 0, 0, 0, 1, 1, 0.2, 4]
    # The next packet keeps this interval closed but cannot affect its counters.
    packets[-1] = frame(8.02, "F", 150)
    wrpcap(str(path), packets)
    assert list(prepare.replay(path))[-2][1] == vector

    # These three fields are present but always zero in the selected real rows.
    packets[-1:-1] = [frame(7.61, "FPU"), frame(7.62, "")]
    wrpcap(str(path), packets)
    rare = list(prepare.replay(path))[-2][1]
    assert rare[19:22] == [1, 1, 1]

    item = pb.IntervalInput(interval_id="unrelated", start_us=1, end_us=100001)
    for (group, field), value in zip(features.FIELDS, vector, strict=True):
        setattr(getattr(item, group), field.name, value)
    assert features.vector(pb.IntervalInput.FromString(item.SerializeToString()), 2) == vector
    with pytest.raises(ValueError, match="version"):
        features.vector(item, 1)
    item.window.ClearField("source_ports")
    with pytest.raises(ValueError, match="source_ports"):
        features.vector(item, 2)
    item.window.source_ports = 0
    item.features.iat_min_ms = float("nan")
    with pytest.raises(ValueError, match="iat_min_ms"):
        features.vector(item, 2)


def test_matching_requires_direction_time_and_unambiguous_class():
    row = dict(label="brute_force", src_ip="a", dst_ip="b", protocol="TCP", dst_port=22)
    i = dict(row, src_port=40000, first_seen_us=119_999_999)
    key = (1, 6, "a", 40000, "b", 22)
    reverse = (1, 6, "b", 22, "a", 40000)
    lookup = {key: {"SSH-Patator"}}
    assert prepare.match(i, row, "SSH-Patator", lookup) == "selected"
    assert prepare.match(dict(i, first_seen_us=120_000_000), row, "SSH-Patator", lookup) == "unmatched"
    assert prepare.match(dict(i, dst_port=23), row, "SSH-Patator", lookup) == "outside"
    assert prepare.match(dict(i, src_ip="b"), row, "SSH-Patator", lookup) == "outside"
    assert prepare.match(i, row, "SSH-Patator", {reverse: {"BENIGN"}}) == "unmatched"
    assert prepare.match(i, row, "SSH-Patator", {**lookup, reverse: {"BENIGN"}}) == "conflicting"
    assert prepare.match(i, row, "SSH-Patator", {key: {"SSH-Patator", "BENIGN"}}) == "conflicting"


def test_expanded_training_separate_from_holdout(tmp_path, monkeypatch):
    rows = prepare.sources()
    assert len(rows) == 5 and all(row["split"] == expanded["split"] == "dev" for row, expanded, _, _ in rows)
    manifest = json.loads(prepare.SOURCES.read_text())
    file = tmp_path / "sources.json"
    monkeypatch.setattr(prepare, "SOURCES", file)
    manifest["mon-normal"]["end"] = "2017-07-04T11:55:01Z"
    file.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="Overlapping"):
        prepare.sources()
    manifest["thu-scan"] = {}
    file.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="split"):
        prepare.sources()


def test_training_outputs_keep_metadata_separate(tmp_path, monkeypatch):
    row = dict(episode="example", label="benign", start="2017-07-03T16:00:00Z", end="2017-07-03T16:00:01Z")
    t = 1499097600000000
    flow = dict(interval_id="id", protocol="TCP", src_ip="a", dst_ip="b", src_port=40000, dst_port=22,
                first_seen_us=t, start_us=t, end_us=t+100000, partial=False)
    history = dict(flow, start_us=t-100000, end_us=t)
    lookup = {(t // 60000000, 6, "a", 40000, "b", 22): {"BENIGN"}}
    vector = list(range(26))
    monkeypatch.setattr(prepare, "BUILD", tmp_path)
    monkeypatch.setattr(prepare, "sources", lambda: [(row, {}, "", {"label": "BENIGN"})])
    monkeypatch.setattr(prepare.captures, "sample", lambda *args: None)
    monkeypatch.setattr(prepare, "labels_file", lambda *args: None)
    monkeypatch.setattr(prepare, "reference", lambda *args: lookup)
    monkeypatch.setattr(prepare, "replay", lambda _: [(history, vector), (flow, vector), (dict(flow, partial=True), None)])
    result = prepare.prepare()
    assert result["episodes"]["example"] == {"history": 1, "selected": 1, "partial": 1}
    folder = tmp_path / "training"
    assert (folder / "features.csv").read_text().splitlines() == [
        ",".join(features.NAMES), ",".join(map(str, vector))]
    assert (folder / "labels.csv").read_text().splitlines() == ["label,episode,interval_id", "benign,example,id"]


def test_replay_rejects_misaligned_batches():
    batch = {"batch_id": "expected", "intervals": []}
    with pytest.raises(ValueError, match="unexpected batch"):
        list(prepare.aligned(batch, b'{"batch_id": "different"}'))
    assert list(prepare.aligned(batch, b"null\n")) == []

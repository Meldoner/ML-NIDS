"""Executable examples for the Go API and the Go/Python ML contract."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from google.protobuf.json_format import ParseDict
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from nids.v1 import predict_pb2 as pb
from nids.v1 import predict_pb2_grpc as rpc


ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts"
API = yaml.safe_load((CONTRACTS / "openapi.yaml").read_text())


def example(name):
    return json.loads((CONTRACTS / "examples" / f"{name}.json").read_text())


def validate(name, data):
    schema = {"components": API["components"], "$ref": f"#/components/schemas/{name}"}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)


def test_interval_and_episode():
    for schema in API["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)
    batch = example("traffic-v2")
    validate("TrafficBatch", batch)
    validate("Receipt", {
        "batch_id": batch["batch_id"], "received_at_us": 1499449928810000, "duplicate": False,
    })
    episode = example("episode")
    validate("Episode", episode)
    reference = json.loads((ROOT / "docs/experiments/python-baseline.json").read_text())
    alert = reference["episodes"]["fri-scan"]["first_port_scan"]
    assert episode["first_seen_us"] == round(alert["timestamp"] * 1_000_000)
    assert episode["port_count"] == alert["metadata"]["port_count"]
    assert episode["ml_status"] == "unavailable_legacy"
    for field in ("src_ip", "dst_ip", "rule"):
        assert episode[field] == alert[field]


def test_access_contract():
    user = dict(username="operator", roles=["admin", "analyst"], version=1, disabled=False)
    validate("Account", user)
    validate("AccountUpdate", user)
    validate("NewAccount", dict(username="viewer", roles=["viewer"], password="example-long-passphrase"))
    decision = dict(revision=1, status="confirmed")
    validate("Review", decision)
    validate("ReviewEntry", dict(actor="operator", decided_at="2026-12-30T12:00:00Z", episode_id="ep",
                                 decision_id="d", previous_status="unreviewed", review_status="confirmed"))
    for schema, invalid in [
        ("Roles", []), ("Roles", ["admin", "admin"]), ("Roles", ["root"]),
        ("Account", dict(user, password="example-long-passphrase")),
        ("Review", dict(decision, actor="someone")), ("Review", dict(decision, revision=0)),
        ("Review", dict(decision, status="unreviewed")),
    ]:
        with pytest.raises(ValidationError):
            validate(schema, invalid)


def test_monitoring_contract():
    pulse = dict(sensor_id="edge", run_id="run", state="live", packets=12, drops=0, unconfirmed_intervals=0)
    validate("Heartbeat", pulse)
    for fields in ({"state": "lost"}, {"drops": -1}, {"unknown": 1}):
        with pytest.raises(ValidationError):
            validate("Heartbeat", pulse | fields)
    snapshot = dict(sensors=[dict(pulse, state="lost", last_seen_us=123)],
                    queue=dict(records=0, bytes=0, limit=4096, warning=False, blocked=False, alerts=[]),
                    history_failed=False, flow_failed=True, cleanup_failed=False,
                    flow_unconfirmed=21, unconfirmed_alerts=0, rejected_batches=0)
    validate("MonitorStatus", snapshot)
    with pytest.raises(ValidationError):
        validate("MonitorStatus", dict(snapshot, flow_unconfirmed=-1))


@pytest.mark.parametrize("kind", ["pcap", "pcapng"])
def test_agent_emits_v2_from_capture(tmp_path, kind):
    from decimal import Decimal
    from scapy.all import Dot1Q, Ether, ICMP, IP, IPv6, TCP, UDP, wrpcap, wrpcapng

    fixture = example("traffic-v2")["intervals"][0]
    start = fixture["start_us"]
    link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    ip = IP(src=fixture["src_ip"], dst=fixture["dst_ip"])
    frames = []
    for offset, flags in [(0, None), (10_000, "A"), (60_000, "PA"), (30_000, "A"), (100_000, None)]:
        if flags is None:
            frame = link / IPv6(src="::1", dst="::1")
        else:
            tcp = TCP(sport=fixture["src_port"], dport=fixture["dst_port"], flags=flags)
            frame = link / Dot1Q(vlan=3) / ip / tcp / (b"x" * 100)
        frame.time = Decimal(start + offset) / 1_000_000
        frames.append(frame)
    for protocol in (ICMP(), UDP(sport=53, dport=12345)):
        frame = link / ip / protocol / b"abc"
        frame.time = Decimal(start + 105_000) / 1_000_000
        frames.append(frame)
    path = tmp_path / "capture.bin"  # Detect the format from bytes, not the extension.
    (wrpcapng if kind == "pcapng" else wrpcap)(str(path), frames)
    proc = subprocess.run(
        [ROOT / "build/ml-nids-agent", "-sensor-id", "dev", "-run-id", "scan",
         "-pcap", path, "-speed", "0"], env={"TZ": "UTC"},
        capture_output=True, timeout=10, check=True,
    )
    first, last = map(json.loads, proc.stdout.splitlines())
    for batch in (first, last):
        validate("TrafficBatch", batch)
    assert first["intervals"] == [dict(fixture, interval_id="1")]
    assert [first["batch_id"], last["batch_id"]] == ["1", "2"]
    icmp, udp = last["intervals"]
    assert icmp["protocol"] == "ICMP" and "src_port" not in icmp
    assert udp["protocol"] == "UDP" and udp["src_port"] == 53
    assert all(i["partial"] and i["stats"]["payload_bytes"] == 3 for i in (icmp, udp))
    assert json.loads(proc.stderr)["non_ipv4"] == 2


@pytest.mark.parametrize("bad", [
    {"src_ip": "not-an-address"}, {"dst_port": 65536}, {"partial": None}, {"protocol": "ICMP"},
])
def test_bad_intervals(bad):
    batch = example("traffic-v2")
    batch["intervals"][0].update(bad)
    with pytest.raises(ValidationError):
        validate("TrafficBatch", batch)


def test_python_go_wire_roundtrip():
    request = ParseDict(example("predict"), pb.PredictBatchRequest())
    features = request.intervals[0].features
    assert len(features.ListFields()) == len(pb.FlowFeatures.DESCRIPTOR.fields) == 22
    assert features.HasField("syn_count") and features.syn_count == 0
    assert rpc.DetectorStub is not None
    method = pb.DESCRIPTOR.services_by_name["Detector"].methods_by_name["PredictBatch"]
    assert method.input_type == pb.PredictBatchRequest.DESCRIPTOR
    assert method.output_type == pb.PredictBatchResponse.DESCRIPTOR
    result = subprocess.run(
        ["go", "run", "-mod=readonly", "./tests/integration/interop"],
        cwd=ROOT, input=request.SerializeToString(), capture_output=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()
    reply = pb.PredictBatchResponse.FromString(result.stdout)
    assert reply == ParseDict(example("result"), pb.PredictBatchResponse())
    for field in ("sensor_id", "run_id", "batch_id", "feature_version"):
        assert getattr(reply, field) == getattr(request, field)
    assert reply.results[0].interval_id == request.intervals[0].interval_id
    assert reply.results[0].isolation_forest.HasField("score")
    assert not reply.results[0].lightgbm.HasField("score")


def test_end_to_end_scan_and_duplicate_delivery(tmp_path):
    from scapy.all import Ether, IP, TCP, wrpcap
    from scripts.verify_analyzer import verify

    frames = []
    for port in range(1, 23):
        frame = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                 / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=42000, dport=port))
        frame.time = 10 + port / 100
        frames.append(frame)
    path = tmp_path / "example.pcap"
    wrpcap(str(path), frames)
    report = verify(path, speed=0)
    event, = report["episodes"]
    validate("EpisodePage", {"head": "1", "items": [{"cursor": "1", "episode": event}], "has_more": False})
    proof = event["evidence"]
    assert proof["ports"] == list(range(1, 22))
    assert (proof["window_ms"], proof["threshold"], proof["protocol"]) == (5000, 20, "TCP")
    with pytest.raises(ValidationError):
        validate("LiveEpisode", {**event, "evidence": {**proof, "ports": [21, 21]}})
    validate("AnalyzerStats", report["analyzer"])
    assert event["first_seen_us"] == 10_210_000
    assert event["dst_port"] == event["port_count"] == 21
    assert report["analyzer"]["duplicates"] == report["analyzer"]["accepted_batches"] == 3
    assert report["analyzer"]["intervals"] == 22


def test_all_rules_from_offline_intervals(tmp_path):
    """Use only documentation addresses in a local capture, never send raw frames."""
    from scripts.verify_analyzer import verify
    from scripts.verify_rules import rule_capture

    path = tmp_path / "intervals.pcap"
    rule_capture(path)
    events = verify(path, speed=0)["episodes"]
    by_rule = {e["rule"]: e for e in events}
    assert len(events) == 9
    assert set(by_rule) == {
        "syn_flood", "syn_ack_imbalance", "port_scan", "horizontal_scan", "multi_target_scan",
        "udp_flood", "icmp_flood", "large_icmp", "tcp_flag_anomaly",
    }
    for event in events:
        validate("LiveEpisode", event)
        assert event["context"]["window_ms"] == 5000
    flags = by_rule["tcp_flag_anomaly"]
    assert flags["src_ip"] == "192.0.2.6"
    assert all(flags["evidence"][k] == 1 for k in ("null_flag_count", "fin_only_count", "xmas_flag_count"))
    assert by_rule["syn_ack_imbalance"]["evidence"]["ack_count"] == 0
    assert by_rule["large_icmp"]["evidence"]["value"] == 1001
    assert "dst_port" not in by_rule["icmp_flood"]
    assert by_rule["icmp_flood"]["interval_ids"] == by_rule["large_icmp"]["interval_ids"]
    assert by_rule["icmp_flood"]["episode_id"] != by_rule["large_icmp"]["episode_id"]


@pytest.mark.parametrize("rule,protocol,window,threshold,value,extra", [
    ("slow_tcp", "TCP", 30000, 15, 16, dict(min_gap_ms=5000, max_payload_bytes=128)),
    ("slow_tcp", "TCP", 30000, 15, 16, dict(min_gap_ms=5000, max_payload_bytes=256, delayed_resets=True)),
    ("distributed_udp_flood", "UDP", 1000, 600, 601, dict(source_cap=200, source_count=4)),
])
def test_target_rule_evidence(rule, protocol, window, threshold, value, extra):
    context = dict(window_ms=5000, source_packets=10, source_ports=2, source_hosts=1,
                   target_packets=700, target_sources=4, service_packets=40, service_sources=1)
    proof = dict(protocol=protocol, partial=False, window_ms=window, threshold=threshold, value=value, **extra)
    event = dict(example("episode"), rule=rule, batch_id="batch-1", interval_ids=["id-1"],
                 detected_at_us=1499449929000000, ml_status="pending", evidence=proof,
                 dst_port=80, severity="high", context=context)
    event.pop("port_count")
    validate("LiveEpisode", event)
    if "delayed_resets" not in extra:
        with pytest.raises(ValidationError):
            validate("LiveEpisode", dict(event, evidence=dict(proof, delayed_resets=True)))
    for bad in (dict(proof, protocol="ICMP"), dict(proof, window_ms=5000),
                *({k: v for k, v in proof.items() if k != missing} for missing in extra)):
        with pytest.raises(ValidationError):
            validate("LiveEpisode", dict(event, evidence=bad))


def test_workspace_snapshots_and_independent_scores():
    summary = {"from_us": 0, "until_us": 3600_000_000, "alerts": None,
               "flows": {"intervals": 1, "packets": 2, "bytes": 200,
                         "series": [{"bucket": 29, "packets": 2, "bytes": 200}],
                         "sources": [{"ip": "192.0.2.1", "packets": 2}],
                         "protocols": [{"protocol": "TCP", "packets": 2}]}}
    validate("Overview", summary)
    validate("Overview", dict(summary, flows=None, alerts=dict(
        head="4", threats=1, ml=1, unreviewed=1, unreviewed_ml=1, confirmed=1, false_positive=0)))
    summary["flows"]["series"][0]["bucket"] = 30
    with pytest.raises(ValidationError):
        validate("Overview", summary)

    event = dict(example("episode"), rule="", batch_id="batch-1", interval_ids=["id-1"],
                 detected_at_us=1499449929000000, ml_status="ready", features={"syn_count": 8},
                 evidence={"protocol": "TCP", "partial": False})
    event.pop("port_count")
    assessment = dict(version="fixture", score=0.25, triggered=False)
    for model in ["isolation_forest", "lightgbm"]:
        validate("LiveEpisode", dict(event, assessments={model: dict(assessment, triggered=True)}))
    with pytest.raises(ValidationError):
        validate("LiveEpisode", dict(event, assessments=dict(isolation_forest=assessment, lightgbm=assessment)))
    with pytest.raises(ValidationError):
        validate("LiveEpisode", dict(event, assessments={"lightgbm": {"triggered": True}}))


def test_agent_delivery_counters():
    report = dict(sensor_id="edge", run_id="sample", state="live", packets=25, drops=3, kernel_drops=2,
                  queue_depth=16, queue_limit=16, queue_dropped_intervals=4, retries=2, unconfirmed_intervals=5)
    validate("Heartbeat", report)
    validate("SensorState", dict(report, state="lost", last_seen_us=123456))
    for key in ["retries", "queue_depth", "queue_limit", "kernel_drops", "queue_dropped_intervals"]:
        with pytest.raises(ValidationError):
            validate("Heartbeat", dict(report, **{key: -1}))


def test_prometheus_and_grafana_configuration():
    assert API["paths"]["/metrics"]["get"]["security"] == [{"MetricsToken": []}]
    folder = ROOT / "deploy/monitoring"
    scrape, = yaml.safe_load((folder / "prometheus.yml").read_text())["scrape_configs"]
    assert scrape["authorization"]["credentials_file"] == "/run/secrets/metrics_token"
    data, = yaml.safe_load((folder / "provisioning/datasources/prometheus.yaml").read_text())["datasources"]
    board = json.loads((folder / "dashboards/health.json").read_text())
    assert data["type"] == "prometheus"
    assert board["panels"] and len({p["id"] for p in board["panels"]}) == len(board["panels"])
    for panel in board["panels"]:
        for target in panel["targets"]:
            assert target["datasource"]["uid"] == data["uid"] and target["expr"]

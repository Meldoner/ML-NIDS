"""Executable examples for the MVP API and the future Go/Python boundary."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from google.protobuf.json_format import ParseDict
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from nids.v1 import predict_pb2 as pb
from nids.v1 import predict_pb2_grpc as rpc


HERE = Path(__file__).parent
API = yaml.safe_load((HERE / "openapi.yaml").read_text())


def example(name):
    return json.loads((HERE / "examples" / f"{name}.json").read_text())


def validate(name, data):
    schema = {"components": API["components"], "$ref": f"#/components/schemas/{name}"}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)


def test_legacy_api(monkeypatch):
    # Prevent writes to a developer's real database.
    monkeypatch.setenv("INFLUXDB_TOKEN", "")
    monkeypatch.setenv("API_KEY", "local-test-key")
    import main as mvp

    monkeypatch.setattr(mvp, "rule_engine", mvp.RuleEngine())
    assert not mvp.influx_writer.enabled
    client = TestClient(mvp.app)
    health = client.get("/health")
    assert health.status_code == 200
    validate("Health", health.json())
    batch = example("traffic-v1")
    validate("LegacyBatch", batch)
    url = "/api/v1/traffic"
    assert client.post(url, json=batch).status_code == 401
    headers = {"X-API-Key": "local-test-key"}
    assert client.post(url, json={}, headers=headers).status_code == 422
    response = client.post(url, json=batch, headers=headers)
    assert response.status_code == 200
    assert response.json() == {"alert_count": 0, "alerts": []}
    assert response.headers["X-ML-Status"] == "unavailable_legacy"
    batch["packets"][0]["syn_count"] = 51
    batch["packets"][0]["packet_count"] = 51
    result = client.post(url, json=batch, headers=headers).json()
    validate("LegacyResult", result)
    assert result["alert_count"] == len(result["alerts"])
    assert "syn_flood" in {alert["rule"] for alert in result["alerts"]}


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
    reference = json.loads((HERE.parent / "docs/experiments/python-baseline.json").read_text())
    alert = reference["episodes"]["fri-scan"]["first_port_scan"]
    assert episode["first_seen_us"] == round(alert["timestamp"] * 1_000_000)
    assert episode["port_count"] == alert["metadata"]["port_count"]
    assert episode["ml_status"] == "unavailable_legacy"
    for field in ("src_ip", "dst_ip", "rule"):
        assert episode[field] == alert[field]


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
        ["go", "run", "-mod=readonly", "./contracts/interop"],
        cwd=HERE.parent, input=request.SerializeToString(), capture_output=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()
    reply = pb.PredictBatchResponse.FromString(result.stdout)
    assert reply == ParseDict(example("result"), pb.PredictBatchResponse())
    for field in ("sensor_id", "run_id", "batch_id", "feature_version"):
        assert getattr(reply, field) == getattr(request, field)
    assert reply.results[0].interval_id == request.intervals[0].interval_id
    assert reply.results[0].isolation_forest.HasField("score")
    assert not reply.results[0].lightgbm.HasField("score")

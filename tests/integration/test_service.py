"""Call the real local gRPC endpoint without downloads or archived weights."""
import json
from contextlib import contextmanager
from threading import Event
from types import SimpleNamespace
from zipfile import ZipFile

import grpc
import numpy as np
import pytest
from nids.v1 import predict_pb2 as pb
from nids.v1 import predict_pb2_grpc as rpc

from ml import features
from ml.service import detector as service
from ml.service.__main__ import start
from ml.training import acceptance, train


@contextmanager
def endpoint(detector):
    server, port = start(detector, "127.0.0.1:0")
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
            grpc.channel_ready_future(channel).result(timeout=5)
            yield rpc.DetectorStub(channel).PredictBatch
    finally:
        server.stop(0).wait()


def batch(size=3):
    request = pb.PredictBatchRequest(sensor_id="s", run_id="r", batch_id="b", feature_version=2)
    for i in range(size):
        item = request.intervals.add(interval_id=str(i), start_us=i*100_000, end_us=(i+1)*100_000)
        for block, field in features.FIELDS:
            setattr(getattr(item, block), field.name, i + 1)
        item.window.service_short_tcp_per_sec = 0.4
    return request


def model_manifest():
    return dict(feature_version=2, features=features.schema(), classes=train.CLASSES,
                comparison=">=", policy="same_class", confirmation_window_us=1_000_000,
                thresholds=service.RELEASE["thresholds"], sha256=service.RELEASE["sha256"])


def test_grpc_matches_fitted_models(tmp_path, monkeypatch):
    x = np.random.default_rng(42).integers(0, 20, (300, 26)).astype(float)
    forest, boost = train.fit(x, np.arange(len(x)) % 5, tmp_path, train.BOOST)
    checksums = {name: train.digest(tmp_path / name) for name in (service.FOREST, service.BOOST)}
    monkeypatch.setitem(service.RELEASE, "sha256", checksums)
    path = tmp_path / "test.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(model_manifest()))
        for name in checksums:
            archive.write(tmp_path / name, name)
    request = batch()
    with endpoint(service.load(path)) as call:
        reply = call(request, timeout=5)
    assert (reply.sensor_id, reply.run_id, reply.batch_id, reply.feature_version) == ("s", "r", "b", 2)
    assert [r.interval_id for r in reply.results] == ["0", "1", "2"]
    inputs = np.array([features.vector(i, 2) for i in request.intervals])
    probabilities = boost.predict(inputs, num_threads=1)
    for row, score, p in zip(reply.results, -forest.score_samples(inputs), probabilities, strict=True):
        assert row.isolation_forest.model_version == checksums[service.FOREST]
        assert row.lightgbm.model_version == checksums[service.BOOST]
        assert row.isolation_forest.score == pytest.approx(score, abs=1e-12)
        assert row.lightgbm.score == pytest.approx(1 - p[0], abs=1e-12)
        assert row.lightgbm.predicted_class == train.CLASSES[p.argmax()]


def test_thresholds_are_inclusive_without_cross_request_confirmation():
    request = batch()
    request.intervals[0].window.source_ports = 74
    request.intervals[1].window.source_ports = 73
    forest = SimpleNamespace(score_samples=lambda x: -np.array([.69, .68, .68]))
    boost = SimpleNamespace(predict=lambda x, num_threads: np.array(
        [[.002, .998, 0, 0, 0], [.0005, 0, .9995, 0, 0], [.98, .02, 0, 0, 0]]))
    with endpoint(service.Detector(forest, boost)) as call:
        reply = call(request, timeout=5)
        assert reply == call(request, timeout=5)
    first, second, last = reply.results
    assert first.isolation_forest.triggered and not second.isolation_forest.triggered
    assert first.lightgbm.needs_confirmation and not first.lightgbm.triggered
    assert second.lightgbm.triggered and not second.lightgbm.needs_confirmation
    assert last.lightgbm.predicted_class == "benign" and not last.lightgbm.triggered
    assert list(first.deviations) == [pb.Deviation(feature="source_ports", value=74, benign_p99=73)]
    assert not second.deviations


def test_bulk_threshold_matches_replay_and_preserves_lightgbm():
    changes = [{}, {}, {}, {"ack_count": 254}, {"syn_count": 2}, {"rst_count": 1},
               {"payload_bytes": 262143}, {"payload_mean": 1023}, {"ack_count": 0}]
    scores = np.array([.69, np.nextafter(.78, 0), .78] + [.69] * 6)
    request = batch(len(scores))
    chunk = []
    for item, change in zip(request.intervals, changes, strict=True):
        values = dict(packet_count=256, payload_bytes=262144, payload_mean=1024, syn_count=1,
                      ack_count=255, rst_count=0)
        for key, value in (values | change).items():
            setattr(item.features, key, value)
        flow = dict(interval_id=item.interval_id, start_us=item.start_us, first_seen_us=item.start_us,
                    src_ip="a", dst_ip="b", protocol="TCP")
        chunk.append(("batch", flow, [], "background", features.vector(item, 2)))
    forest = SimpleNamespace(score_samples=lambda x: -scores)
    boost = SimpleNamespace(predict=lambda x, num_threads: np.tile([0, 0, 1, 0, 0], (len(x), 1)))
    model = service.Detector(forest, boost)
    with endpoint(model) as call:
        results = call(request, timeout=5).results
    expected = [False, False] + [True] * 7
    assert [r.isolation_forest.triggered for r in results] == expected
    assert [r.isolation_forest.score for r in results] == scores.tolist()
    assert all(r.lightgbm.triggered for r in results)
    limits = service.RELEASE["thresholds"]
    offline = list(acceptance.candidates(model, chunk, limits=limits))
    assert ["isolation" in r for r in offline] == expected
    assert all(r["immediate"] for r in offline)
    legacy = {key: value for key, value in limits.items() if key != "isolation_bulk"}
    assert all("isolation" in r for r in acceptance.candidates(model, chunk, limits=legacy))


@pytest.mark.parametrize("label", train.CLASSES[1:])
def test_class_specific_thresholds(label):
    limits = service.RELEASE["thresholds"]
    bounds = limits["lightgbm"][label]
    low, high = bounds["repeat"], bounds["immediate"]
    assert 0 < low < high <= 1
    assert service.light_signal(label, np.nextafter(low, 0), limits) == (False, False)
    assert service.light_signal(label, low, limits) == (False, True)
    assert service.light_signal(label, np.nextafter(high, 0), limits) == (False, True)
    assert service.light_signal(label, high, limits) == (True, False)
    assert service.light_signal("benign", high, limits) == (False, False)


def test_untrusted_or_missing_weights_are_unavailable(tmp_path, monkeypatch):
    import joblib

    monkeypatch.setattr(joblib, "load", lambda _: pytest.fail("untrusted joblib"))
    path = tmp_path / "tampered.zip"
    manifest = model_manifest()
    with ZipFile(path, "w") as archive:
        archive.writestr(service.FOREST, b"tampered")
        archive.writestr("manifest.json", json.dumps(manifest))
    with endpoint(service.load(path)) as call:
        result, = call(batch(1), timeout=5).results
        assert result.isolation_forest == result.lightgbm == pb.ModelResult(status=pb.MODEL_STATUS_UNAVAILABLE)
    for wrong, reason in [({"feature_version": 1}, "schema"), ({"thresholds": None}, "thresholds")]:
        with ZipFile(path, "w") as archive:
            archive.writestr("manifest.json", json.dumps(manifest | wrong))
        with pytest.raises(ValueError, match=reason):
            service.load(path)


def test_deadline_and_next_batch():
    release = Event()

    def paused(x):
        release.wait(timeout=2)
        return np.array([-.7])

    with endpoint(service.Detector(SimpleNamespace(score_samples=paused), None)) as call:
        with pytest.raises(grpc.RpcError) as error:
            call(batch(1), timeout=.05)
        release.set()
        assert error.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
        result, = call(batch(1), timeout=5).results
        assert result.isolation_forest.triggered and result.lightgbm.status == pb.MODEL_STATUS_UNAVAILABLE


@pytest.mark.parametrize("forest_ok,boost_ok", [(False, True), (True, False), (False, False)])
def test_failures_are_independent(forest_ok, boost_ok):
    def fail(_):
        raise RuntimeError("model failed")

    forest = SimpleNamespace(score_samples=(lambda x: np.array([-.7])) if forest_ok else fail)
    boost = SimpleNamespace(predict=lambda x, num_threads: np.array([[0, 0, 0, 1, 0]]) if boost_ok
                            else np.full((1, 5), np.nan))
    with endpoint(service.Detector(forest, boost)) as call:
        result, = call(batch(1), timeout=5).results
    for model, ok in [(result.isolation_forest, forest_ok), (result.lightgbm, boost_ok)]:
        if ok:
            assert model.status == pb.MODEL_STATUS_OK and model.triggered
        else:
            assert model == pb.ModelResult(status=pb.MODEL_STATUS_UNAVAILABLE)


def test_invalid_batch_rejected_before_prediction():
    detector = service.Detector(SimpleNamespace(score_samples=lambda _: pytest.fail("invalid input")), None)
    with endpoint(detector) as call:
        version, duplicate, incomplete, negative, nonfinite, width = [batch(2) for _ in range(6)]
        version.feature_version = 1
        duplicate.intervals[1].interval_id = "0"
        incomplete.intervals[1].ClearField("window")
        negative.intervals[1].features.iat_min_ms = -1
        nonfinite.intervals[0].features.payload_mean = float("nan")
        width.intervals[0].end_us += 1
        for bad in (batch(0), batch(501), version, duplicate, incomplete, negative, nonfinite, width):
            with pytest.raises(grpc.RpcError) as error:
                call(bad, timeout=5)
            assert error.value.code() == grpc.StatusCode.INVALID_ARGUMENT
            if bad is version:
                assert "version" in error.value.details()


@pytest.mark.parametrize("address", ["0.0.0.0:0", "[::]:0", "192.0.2.1:50051"])
def test_plaintext_is_local_only(address):
    with pytest.raises(ValueError, match="ML_TLS_DIR"):
        start(service.Detector(None, None), address)


def test_mutual_tls_requires_client_certificate(tmp_path):
    from scripts.compose_secrets import create

    root = tmp_path / "demo"
    create(root)
    with pytest.raises(FileExistsError):
        create(root)
    ca = (root / "ca.crt").read_bytes()
    client = root / "client"
    trusted = grpc.ssl_channel_credentials(ca, (client / "tls.key").read_bytes(), (client / "tls.crt").read_bytes())
    server, port = start(service.Detector(None, None), "127.0.0.1:0", root / "ml")
    try:
        # Use the same DNS identity as the deployment with test-only loopback routing.
        address = f"127.0.0.1:{port}"
        options = [("grpc.ssl_target_name_override", "ml")]
        with grpc.secure_channel(address, trusted, options) as channel:
            response = rpc.DetectorStub(channel).PredictBatch(batch(1), timeout=5)
            assert response.results[0].interval_id == "0"
        with grpc.secure_channel(address, grpc.ssl_channel_credentials(ca), options) as channel:
            with pytest.raises(grpc.RpcError) as err:
                rpc.DetectorStub(channel).PredictBatch(batch(1), timeout=5)
            assert err.value.code() == grpc.StatusCode.UNAVAILABLE
    finally:
        server.stop(0).wait()

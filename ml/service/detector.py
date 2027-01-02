"""Stateless inference for one batch of complete v2 intervals."""
import hashlib
import io
import json
import logging
from pathlib import Path
from zipfile import ZipFile

import grpc
import numpy as np
from nids.v1 import predict_pb2 as pb
from nids.v1 import predict_pb2_grpc as rpc

from ml import features

RELEASE = json.loads(Path(__file__).with_name("release.json").read_text())
FOREST = "isolation-forest.joblib"
BOOST = "lightgbm.txt"


def load_model(archive, name, digest):
    try:
        # Trust the reviewed digest outside the archive before deserializing joblib.
        raw = archive.read(name)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("model checksum mismatch")
        if name == FOREST:
            import joblib

            return joblib.load(io.BytesIO(raw))
        import lightgbm

        return lightgbm.Booster(model_str=raw.decode("utf-8"))
    except Exception:
        logging.exception("Cannot load %s", name)
        return None


def forest_signal(x, score, limits):
    """Apply the bulk-transfer threshold only to sustained, acknowledged data."""
    if score < limits["isolation_forest"]:
        return False
    bulk = limits.get("isolation_bulk")
    if bulk:
        row = dict(zip(features.NAMES, x, strict=True))
        if (row["payload_bytes"] >= bulk["min_bytes"] and row["payload_mean"] >= bulk["min_mean"]
                and row["ack_count"] > 0 and row["ack_count"] >= row["packet_count"] - 1
                and row["syn_count"] <= 1 and row["rst_count"] == 0):
            return bool(score >= bulk["threshold"])
    return True


def light_signal(label, score, limits):
    """Return immediate and pending signals for one predicted class."""
    if label == "benign":
        return False, False
    bounds = limits["lightgbm"][label]
    immediate = score >= bounds["immediate"]
    return immediate, not immediate and score >= bounds["repeat"]


def load(path, release=RELEASE):
    with ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        if (manifest.get("feature_version") != features.VERSION or manifest.get("features") != features.schema()
                or manifest.get("classes") != release["classes"]):
            raise ValueError("incompatible model schema")
        if (manifest.get("policy") != "same_class" or manifest.get("comparison") != ">="
                or manifest.get("confirmation_window_us") != 1_000_000
                or manifest.get("thresholds") != release["thresholds"]):
            raise ValueError("incompatible model thresholds")
        models = {}
        for name, digest in release["sha256"].items():
            if manifest["sha256"].get(name) != digest:
                logging.error("Unapproved version of %s", name)
                models[name] = None
            else:
                models[name] = load_model(archive, name, digest)
    return Detector(models[FOREST], models[BOOST], release)


def valid_id(value):
    return value.strip() and len(value) <= 128 and "\x00" not in value


def matrix(request):
    if request.feature_version != features.VERSION:
        raise ValueError(f"unsupported feature version {request.feature_version}")
    if not all(map(valid_id, (request.sensor_id, request.run_id, request.batch_id))):
        raise ValueError("invalid batch identifiers")
    if not 1 <= len(request.intervals) <= 500:
        raise ValueError("expected 1 to 500 intervals")
    rows, seen = [], set()
    for item in request.intervals:
        if not valid_id(item.interval_id) or item.interval_id in seen:
            raise ValueError("invalid or duplicate interval_id")
        seen.add(item.interval_id)
        if item.start_us < 0 or item.start_us % 100_000 or item.end_us - item.start_us != 100_000:
            raise ValueError("expected aligned 100 ms intervals")
        rows.append(features.vector(item, request.feature_version))
    return np.asarray(rows, dtype=np.float64)


def predict(model, name, x):
    if model is not None:
        try:
            if name == FOREST:
                values = -model.score_samples(x)
                shape = (len(x),)
            else:
                values = model.predict(x, num_threads=1)
                shape = (len(x), len(RELEASE["classes"]))
            if values.shape != shape or not np.isfinite(values).all() or (values < 0).any() or (values > 1).any():
                raise ValueError("invalid model output")
            return values
        except Exception:
            logging.exception("Cannot score batch with %s", name)
    return None


class Detector(rpc.DetectorServicer):
    def __init__(self, forest, boost, release=RELEASE):
        self.release = release
        self.forest = forest
        self.boost = boost

    def PredictBatch(self, request, context):
        try:
            x = matrix(request)
        except ValueError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))

        anomaly = predict(self.forest, FOREST, x)
        probabilities = predict(self.boost, BOOST, x)
        response = pb.PredictBatchResponse(sensor_id=request.sensor_id, run_id=request.run_id,
                                           batch_id=request.batch_id, feature_version=request.feature_version)
        limits = self.release["thresholds"]
        for i, item in enumerate(request.intervals):
            result = response.results.add(interval_id=item.interval_id)
            if anomaly is None:
                result.isolation_forest.status = pb.MODEL_STATUS_UNAVAILABLE
            else:
                score = float(anomaly[i])
                result.isolation_forest.CopyFrom(pb.ModelResult(
                    status=pb.MODEL_STATUS_OK, model_version=self.release["sha256"][FOREST],
                    score=score, triggered=forest_signal(x[i], score, limits)))
            if probabilities is None:
                result.lightgbm.status = pb.MODEL_STATUS_UNAVAILABLE
            else:
                row = probabilities[i]
                score = 1 - float(row[0])
                label = self.release["classes"][row.argmax()]
                immediate, pending = light_signal(label, score, limits)
                result.lightgbm.CopyFrom(pb.ModelResult(
                    status=pb.MODEL_STATUS_OK, model_version=self.release["sha256"][BOOST],
                    score=score, predicted_class=label, triggered=immediate, needs_confirmation=pending))
            for name, limit in self.release["benign_p99"].items():
                value = x[i, features.NAMES.index(name)]
                if value > limit:
                    result.deviations.add(feature=name, value=value, benign_p99=limit)
        return response

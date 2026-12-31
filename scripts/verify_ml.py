"""Compare the running local service with a fresh fit on the stage 12 checkpoints."""
import os
from tempfile import TemporaryDirectory
from pathlib import Path
from time import perf_counter

import grpc
import numpy as np
from nids.v1 import predict_pb2 as pb
from nids.v1 import predict_pb2_grpc as rpc

from ml import features
from ml.service.detector import RELEASE
from ml.training import expanded, train


def reference():
    x, y, _ = expanded.training(expanded.plan(), train.CLASSES, False)
    p99 = np.quantile(x[y == 0], .99, axis=0, method="higher")
    for field, expected in RELEASE["benign_p99"].items():
        assert p99[features.NAMES.index(field)] == expected, field
    params = dict(train.BOOST, feature_contri=[int(n not in train.EXCLUDED_SPLITS) for n in features.NAMES])
    with TemporaryDirectory() as folder:
        forest, boost = train.fit(x, y, Path(folder), params)
        for filename, digest in RELEASE["sha256"].items():
            assert train.digest(Path(folder) / filename) == digest, filename
    rows = np.concatenate([x[np.flatnonzero(y == label)[:100]] for label in range(len(train.CLASSES))])
    return rows, -forest.score_samples(rows), boost.predict(rows, num_threads=4)


def main():
    rows, anomaly, probabilities = reference()
    request = pb.PredictBatchRequest(sensor_id="local", run_id="parity", batch_id="1", feature_version=2)
    for i, row in enumerate(rows):
        item = request.intervals.add(interval_id=str(i), start_us=i*100_000, end_us=(i+1)*100_000)
        for (block, field), value in zip(features.FIELDS, row, strict=True):
            setattr(getattr(item, block), field.name, float(value) if field.type == field.TYPE_DOUBLE else int(value))
    durations = []
    with grpc.insecure_channel(os.getenv("ML_GRPC_ADDR", "127.0.0.1:50051")) as channel:
        call = rpc.DetectorStub(channel).PredictBatch
        reference_reply = call(request, timeout=5)
        for _ in range(100):
            start = perf_counter()
            reply = call(request, timeout=2)
            durations.append((perf_counter() - start) * 1000)
            assert reply == reference_reply
    for i, (result, score, p) in enumerate(zip(reply.results, anomaly, probabilities, strict=True)):
        a, b = result.isolation_forest, result.lightgbm
        assert result.interval_id == str(i) and a.status == b.status == pb.MODEL_STATUS_OK
        assert b.predicted_class == train.CLASSES[p.argmax()]
        np.testing.assert_allclose([a.score, b.score], [score, 1 - p[0]], atol=1e-12, rtol=0)
    print(f"{len(rows)} intervals matched, 100 RPCs, p50/p95/p99 ms", np.percentile(durations, [50, 95, 99]))


if __name__ == "__main__":
    main()

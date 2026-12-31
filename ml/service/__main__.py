"""Run the local ML-NIDS gRPC service."""
import argparse
import logging
import os
from concurrent.futures import ThreadPoolExecutor

import grpc
from nids.v1 import predict_pb2_grpc as rpc

from ml.service.detector import load


def start(detector, address):
    server = grpc.server(ThreadPoolExecutor(max_workers=1), maximum_concurrent_rpcs=4,
                         options=(("grpc.so_reuseport", 0),))
    rpc.add_DetectorServicer_to_server(detector, server)
    port = server.add_insecure_port(address)
    server.start()
    return server, port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", default="build/models-calibrated.zip")
    parser.add_argument("--listen", default=os.getenv("ML_GRPC_ADDR", "127.0.0.1:50051"))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    server, _ = start(load(args.models), args.listen)
    logging.info("PredictBatch listening on %s", args.listen)
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(grace=2).wait()

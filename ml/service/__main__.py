"""Run the local ML-NIDS gRPC service."""
import argparse
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from pathlib import Path

import grpc
from nids.v1 import predict_pb2_grpc as rpc

from ml.service.detector import load


def start(detector, address, tls_dir=None):
    server = grpc.server(ThreadPoolExecutor(max_workers=1), maximum_concurrent_rpcs=4,
                         options=(("grpc.so_reuseport", 0),))
    rpc.add_DetectorServicer_to_server(detector, server)
    if tls_dir:
        folder = Path(tls_dir)
        credentials = grpc.ssl_server_credentials(
            [((folder / "tls.key").read_bytes(), (folder / "tls.crt").read_bytes())],
            root_certificates=(folder / "ca.crt").read_bytes(), require_client_auth=True)
        port = server.add_secure_port(address, credentials)
    else:
        host, _, port_number = address.rpartition(":")
        try:
            local = host == "localhost" or ip_address(host.strip("[]")).is_loopback
        except ValueError:
            local = False
        if not port_number.isdecimal() or not local:
            raise ValueError("ML_TLS_DIR required outside loopback")
        port = server.add_insecure_port(address)
    server.start()
    return server, port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", default="build/models-calibrated.zip")
    parser.add_argument("--listen", default=os.getenv("ML_GRPC_ADDR", "127.0.0.1:50051"))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    server, _ = start(load(args.models), args.listen, os.getenv("ML_TLS_DIR"))
    logging.info("PredictBatch listening on %s", args.listen)
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(grace=2).wait()

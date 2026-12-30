"""Run inside a disposable, network-isolated Linux container only."""
import json
import os
import select
import socket
import subprocess
import time
from pathlib import Path


def main():
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    assert os.getuid() != 0
    with subprocess.Popen(["/agent", "-sensor-id", "lab", "-interface", "lo"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as sensor:
        try:
            status = Path(f"/proc/{sensor.pid}/status").read_text().splitlines()
            caps = {k: int(v, 16) for line in status for k, v in [line.split(":", 1)]
                    if k in {"CapEff", "CapBnd"}}
            assert caps["CapEff"] == caps["CapBnd"] == 1 << 13, caps
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(1)
                for _ in range(30):
                    if sensor.poll() is not None:
                        raise RuntimeError(sensor.stderr.read())
                    if Path("/proc/net/packet").read_text().count("\n") > 1:
                        break
                    time.sleep(.05)
                sender.sendto(b"ml-nids", receiver.getsockname())
                assert receiver.recv(128) == b"ml-nids"
                assert select.select([sensor.stdout], [], [], 3)[0]
                batch = json.loads(sensor.stdout.readline())
                item, = batch["intervals"]
                assert item["protocol"] == "UDP" and item["dst_port"] == receiver.getsockname()[1]
                assert item["stats"]["payload_bytes"] == 7 * item["stats"]["packet_count"]
        finally:
            sensor.terminate()
            _, err = sensor.communicate(timeout=5)
        assert sensor.returncode == 0, err
        record = json.loads(err)
        assert record["interrupted"] and record["packets"] == item["stats"]["packet_count"] > 0
        print(json.dumps(dict(uid=os.getuid(), capabilities=caps, packets=record["packets"],
                              kernel_drops=record["kernel_drops"], interrupted=record["interrupted"])))


if __name__ == "__main__":
    main()

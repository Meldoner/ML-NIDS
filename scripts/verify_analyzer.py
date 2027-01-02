"""Run a local v2 sensor/analyzer pair twice against the same immutable capture."""

from collections import Counter
import json
import secrets
import subprocess
import sys
import tempfile

import requests

from scripts import captures


def verify(path, sensor="dev", speed=1):
    """Use a fresh analyzer, one loopback port and an ephemeral key per test."""
    # Several rules may fire in one batch. A pipe can fill before the agent finishes.
    with tempfile.TemporaryFile(mode="w+") as journal:
        return run(path, sensor, speed, journal)


def run(path, sensor, speed, journal):
    key = secrets.token_hex(24)
    analyzer = subprocess.Popen(
        [captures.ROOT / "build/ml-nids-analyzer", "-listen", "127.0.0.1:0"],
        env={"API_KEY": key}, stdout=journal, stderr=subprocess.PIPE, text=True,
    )
    try:
        line = analyzer.stderr.readline().strip()
        address = line.partition("listening on ")[2]
        if not address.startswith("127.0.0.1:") or not address[10:].isdigit():
            raise RuntimeError(f"analyzer startup failed: {line}")
        base = f"http://{address}/api/v2"
        env = {"BACKEND_URL": base + "/traffic", "BACKEND_API_KEY": key}
        reports = []
        for _ in range(2):
            result = subprocess.run(
                [captures.ROOT / "build/ml-nids-agent", "-pcap", path, "-sensor-id", sensor,
                 "-run-id", path.stem, "-speed", str(speed), "-post"],
                env=env, capture_output=True, timeout=30,
            )
            if result.returncode:
                raise RuntimeError(result.stderr.decode())
            reports.append(json.loads(result.stderr))
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(base + "/stats", headers={"X-API-Key": key}, timeout=3)
            response.raise_for_status()
            stats = response.json()
    finally:
        analyzer.terminate()
        _, stderr = analyzer.communicate(timeout=10)
    if analyzer.returncode:
        raise RuntimeError(stderr)
    journal.seek(0)
    episodes = [json.loads(row) for row in journal]
    first, repeat = reports
    if first != repeat or stats["accepted_batches"] != first["batches"] or stats["duplicates"] != repeat["batches"]:
        raise ValueError("the analyzer did not acknowledge each batch and its retry exactly once")
    if (stats["intervals"] != first["intervals"] or stats["alerts"] != len(episodes)
            or stats["rejected_batches"] or stats["write_failures"] or stats["pending"]):
        raise ValueError(f"incomplete processing: {stats}")
    return {"agent": first, "analyzer": stats, "episodes": episodes}


def main():
    row, revision, original = captures.development()["fri-scan"]
    path = captures.sample(row, revision, fetch=False)
    report = verify(path)
    if Counter(e["rule"] for e in report["episodes"]) != original["by_rule"]:
        raise ValueError("rule counts differ from the coursework")
    event, = (e for e in report["episodes"] if e["rule"] == "port_scan")
    alert = original["first_port_scan"]
    if (event["rule"], event["port_count"], event["src_ip"], event["dst_ip"]) != (
        alert["rule"], alert["metadata"]["port_count"], alert["src_ip"], alert["dst_ip"]
    ):
        raise ValueError("Go did not reproduce the coursework scan")
    report["python_first_seen_us"] = round(alert["timestamp"] * 1_000_000)
    report["observation_delta_us"] = event["first_seen_us"] - report["python_first_seen_us"]
    print(json.dumps(report, indent=2, sort_keys=True))
    stats = report["analyzer"]
    print(f"{path.stem}: {stats['accepted_batches']} batches, {stats['duplicates']} duplicates, "
          f"{stats['alerts']} alerts", file=sys.stderr)


if __name__ == "__main__":
    main()

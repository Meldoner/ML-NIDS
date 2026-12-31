"""Exercise the same Go test binary as the standalone rules experiment."""

import json
import subprocess

from scripts import benchmark_rules


def test_mvp_fixture_runs_production_windows():
    data = json.dumps([benchmark_rules.controls()]).encode()
    output = subprocess.check_output(
        [benchmark_rules.GO, "-test.run=^TestCompareMVP$", "-compare-mvp"], input=data)
    result = json.loads(output.splitlines()[0])
    assert len(result["hits"]) == 9
    assert {h[2] for h in result["hits"]} == {
        "syn_flood", "udp_flood", "icmp_flood", "syn_ack_imbalance", "port_scan",
        "horizontal_scan", "multi_target_scan", "large_icmp", "tcp_flag_anomaly",
    }

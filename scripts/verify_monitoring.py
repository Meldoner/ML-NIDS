"""Verify the Linux capture path and the provisioned dashboard on disposable services."""
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import requests
from playwright.sync_api import expect, sync_playwright

from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, database, login, server
from scripts.verify_storage import wait

ROOT = captures.ROOT
MONITORING = ROOT / "deploy/monitoring"


def capture_probe(tmp):
    # Check the shipped unit with just the uninstalled executable's path replaced.
    unit = tmp / "ml-nids-agent.service"
    text = (ROOT / "deploy/systemd" / unit.name).read_text()
    unit.write_text(text.replace("/usr/local/bin/ml-nids-agent", str(BUILD / "ml-nids-agent")))
    subprocess.run(["systemd-analyze", "verify", unit], check=True)
    # setpriv needs extra privileges only to switch UID and drop capabilities.
    result = subprocess.check_output([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop=ALL",
        "--cap-add=NET_RAW", "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=SETPCAP",
        "--security-opt", "no-new-privileges", "-v", f"{BUILD}/ml-nids-agent:/agent:ro",
        "-v", f"{ROOT}/scripts/live_probe.py:/probe.py:ro", "python:3.12.13-slim-bookworm",
        "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--bounding-set=-all,+net_raw",
        "--inh-caps=+net_raw", "--ambient-caps=+net_raw", "python", "/probe.py",
    ], timeout=30)
    return json.loads(result)


@contextmanager
def stack(tmp, base, token, password):
    folder = shutil.copytree(MONITORING, tmp / "monitoring", ignore=shutil.ignore_patterns(".env", "*.key"))
    config = folder / "prometheus.yml"
    config.write_text(config.read_text().replace("127.0.0.1:8081", base.removeprefix("http://")))
    with socket.socket() as g, socket.socket() as p:
        for s in (g, p):
            s.bind(("127.0.0.1", 0))
        grafana, prometheus = str(g.getsockname()[1]), str(p.getsockname()[1])
    env = dict(os.environ, GRAFANA_PASSWORD=password, METRICS_TOKEN=token,
               PROMETHEUS_PORT=prometheus, GRAFANA_PORT=grafana)
    project = "nids-check-" + secrets.token_hex(6)

    def compose(*args):
        return subprocess.run(["docker", "compose", "-f", str(folder / "compose.yaml"), "-p", project, *args],
                              env=env, check=True, timeout=120, stdout=subprocess.DEVNULL)

    try:
        compose("up", "-d")
        yield f"http://127.0.0.1:{grafana}", f"http://127.0.0.1:{prometheus}"
    finally:
        compose("down", "-v", "--timeout", "3")


def available(client, url):
    try:
        return client.get(url, timeout=2).status_code == 200
    except requests.RequestException:
        return False


def query(client, endpoint, expr):
    response = client.get(endpoint + "/api/v1/query", params={"query": expr}, timeout=5)
    response.raise_for_status()
    return [float(s["value"][1]) for s in response.json()["data"]["result"]]


def stop_sensor(tmp, client, prom, base, key):
    # Two padded Ethernet frames one minute apart keep replay waiting until SIGTERM.
    path = tmp / "pause.pcap"
    data = bytes(12) + bytes.fromhex("0806") + bytes(46)
    path.write_bytes(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                     + b"".join(struct.pack("<IIII", t, 0, len(data), len(data)) + data for t in (1, 61)))
    with subprocess.Popen([BUILD / "ml-nids-agent", "-sensor-id", "lab", "-pcap", path, "-post"],
                          env={"BACKEND_API_KEY": key, "BACKEND_URL": base + "/api/v2/traffic"},
                          stderr=subprocess.PIPE, text=True) as sensor:
        try:
            wait(lambda: query(client, prom, 'ml_nids_sensor_state{sensor="lab"}') == [3])
        finally:
            sensor.terminate()
            _, err = sensor.communicate(timeout=10)
        assert not sensor.returncode and json.loads(err)["interrupted"], err
    wait(lambda: query(client, prom, 'ml_nids_sensor_state{sensor="lab"}') == [5])


def exercise(tmp, client, sql, base, key, token, grafana, prom, password, operator):
    url = base + "/metrics"
    assert client.get(url, headers={"X-API-Key": key}, timeout=2).status_code == 401
    metrics = client.get(url, headers={"Authorization": "Bearer " + token}, timeout=3)
    metrics.raise_for_status()
    subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "/bin/promtool",
                    "prom/prometheus:v3.17.0", "check", "metrics"], input=metrics.content, timeout=30, check=True)
    wait(lambda: available(client, prom + "/-/ready"))
    wait(lambda: available(client, grafana + "/api/health"), timeout=90)
    wait(lambda: query(client, prom, 'up{job="ml-nids"}') == [1])
    report = {"grafana": client.get(grafana + "/api/health", timeout=5).json()["version"],
              "prometheus": client.get(prom + "/api/v1/status/buildinfo", timeout=5).json()["data"]["version"]}
    stop_sensor(tmp, client, prom, base, key)
    headers = {"X-API-Key": key}
    # Simulate lost contact separately from the graceful stop of the real agent.
    h = dict(sensor_id="edge", run_id="quiet", state="live", packets=25, drops=3, kernel_drops=2,
             queue_depth=16, queue_limit=16, queue_dropped_intervals=4, unconfirmed_intervals=5, retries=2)
    assert client.post(base + "/api/v2/heartbeat", json=h, headers=headers, timeout=3).status_code == 204
    sample = json.loads((ROOT / "contracts/examples/traffic-v2.json").read_text())
    row, = sample["intervals"]
    row["stats"].update(syn_count=1, ack_count=2)
    sample["intervals"] = [dict(row, interval_id=str(i), dst_port=i) for i in range(1, 22)]

    def send(run):
        return client.post(base + "/api/v2/traffic", json=dict(sample, run_id=run), headers=headers, timeout=4)

    sql("ALTER TABLE episodes RENAME TO offline")
    try:
        assert send("first").status_code == 202
        assert send("first").json()["duplicate"]
        assert send("second").status_code == 503
        wait(lambda: query(client, prom, "ml_nids_spool_blocked") == [1])
        wait(lambda: query(client, prom, 'ml_nids_sensor_state{sensor="edge"}') == [7])
        assert query(client, prom, "ml_nids_spool_bytes") == [4096]
        assert query(client, prom, "ml_nids_unconfirmed_alerts") == [1]
        assert query(client, prom, "ml_nids_history_failed") == [1]
        assert query(client, prom, 'ml_nids_sensor_queue_dropped_intervals_total{sensor="edge"}') == [4]
        report.update(stopped=True, lost=True, blocked_bytes=4096, unconfirmed_alerts=1)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome")
            report["browser"] = browser.version
            dashboard = browser.new_page()
            login(dashboard, base, operator, "operator", journal=False)
            for message in ["Наблюдение остановлено", "Нет связи с сенсором", "Запись очереди заблокирована",
                            "из-за переполнения очереди агента 4"]:
                expect(dashboard.locator(".monitor")).to_contain_text(message)
            dashboard.close()
            page = browser.new_page(viewport={"width": 1680, "height": 1015})
            response = page.request.post(grafana + "/login", data={"user": "admin", "password": password})
            assert response.ok, response.status
            page.goto(grafana + "/d/ml-nids-health/ml-nids?orgId=1&kiosk&from=now-1m&to=now")
            for label in ["Остановлен", "Нет связи", "Нет записи", "100%"]:
                expect(page.get_by_text(label, exact=True).first).to_be_visible(timeout=20000)
            board = json.loads((MONITORING / "dashboards/health.json").read_text())
            for panel in board["panels"]:
                expect(page.get_by_text(panel["title"], exact=True).first).to_be_visible()
                for target in panel["targets"]:
                    query(client, prom, target["expr"])
            report["panels"] = len(board["panels"])
            page.screenshot(path=BUILD / "monitoring.png", full_page=True)
            browser.close()
    finally:
        sql("ALTER TABLE offline RENAME TO episodes")
    wait(lambda: query(client, prom, "ml_nids_spool_bytes") == [0])
    retry = send("second")
    assert retry.status_code == 202 and retry.json()["duplicate"]
    wait(lambda: query(client, prom, "ml_nids_spool_blocked") == [0])
    wait(lambda: sql("SELECT count(*) FROM episodes") == "2")
    assert query(client, prom, "ml_nids_duplicates_total") == [2]
    report.update(recovered_episodes=2, duplicates=2, checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return report


def main():
    key, token, password = (secrets.token_hex(24) for _ in range(3))
    with tempfile.TemporaryDirectory() as folder, requests.Session() as client:
        client.trust_env = False
        tmp = Path(folder)
        probe = capture_probe(tmp)
        with (database() as (url, sql, _), server(url, key, METRICS_TOKEN=token, SPOOL_MAX_BYTES="4096") as base,
              stack(tmp, base, token, password) as (grafana, prom)):
            operator = secrets.token_hex(24)
            bootstrap(url, operator)
            report = exercise(tmp, client, sql, base, key, token, grafana, prom, password, operator)
            report["isolated_capture"] = probe
            report["postgresql"] = sql("SHOW server_version")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

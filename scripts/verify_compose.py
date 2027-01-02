"""Exercise the pilot demo and recovery in an isolated Compose project with disposable volumes."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from zipfile import ZipFile

import requests
from playwright.sync_api import expect, sync_playwright

from scripts import captures, compose_secrets
from scripts.verify_dashboard import login
from scripts.verify_storage import wait


def run(folder):
    root = captures.ROOT
    keys = folder / "keys"
    compose_secrets.create(keys)
    project = "nids-check-" + secrets.token_hex(8)
    env = dict(os.environ, NIDS_SECRETS=str(keys), NIDS_AGENT_PORT="0", NIDS_WEB_PORT="0", GRAFANA_PORT="0",
               NIDS_PCAP=str(root / "data/baseline/training-fri-scan.pcapng"),
               NIDS_MODEL=str(root / "build/models-early.zip"))
    source = json.loads((root / "docs/experiments/training-sources.json").read_text())["fri-scan"]
    captures.sample(dict(source, episode="training-fri-scan"), None, fetch=False)
    config = ["docker", "compose", "-p", project, "-f", "deploy/compose/compose.yaml", "--profile", "monitor"]

    def compose(*args, data=None, override=None, binary=False):
        command = config + (["-f", str(override)] if override else []) + list(args)
        result = subprocess.run(command, cwd=root, env=env, input=data, stdout=subprocess.PIPE,
                                check=True, timeout=150)
        return result.stdout if binary else result.stdout.decode().strip()

    def address(service):
        return "https://" + compose("port", service, "8443")

    def pg(*args, admin=False, **kwargs):
        name = "postgres" if admin else "db_password"
        return compose("exec", "-T", "db", "sh", "-ec",
                       'export PGPASSWORD="$(cat /run/secrets/' + name + ')"; exec "$@"', "--", *args, **kwargs)

    def sql(statement, db="nids"):
        return pg("psql", "-XqAt", "-U", "nids", "-d", db, "-v", "ON_ERROR_STOP=1", "-c", statement)

    def metrics():
        response = client.get(api + "/metrics", headers={"Authorization": "Bearer " + token}, timeout=4)
        response.raise_for_status()
        return dict(line.split() for line in response.text.splitlines() if line.startswith("ml_nids_") and "{" not in line)

    def replay(name):
        compose("run", "--rm", "--no-deps", "replay", "-post", "-pcap", "/demo.pcapng", "-run-id", name, "-speed", "1")

    def restore():
        dump = pg("pg_dump", "-Fc", "-U", "nids", "nids", binary=True)
        pg("createdb", "-U", "postgres", "-O", "nids", "restored", admin=True)
        pg("pg_restore", "-U", "nids", "-d", "restored", "--exit-on-error", "--no-owner", data=dump)
        for table in ("episodes", "review_audit", "analysis_results", "flow_batches", "accounts", "account_audit"):
            query = f"SELECT count(*), md5(string_agg(t::text, '' ORDER BY t::text)) FROM {table} t"
            assert sql(query) == sql(query, "restored"), table
        print("Restored six tables in a separate database")

    token = (keys / "metrics").read_text().strip()
    password, admin = secrets.token_hex(24), secrets.token_hex(24)
    client = requests.Session()
    client.trust_env = False
    client.verify = str(keys / "ca.crt")
    try:
        compose("--profile", "demo", "config", "-q")
        compose("up", "-d", "--wait", "--wait-timeout", "90")
        api, web = address("analyzer"), address("web")
        assert client.get(web + "/metrics", timeout=5).status_code == 404
        assert client.post(web + "/api/v2/traffic", timeout=5).status_code == 404
        assert client.get(api + "/metrics", timeout=5).status_code == 401
        compose("exec", "-T", "analyzer", "/analyzer", "-init-admin", "operator", data=admin.encode())
        r = client.post(web + "/api/v2/session", json=dict(username="operator", password=admin), timeout=5)
        assert r.status_code == 204 and "Secure" in r.headers["Set-Cookie"]
        assert client.post(web + "/api/v2/users", timeout=5,
                           json=dict(username="analyst", roles=["analyst"], password=password)).status_code == 204
        grafana = "http://" + compose("port", "grafana", "3000")

        def monitored():
            try:
                result = client.get(grafana + "/api/datasources/proxy/uid/nids-prometheus/api/v1/query",
                                    params={"query": 'up{job="ml-nids"}'}, timeout=4,
                                    auth=("admin", (keys / "grafana").read_text().strip()))
                return result.ok and any(row["value"][1] == "1" for row in result.json()["data"]["result"])
            except requests.RequestException:
                return False
        wait(monitored, timeout=45)
        print("Verified HTTPS, secure session, restricted web routes and Grafana -> Prometheus -> analyzer")
        pub = subprocess.check_output(["openssl", "x509", "-in", keys / "web/tls.crt", "-pubkey", "-noout"])
        der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub)
        pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome", args=["--ignore-certificate-errors-spki-list=" + pin])
            page = browser.new_page()
            login(page, web, password)
            replay("demo")
            wait(lambda: metrics()["ml_nids_ml_scored_intervals_total"] == "9263")
            wait(lambda: metrics()["ml_nids_spool_records"] == "0")
            expect(page.locator(".row")).to_have_count(15)
            scans = page.locator(".row").filter(has_text="Сканирование портов").filter(has_text="Правило + ML")
            scans.first.click(timeout=10000)
            card = page.locator("article")
            expect(card.locator("h2")).to_have_text("Сканирование портов")
            expect(card.locator(".predictions strong")).to_have_count(2)
            expect(card.locator(".predictions .positive")).to_contain_text("Сигнал")
            episode_id = card.get_attribute("data-episode-id")
            assert episode_id
            print("Selected", card.locator("h2").inner_text(), "with two model scores", episode_id)
            # Leave accounts readable and interrupt just the audit write.
            sql("ALTER TABLE review_audit RENAME TO paused")
            card.get_by_role("button", name="Подтвердить угрозу").click()
            expect(card).to_contain_text("Решение принято в очередь")
            wait(lambda: metrics()["ml_nids_history_failed"] == "1")
            browser.close()
        compose("stop", "db")
        replay("offline")
        wait(lambda: metrics()["ml_nids_ml_scored_intervals_total"] == "18526")
        queued = int(metrics()["ml_nids_spool_records"])
        assert queued > 1
        old_id = compose("ps", "-q", "analyzer")
        started = time.monotonic()
        compose("up", "-d", "--no-deps", "--force-recreate", "analyzer")
        api = address("analyzer")

        def online():
            try:
                return client.get(api + "/health", timeout=1).ok
            except requests.RequestException:
                return False
        wait(online)
        elapsed = time.monotonic() - started
        assert compose("ps", "-q", "analyzer") != old_id
        assert int(metrics()["ml_nids_spool_records"]) == queued
        print(f"Recreated analyzer with DB down, {queued} queued files retained, health after {elapsed:.2f} s")
        compose("start", "--wait", "db")
        sql("ALTER TABLE paused RENAME TO review_audit")
        wait(lambda: metrics()["ml_nids_spool_records"] == "0", timeout=45)
        assert sql("SELECT count(*) FROM episodes") == "30"
        assert sql("SELECT count(*) FROM episodes WHERE payload->>'ml_status'='ready'") == "18"
        assert sql("SELECT episode_id,actor,review_status FROM review_audit") == episode_id + "|analyst|confirmed"
        assert sql("SELECT payload->>'episode_id' FROM episodes WHERE payload->>'review_status'='confirmed'") == episode_id
        print("Recovered 30 episodes, 18 scored, exactly one review with original ID")
        restore()
        # Only the disposable project sees the candidate image and incompatible model.
        candidate = project + ":bad"
        spec = json.loads(compose("config", "--format", "json"))
        release = spec["services"]["analyzer"]["image"]
        dockerfile = f'FROM {release}\nCMD ["-listen", "invalid"]\n'
        broken_model = folder / "incompatible.zip"
        with ZipFile(broken_model, "w") as archive:
            archive.writestr("manifest.json", "{}")
        broken_model.chmod(0o444)
        bad = folder / "bad.yaml"
        bad.write_text(json.dumps({"services": {
            "analyzer": {"image": candidate},
            "ml": {"volumes": [f"{broken_model}:/models/model.zip:ro"]}}}))
        subprocess.run(["docker", "build", "--network=none", "-t", candidate, "-"],
                       input=dockerfile, text=True, check=True, timeout=30)
        try:
            compose("up", "-d", "--no-deps", "--force-recreate", "analyzer", "ml", override=bad)
            wait(lambda: set(compose("ps", "--status", "exited", "--services").splitlines()) >= {"analyzer", "ml"})
            assert "incompatible model schema" in compose("logs", "ml")
            assert "missing port" in compose("logs", "analyzer")
        finally:
            compose("rm", "-s", "-f", "analyzer", "ml")
            subprocess.run(["docker", "image", "rm", candidate], check=True, timeout=30)
        compose("up", "-d", "--wait", "--wait-timeout", "60", "--no-deps", "--force-recreate", "ml", "analyzer", "web")
        api, web = address("analyzer"), address("web")
        assert client.post(web + "/api/v2/session", json=dict(username="analyst", password=password), timeout=5).status_code == 204
        replay("rollback")
        wait(lambda: metrics()["ml_nids_ml_scored_intervals_total"] == "9263")
        wait(lambda: metrics()["ml_nids_spool_records"] == "0")
        assert sql("SELECT count(*) FROM episodes") == "45" and sql("SELECT count(*) FROM review_audit") == "1"
        print("Rolled back application image and model archive, verified login, history and both models")
        # A fresh browser must find the original episode and the persisted decision after recovery.
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome", args=["--ignore-certificate-errors-spki-list=" + pin])
            page = browser.new_page()
            login(page, web, password)
            page.locator(f'.row[data-row-id="{episode_id}"]').click(timeout=10000)
            card = page.locator("article")
            expect(card).to_have_attribute("data-episode-id", episode_id)
            expect(card.locator(".tag")).to_have_text("Подтверждено")
            expect(card.locator(".predictions strong")).to_have_count(2)
            card.get_by_text("История решений", exact=True).click()
            expect(card.locator(".entry")).to_have_count(1)
            expect(card.locator(".entry strong")).to_have_text("analyst")
            expect(card.locator(".entry")).to_contain_text("Подтверждено")
            browser.close()
        print("Verified original episode ID, both scores and one confirmed decision in a new browser session")
    except Exception:
        print(compose("ps", "-a"))
        print(compose("logs", "--tail", "8", "analyzer", "web", "ml", "migrate"))
        raise
    finally:
        client.close()
        compose("--profile", "demo", "down", "--volumes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))

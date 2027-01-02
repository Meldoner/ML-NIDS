"""Exercise both storage paths in disposable PostgreSQL instances. No external DSN."""

import json
import secrets
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from playwright.sync_api import expect, sync_playwright

from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, create_analyst, database, login, server


def connections(container, enabled):
    # Only the disposable container returned by database(). Keep template1 accessible.
    command = f"ALTER DATABASE postgres ALLOW_CONNECTIONS {str(enabled).lower()};"
    if not enabled:
        command += "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='postgres';"
    subprocess.run(["docker", "exec", "-i", container, "psql", "-XqAt", "-U", "postgres",
                    "-d", "template1", "-v", "ON_ERROR_STOP=1"], text=True, input=command,
                   stdout=subprocess.DEVNULL, check=True, timeout=15)


def wait(check, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(.15)
    raise TimeoutError(check)


def retention(history, flows):
    result = {}
    for sql, cleanup, table, column, days in [
        (flows, "expire_flows", "flow_batches", "received_at", 7),
        (history, "expire_history", "episodes", "stored_at", 90),
        (history, "expire_history", "analysis_results", "received_at", 90),
        (history, "expire_history", "review_audit", "decided_at", 180),
    ]:
        # Keep the actual records intact. Simulate the cleanup clock around the boundary.
        count = int(sql(f"SELECT count(*) FROM {table}"))
        assert count > 0
        statements = ["BEGIN", f"UPDATE {table} SET {column}='2026-01-01 00:00:00Z'"]
        for us in (-1, 0, 1):
            statements += [f"SELECT {cleanup}(timestamptz '2026-01-01 00:00:00Z' + interval '{days} days' "
                           f"+ interval '{us} microseconds')", f"SELECT count(*) FROM {table}"]
        values = [int(x) for x in sql(";".join(statements + ["ROLLBACK;"])).splitlines() if x]
        assert values == [count, 0, 0], (table, values)
        result[table] = values
    assert history("BEGIN; SELECT expire_history(now()+interval '100 days'); "
                   "SELECT count(*) FROM episodes; SELECT count(*) FROM review_audit; ROLLBACK;").split() == ["0", "1"]
    return result


def main():
    key, password = secrets.token_hex(24), secrets.token_hex(24)
    sample = json.loads((captures.ROOT / "contracts/examples/traffic-v2.json").read_text())
    row, = sample["intervals"]
    row["stats"].update(syn_count=1, ack_count=2)
    sample["intervals"] = [dict(row, interval_id=str(port), dst_port=port) for port in range(1, 22)]
    report = {}
    with (database(("001_episodes", "002_history", "005_reviews")) as (url, history, primary),
          database(("003_flows", "004_accounts")) as (flow_url, flows, secondary),
          tempfile.TemporaryDirectory() as volume, requests.Session() as client,
          sync_playwright() as pw):
        client.trust_env = False
        config = dict(SPOOL_DIR=volume, SPOOL_MAX_BYTES=str(5*4096), FLOW_DATABASE_URL=flow_url,
                      AUTH_DATABASE_URL=flow_url)
        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1440, "height": 940})

        def send(run, code=202):
            response = client.post(base + "/api/v2/traffic", json=dict(sample, run_id=run),
                                   headers={"X-API-Key": key}, timeout=5)
            assert response.status_code == code, response.text
            if code == 202:
                return response.json()

        def status():
            r = page.request.get(base + "/api/v2/status", timeout=5000)
            assert r.ok
            return r.json()

        def sign_in():
            r = page.request.post(base + "/api/v2/session", data=dict(username="analyst", password=password), timeout=5000)
            assert r.status == 204

        def queue_files():
            return sorted(Path(volume).glob("*.json"))

        admin_password = secrets.token_hex(24)
        bootstrap(flow_url, admin_password)
        with server(url, key, crash=True, **config) as base:
            create_analyst(base, admin_password, password)
            login(page, base, password)
            history("ALTER TABLE episodes ADD CONSTRAINT test_rollback CHECK (payload->>'review_status' <> 'confirmed')")
            connections(primary, False)
            send("offline")
            heartbeat = dict(sensor_id=sample["sensor_id"], run_id="offline", state="replay", packets=63, drops=2)
            assert client.post(base + "/api/v2/heartbeat", json=heartbeat,
                               headers={"X-API-Key": key}, timeout=5).status_code == 204
            expect(page.locator(".rows").get_by_text("Сканирование портов", exact=True).first).to_be_visible(timeout=10000)
            expect(page.get_by_text("На диске", exact=False)).to_be_visible()
            page.reload()
            page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
            expect(page.get_by_text("История недоступна", exact=False)).to_be_visible(timeout=10000)
            expect(page.locator(".row")).to_have_count(1)
            expect(page.locator(".monitor")).to_contain_text("пакетов 63 · пропущено при захвате 2")
            report["reported_capture_drops"] = 2
            episode_id = page.locator("article").get_attribute("data-episode-id")
            page.screenshot(path=BUILD / "dashboard-offline.png", full_page=True)
            wait(lambda: flows("SELECT count(*) FROM flow_batches") == "1")
            assert flows("SELECT extract(year FROM received_at)>2017 AND "
                         "(intervals->0->>'first_seen_us')::bigint=1499449928710000 FROM flow_batches") == "t"
            first, = queue_files()
            alert = json.loads(first.read_text())
            assert alert["alerts"][0]["episode_id"] == episode_id
            report["preview_after_reload"] = 1
            page.get_by_role("button", name="Подтвердить угрозу").click()
            expect(page.locator(".review")).to_contain_text("Решение принято в очередь")
            assert status()["queue"]["records"] == 2
        # The analyzer was killed. Only the ML result is a synthetic queue record.
        accepted = alert["accepted_at"]
        score = {"id": "score-1", "sensor_id": sample["sensor_id"], "run_id": "offline", "interval_id": "21",
                 "episode_id": episode_id, "model": "lightgbm", "version": "fixture", "score": 0.8, "triggered": True}
        (Path(volume) / f"{3:020}.json").write_text(json.dumps({"accepted_at": accepted, "assessment": score}))
        originals = {p: p.read_bytes() for p in queue_files()}

        with server(url, key, **config) as base:
            sign_in()
            page.goto(base)
            page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
            assert status()["queue"]["records"] == 3
            target = base + f"/api/v2/episodes/{episode_id}/reviews"
            assert page.request.post(target, data={"revision": 1, "status": "confirmed"}).status == 409
            send("warning")
            warning = status()["queue"]
            assert warning["warning"] and not warning["blocked"]
            expect(page.locator(".monitor")).to_contain_text("Мало места в очереди результатов")
            report["warning_bytes"] = warning["bytes"]
            send("last")
            send("blocked", 503)
            full = status()
            assert full["queue"]["blocked"] and full["unconfirmed_alerts"] == 1
            expect(page.locator(".monitor")).to_contain_text("неподтверждённых тревог 1")
            assert all(p.read_bytes() == data for p, data in originals.items())
            report["full_bytes"] = full["queue"]["bytes"]
            connections(primary, True)
            # The revision trigger consumes a sequence value even if the statement rolls back.
            wait(lambda: int(history("SELECT last_value FROM episodes_change_id_seq")) >= 2)
            assert history("SELECT count(*) FROM review_audit") == "0"
            assert history("SELECT payload->>'review_status' FROM episodes") == "unreviewed"
            report["audit_after_failed_update"] = 0
            history("ALTER TABLE episodes DROP CONSTRAINT test_rollback")
            wait(lambda: history("SELECT count(*) FROM review_audit") == "1")
            # The blocked alert must be delivered before the agent retries its HTTP request.
            wait(lambda: history("SELECT count(*) FROM episodes") == "4")
            wait(lambda: not status()["queue"]["records"])
            assert status()["unconfirmed_alerts"] == 0
            assert send("blocked")["duplicate"]
            expect(page.get_by_role("status")).to_have_text("Подключено", timeout=10000)
            expect(page.locator(".row")).to_have_count(4)
            expect(page.get_by_text("На диске", exact=False)).to_have_count(0)
            assert history("SELECT actor||':'||previous_status||':'||review_status FROM review_audit") == "analyst:unreviewed:confirmed"
            check = ("SELECT payload->>'review_status',payload->>'revision',"
                     "payload->'assessments'->'lightgbm'->>'version' FROM episodes "
                     "WHERE payload->>'run_id'='offline'")
            assert history(check) == "confirmed|3|fixture"
            report["recovered_alerts"] = 4
            wait(lambda: flows("SELECT count(*) FROM flow_batches") == "4")
            connections(secondary, False)
            send("no-flows")
            wait(lambda: status()["flow_unconfirmed"] == 21)
            expect(page.locator(".monitor")).to_contain_text("сводок без подтверждения БД 21")
            wait(lambda: history("SELECT count(*) FROM episodes") == "5")
            report["flow_unconfirmed"] = status()["flow_unconfirmed"]
            connections(secondary, True)
            send("restored")
            wait(lambda: flows("SELECT count(*) FROM flow_batches") == "5")
            wait(lambda: history("SELECT count(*) FROM episodes") == "6")
            assert not status()["flow_failed"]
        # Simulate a failure after SQL commit and before unlink. Reprocess the archived IDs.
        for path, data in originals.items():
            path.write_bytes(data)
        with server(url, key, **config) as base:
            sign_in()
            send("offline")
            wait(lambda: not status()["queue"]["records"])
            assert history(check) == "confirmed|3|fixture"
            for table, count in (("episodes", "6"), ("analysis_results", "1"), ("review_audit", "1")):
                assert history(f"SELECT count(*) FROM {table}") == count
            assert flows("SELECT count(*) FROM flow_batches") == "5"
            report["after_replay"] = {"alerts": 6, "assessments": 1, "audit": 1, "revision": 3}
        browser.close()
        report["before_at_after"] = retention(history, flows)
        assert history("SELECT count(*) FROM review_audit") == "1"
        report["postgresql"] = history("SHOW server_version")
        report["checked_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

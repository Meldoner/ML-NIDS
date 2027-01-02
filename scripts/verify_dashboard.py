"""Exercise the local dashboard against fri-scan and an isolated PostgreSQL container."""

import json
import os
import secrets
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import requests

from scripts import captures

BUILD = captures.ROOT / "build"
IMAGE = "postgres:17-alpine"


@contextmanager
def database(migrations=("001_episodes", "002_history", "003_flows", "004_accounts", "005_reviews"), *, memory=False):
    password = secrets.token_hex(24)
    storage = ["--tmpfs", "/var/lib/postgresql/data:rw,size=2g"] if memory else []
    container = subprocess.check_output(
        ["docker", "run", "-d", *storage, "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD", IMAGE],
        env={**os.environ, "POSTGRES_PASSWORD": password}, text=True,
    ).strip()
    try:
        def sql(statement):
            return subprocess.check_output(
                ["docker", "exec", "-i", container, "psql", "-XqAt", "-U", "postgres", "-v", "ON_ERROR_STOP=1"],
                text=True, input=statement, timeout=15,
            ).strip()

        for _ in range(90):
            if subprocess.run(["docker", "exec", container, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"]).returncode == 0:
                break
            time.sleep(.25)
        else:
            raise TimeoutError("PostgreSQL startup")
        target = subprocess.check_output(["docker", "port", container, "5432/tcp"], text=True).strip()
        assert target.startswith("127.0.0.1:")
        for name in migrations:
            migration = (captures.ROOT / "migrations" / f"{name}.sql").read_text()
            sql(migration)
            sql(migration)
        yield f"postgres://postgres:{password}@{target}/postgres?sslmode=disable", sql, container
    finally:
        subprocess.run(["docker", "rm", "-fv", container], check=True, stdout=subprocess.DEVNULL)


def bootstrap(url, password, username="operator", *, check=True):
    return subprocess.run(
        [BUILD / "ml-nids-analyzer", "-init-admin", username],
        env={"DATABASE_URL": url}, input=password + "\n", text=True, capture_output=True,
        check=check, timeout=15,
    )


def create_analyst(base, admin_password, password, username="analyst"):
    with requests.Session() as client:
        client.trust_env = False
        r = client.post(base + "/api/v2/session", json=dict(username="operator", password=admin_password), timeout=5)
        assert r.status_code == 204, r.text
        r = client.post(base + "/api/v2/users", json=dict(username=username, roles=["analyst"],
                                                         password=password), timeout=5)
        assert r.status_code == 204, r.text


@contextmanager
def server(url, key, *, crash=False, stdout=None, with_process=False, **settings):
    temp = tempfile.TemporaryDirectory()
    proc = subprocess.Popen(
        [BUILD / "ml-nids-analyzer", "-listen", "127.0.0.1:0", "-web", BUILD / "web"],
        env={"API_KEY": key, "DATABASE_URL": url, "SPOOL_DIR": temp.name, **settings},
        stdout=stdout, stderr=subprocess.PIPE, text=True,
    )
    try:
        line = proc.stderr.readline().strip()
        address = line.partition("listening on ")[2]
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError(line)
        base = "http://" + address
        yield (base, proc) if with_process else base
    finally:
        if crash:
            proc.kill()
        else:
            proc.terminate()
        _, errors = proc.communicate(timeout=10)
        temp.cleanup()
        if proc.returncode and not crash:
            raise RuntimeError(errors)


def login(page, base, password, username="analyst", *, journal=True):
    from playwright.sync_api import expect

    page.goto(base)
    page.get_by_label("Логин").fill(username)
    page.get_by_label("Пароль", exact=True).fill(password)
    page.get_by_role("button", name="Войти").click()
    if journal:
        page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
    expect(page.get_by_role("status")).to_have_text("Подключено")


def main():
    from playwright.sync_api import expect, sync_playwright

    row, revision, reference = captures.development()["fri-scan"]
    path = captures.sample(row, revision, fetch=False)
    original = reference["first_port_scan"]
    expected = reference["by_rule"]
    total = sum(expected.values())
    threshold = round(original["timestamp"] * 1_000_000)
    password, key = secrets.token_hex(24), secrets.token_hex(24)

    def replay(base, speed):
        result = subprocess.run(
            [BUILD / "ml-nids-agent", "-pcap", path, "-sensor-id", "dev", "-run-id", "fri-scan",
             "-speed", str(speed), "-trace-at-us", str(threshold), "-post"],
            env={"BACKEND_URL": base + "/api/v2/traffic", "BACKEND_API_KEY": key},
            capture_output=True, timeout=30,
        )
        if result.returncode:
            raise RuntimeError(result.stderr.decode())
        return json.loads(result.stderr)

    with database() as (url, sql, _), sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1440, "height": 940})
        errors = []
        streams = []
        page.on("request", lambda request: streams.append(request) if "/episodes/stream?" in request.url else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        # Two animation frames allow a paint between DOM insertion and sampling.
        page.add_init_script("""new MutationObserver((_, observer) => {
            if (document.querySelector('[data-episode-id]')) {
                observer.disconnect();
                requestAnimationFrame(() => requestAnimationFrame(() => window.rendered = Date.now()));
            }
        }).observe(document, {subtree: true, childList: true})""")
        card = page.locator("[data-episode-id]")
        admin_password = secrets.token_hex(24)
        bootstrap(url, admin_password)
        with server(url, key) as base:
            create_analyst(base, admin_password, password)
            login(page, base, password)
            expect(card).to_have_count(0)
            # Several rules can fire in the first batch. Measure only the original scan.
            search = page.get_by_role("searchbox")
            search.fill("port_scan")
            measurement = replay(base, 1)
            expect(card).to_have_count(1)
            episode_id = card.get_attribute("data-episode-id")
            shown = page.wait_for_function("() => window.rendered").json_value()
            delay = shown - measurement["frame_entered_us"] / 1000
            assert 0 <= delay <= 1000, delay
            expect(card.locator(".ports code")).to_have_count(21)
            expect(card.locator(".trigger")).to_have_text("3389")
            expect(card).to_contain_text("Недоступна")
            page.locator(".row").click()
            search.fill("")
            search.blur()
            expect(page.locator(".row")).to_have_count(total)
            page.screenshot(path=BUILD / "dashboard.png", full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=BUILD / "dashboard-mobile.png", full_page=True)
            page.set_viewport_size({"width": 1440, "height": 940})
            snapshot = page.request.get(base + "/api/v2/episodes").json()["items"]
            status = page.request.get(base + "/api/v2/status").json()
            sensor, = status["sensors"]
            assert sensor["state"] == "finished" and sensor["packets"] == measurement["packets"] == 8414
            assert not (sensor["drops"] or sensor["unconfirmed_intervals"] or status["flow_unconfirmed"])
            deadline = time.monotonic() + 5
            while int(sql("SELECT COALESCE(sum(jsonb_array_length(intervals)),0) FROM flow_batches")) != 8195:
                assert time.monotonic() < deadline, "incomplete flow summaries"
                time.sleep(.1)
            assert Counter(item["episode"]["rule"] for item in snapshot) == expected
            ids = {item["episode"]["episode_id"] for item in snapshot}
            assert len(ids) == total
            event, = (item["episode"] for item in snapshot if item["episode"]["rule"] == "port_scan")
            page.get_by_role("button", name="Дисбаланс SYN и ACK").click()
            expect(card).to_contain_text("50 SYN и 0 ACK")
            page.get_by_text("Активность за 5 с").click()
            expect(card).to_contain_text("источников")
            page.screenshot(path=BUILD / "dashboard-rules.png", full_page=True)
            page.get_by_role("button", name="SYN-флуд").first.click()
            expect(card).to_contain_text("SYN без ACK")
            page.get_by_role("button", name="Сканирование портов").click()
            assert event["episode_id"] == episode_id and event["first_seen_us"] == threshold
            assert event["ml_status"] == "unavailable" and event["revision"] == 1
            assert all(event[k] == original[k] for k in ("rule", "src_ip", "dst_ip", "dst_port"))
            assert event["port_count"] == original["metadata"]["port_count"]
            replay(base, 0)
            stats = page.request.get(base + "/api/v2/stats", headers={"X-API-Key": key}).json()
            assert stats["duplicates"] == stats["accepted_batches"] == 53 and stats["alerts"] == total
            # Only the disposable container is mutated. Disconnect the stream
            # and revise the row while the client is reconnecting.
            sql("ALTER TABLE episodes RENAME TO offline_episodes;")
            expect(page.get_by_role("status")).to_have_text("Подключение…")
            sql("""BEGIN;
                ALTER TABLE offline_episodes RENAME TO episodes;
                UPDATE episodes SET payload = payload || '{"review_status":"confirmed"}'::jsonb
                WHERE payload->>'rule' = 'port_scan';
                COMMIT;""")
            expect(card).to_have_attribute("data-revision", "2", timeout=10000)
            expect(card).to_contain_text("Подтверждено")
            resumed = streams[-1].header_value("last-event-id")
            if resumed is None:  # No SSE revisions since the last filtered snapshot.
                resumed, = parse_qs(urlsplit(streams[-1].url).query)["after"]
            assert resumed == snapshot[0]["cursor"], resumed
            expect(card).to_have_attribute("data-episode-id", episode_id)
            page.reload()
            page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
            expect(card).to_have_attribute("data-episode-id", episode_id)
            expect(card).to_have_attribute("data-revision", "2")
            expect(page.locator(".row")).to_have_count(total)
            page.get_by_role("button", name="Выйти").click()
            expect(page.get_by_label("Логин")).to_be_visible()
            assert page.request.get(base + "/api/v2/episodes").status == 401

        with server(url, key) as base:
            replay(base, 0)
            login(page, base, password)
            expect(page.locator(".row")).to_have_count(total)
            expect(card).to_have_attribute("data-episode-id", episode_id)
            current_revision = int(card.get_attribute("data-revision"))
            count = int(sql("SELECT count(*) FROM episodes;"))
            assert current_revision == 2 and count == total
            assert set(sql("SELECT payload->>'episode_id' FROM episodes;").splitlines()) == ids
            # Additional fixtures only after checking the measured run in isolation.
            sql("""INSERT INTO episodes(payload)
                SELECT payload || jsonb_build_object('episode_id', 'test-' || n, 'run_id', 'page-' || n)
                FROM episodes CROSS JOIN generate_series(1, 50) n WHERE payload->>'rule' = 'port_scan';""")
            page.reload()
            page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
            expect(page.locator(".row")).to_have_count(50)
            page.get_by_role("button", name="Загрузить ещё").click()
            expect(page.locator(".row")).to_have_count(50 + total)
            page.get_by_role("searchbox").fill("fri-scan")
            expect(page.locator(".row")).to_have_count(total)
            expect(card).to_have_attribute("data-episode-id", episode_id)
        assert not errors, errors
        print(json.dumps({
            "checked_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "browser": browser.version, "postgresql": sql("SHOW server_version;"),
            "capture": row["episode"], "speed": 1, "episode_id": episode_id,
            "first_seen_us": threshold, "frame_entered_us": measurement["frame_entered_us"],
            "detected_at_us": event["detected_at_us"], "second_animation_frame_ms": shown,
            "packet_to_render_ms": round(delay, 3), "ml_status": event["ml_status"],
            "rule": event["rule"], "src_ip": event["src_ip"], "dst_ip": event["dst_ip"],
            "port_count": event["port_count"], "dst_port": event["dst_port"], "evidence": event["evidence"],
            "duplicate_batches": stats["duplicates"], "resumed_after": resumed,
            "by_rule": expected, "revision_after_reconnect": current_revision, "episodes_after_restart_and_replay": count,
        }, indent=2))
        browser.close()


if __name__ == "__main__":
    main()

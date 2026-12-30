"""Exercise the local dashboard against fri-scan and an isolated PostgreSQL container."""

import json
import os
import secrets
import subprocess
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from playwright.sync_api import expect, sync_playwright

from scripts import captures

BUILD = captures.ROOT / "build"
IMAGE = "postgres:17-alpine"


@contextmanager
def database():
    password = secrets.token_hex(24)
    container = subprocess.check_output(
        ["docker", "run", "-d", "--rm", "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD", IMAGE],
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
        migration = (captures.ROOT / "migrations/001_episodes.sql").read_text()
        sql(migration)
        sql(migration)
        yield f"postgres://postgres:{password}@{target}/postgres?sslmode=disable", sql
    finally:
        subprocess.run(["docker", "stop", "-t", "3", container], check=True, stdout=subprocess.DEVNULL)


@contextmanager
def server(url, key, password):
    proc = subprocess.Popen(
        [BUILD / "ml-nids-analyzer", "-listen", "127.0.0.1:0", "-web", BUILD / "web"],
        env={"API_KEY": key, "ANALYST_PASSWORD": password, "DATABASE_URL": url},
        stderr=subprocess.PIPE, text=True,
    )
    try:
        line = proc.stderr.readline().strip()
        address = line.partition("listening on ")[2]
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError(line)
        yield "http://" + address
    finally:
        proc.terminate()
        _, errors = proc.communicate(timeout=10)
        if proc.returncode:
            raise RuntimeError(errors)


def login(page, base, password):
    page.goto(base)
    page.get_by_label("Логин").fill("analyst")
    page.get_by_label("Пароль", exact=True).fill(password)
    page.get_by_role("button", name="Войти").click()
    expect(page.get_by_role("status")).to_have_text("Подключено")


def main():
    row, revision, reference = captures.development()["fri-scan"]
    path = captures.sample(row, revision, fetch=False)
    original = reference["first_port_scan"]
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

    with database() as (url, sql), sync_playwright() as pw:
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
        with server(url, key, password) as base:
            login(page, base, password)
            expect(card).to_have_count(0)
            measurement = replay(base, 1)
            expect(card).to_have_count(1)
            episode_id = card.get_attribute("data-episode-id")
            shown = page.wait_for_function("() => window.rendered").json_value()
            delay = shown - measurement["frame_entered_us"] / 1000
            assert 0 <= delay <= 1000, delay
            expect(card.locator(".ports code")).to_have_count(21)
            expect(card.locator(".trigger")).to_have_text("3389")
            expect(card).to_contain_text("Недоступна")
            page.screenshot(path=BUILD / "dashboard.png", full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=BUILD / "dashboard-mobile.png", full_page=True)
            page.set_viewport_size({"width": 1440, "height": 940})
            snapshot = page.request.get(base + "/api/v2/episodes").json()["items"]
            assert len(snapshot) == 1
            event = snapshot[0]["episode"]
            assert event["episode_id"] == episode_id and event["first_seen_us"] == threshold
            assert event["ml_status"] == "unavailable" and event["revision"] == 1
            assert all(event[k] == original[k] for k in ("rule", "src_ip", "dst_ip", "dst_port"))
            assert event["port_count"] == original["metadata"]["port_count"]
            replay(base, 0)
            stats = page.request.get(base + "/api/v2/stats", headers={"X-API-Key": key}).json()
            assert stats["duplicates"] == stats["accepted_batches"] == 53 and stats["alerts"] == 1
            # Only the disposable container is mutated. Disconnect the stream
            # and revise the row while the client is reconnecting.
            sql("ALTER TABLE episodes RENAME TO offline_episodes;")
            expect(page.get_by_role("status")).to_have_text("Подключение…")
            sql("""BEGIN;
                ALTER TABLE offline_episodes RENAME TO episodes;
                UPDATE episodes SET payload = payload || '{"review_status":"confirmed"}'::jsonb;
                COMMIT;""")
            expect(card).to_have_attribute("data-revision", "2", timeout=10000)
            expect(card).to_contain_text("Подтверждено")
            resumed = streams[-1].header_value("last-event-id")
            assert resumed == snapshot[0]["cursor"], resumed
            expect(card).to_have_attribute("data-episode-id", episode_id)
            page.reload()
            expect(card).to_have_attribute("data-episode-id", episode_id)
            expect(card).to_have_attribute("data-revision", "2")
            expect(page.locator(".row")).to_have_count(1)
            page.get_by_role("button", name="Выйти").click()
            expect(page.get_by_label("Логин")).to_be_visible()
            assert page.request.get(base + "/api/v2/episodes").status == 401

        with server(url, key, password) as base:
            replay(base, 0)
            login(page, base, password)
            expect(page.locator(".row")).to_have_count(1)
            expect(card).to_have_attribute("data-episode-id", episode_id)
            current_revision = int(card.get_attribute("data-revision"))
            count = int(sql("SELECT count(*) FROM episodes;"))
            assert current_revision == 2 and count == 1
            # Additional fixtures only after checking the measured run in isolation.
            sql("""INSERT INTO episodes(payload)
                SELECT payload || jsonb_build_object('episode_id', 'test-' || n, 'run_id', 'page-' || n)
                FROM episodes CROSS JOIN generate_series(1, 50) n;""")
            page.reload()
            expect(page.locator(".row")).to_have_count(50)
            page.get_by_role("button", name="Загрузить ещё").click()
            expect(page.locator(".row")).to_have_count(51)
            page.get_by_role("searchbox").fill("fri-scan")
            expect(page.locator(".row")).to_have_count(1)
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
            "revision_after_reconnect": current_revision, "episodes_after_restart_and_replay": count,
        }, indent=2))
        browser.close()


if __name__ == "__main__":
    main()

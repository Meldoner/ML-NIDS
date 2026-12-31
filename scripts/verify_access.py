"""Run access checks against the local analyzer and a disposable database."""

import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone

import requests
from playwright.sync_api import expect, sync_playwright

from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, database, login, server
from scripts.verify_storage import connections, wait


def main():
    key, password = secrets.token_hex(24), secrets.token_hex(24)
    sample = json.loads((captures.ROOT / "contracts/examples/traffic-v2.json").read_text())
    row, = sample["intervals"]
    row["stats"].update(syn_count=1, ack_count=2)
    sample["intervals"] = [dict(row, interval_id=str(port), dst_port=port) for port in range(1, 22)]
    report = {"matrix": []}
    with database() as (url, sql, container), ExitStack() as stack:
        def client():
            session = stack.enter_context(requests.Session())
            session.trust_env = False
            return session

        def call(who, method, path, code, **kwargs):
            result = who.request(method, base + "/api/v2/" + path, timeout=7, **kwargs)
            assert result.status_code == code, (method, path, result.status_code, code)
            if code in (200, 202):
                return result.json()
            return result

        def signin(name, secret=password, code=204):
            session = client()
            response = call(session, "POST", "session", code, json=dict(username=name, password=secret))
            if code == 204:
                cookie = response.headers["Set-Cookie"]
                assert all(x in cookie for x in ("HttpOnly", "SameSite=Strict", "Path=/api/v2/", "Max-Age=28800"))
            return session

        assert bootstrap(url, "short", check=False).returncode
        bootstrap(url, password)
        assert bootstrap(url, secrets.token_hex(24), "another", check=False).returncode
        assert sql("SELECT count(*) FROM accounts") == "1"
        with server(url, key) as base:
            signin("operator", key, 401)
            signin("unknown", password, 401)
            old = signin("operator")
            admin = signin("operator")
            call(old, "GET", "session", 401)
            initial = call(admin, "GET", "session", 200)
            assert initial == dict(username="operator", roles=["admin"], disabled=False, version=1)
            call(admin, "PUT", "users", 422, json=dict(username="operator", roles=["admin"], version=1))
            call(admin, "PUT", "users", 409, json=dict(initial, disabled=True))
            call(admin, "PUT", "users", 409, json=dict(initial, roles=["analyst"]))
            for bad in ([], ["analyst", "analyst"], ["unknown"]):
                call(admin, "POST", "users", 422, json=dict(username="new", roles=bad, password=password))
            call(admin, "POST", "users", 422, json=dict(username="new", roles=["admin"], password=key))
            agent = client()
            agent.headers["X-API-Key"] = key
            call(agent, "POST", "traffic", 202, json=sample)
            wait(lambda: sql("SELECT count(*) FROM episodes") == "1")
            episode_id = sql("SELECT payload->>'episode_id' FROM episodes")
            path = f"episodes/{episode_id}/reviews"
            for method, route in (("GET", "episodes"), ("GET", "users"), ("GET", path), ("POST", path),
                                  ("GET", "account-audit"), ("GET", "status")):
                call(agent, method, route, 401)
            call(admin, "POST", "traffic", 401, json=sample)
            call(admin, "GET", "stats", 401)
            call(admin, "POST", "heartbeat", 401)
            status = "unreviewed"
            revision = 1
            accounts = {}
            for mask in range(1, 8):
                roles = [role for i, role in enumerate(["viewer", "analyst", "admin"]) if mask & (1 << i)]
                name = f"person{mask}"
                call(admin, "POST", "users", 204, json=dict(username=name, roles=roles, password=password))
                session = accounts[name] = signin(name)
                assert call(session, "GET", "session", 200)["roles"] == roles
                assert call(session, "GET", "episodes", 200)["items"][0]["episode"]["revision"] == revision
                call(session, "GET", "status", 200)
                call(session, "GET", path, 200)
                manage = 200 if "admin" in roles else 403
                call(session, "GET", "users", manage)
                call(session, "GET", "account-audit", manage)
                for method in ["POST", "PUT"]:
                    call(session, method, "users", 422 if manage == 200 else 403, json={})
                review = 202 if "analyst" in roles else 403
                next_status = "false_positive" if status == "confirmed" else "confirmed"
                payload = dict(status=next_status, revision=revision)
                if mask == 2:
                    # Two tabs submit the same displayed revision at once.
                    second = client()
                    second.cookies.update(session.cookies)
                    with ThreadPoolExecutor(max_workers=2) as workers:
                        futures = [workers.submit(tab.post, base + "/api/v2/" + path, json=payload, timeout=7)
                                   for tab in (session, second)]
                        responses = [f.result() for f in futures]
                    report["simultaneous_reviews"] = sorted(r.status_code for r in responses)
                    assert report["simultaneous_reviews"] == [202, 409]
                    receipt, = (r.json() for r in responses if r.status_code == 202)
                else:
                    receipt = call(session, "POST", path, review, json=payload)
                if review == 202:
                    call(session, "POST", path, 409, json=payload)
                    wait(lambda: not call(session, "GET", "status", 200)["queue"]["records"])
                    audit = call(session, "GET", path, 200)
                    assert len(audit) == revision
                    last = audit[0]
                    assert last["actor"] == name and last["decision_id"] == receipt["decision_id"]
                    assert last["previous_status"] == status and last["review_status"] == next_status
                    status = next_status
                    revision += 1
                report["matrix"].append(dict(roles=roles, read=200, review=review, users=manage))

            assert sql("SELECT count(DISTINCT salt)=8 AND count(DISTINCT argon2id)=8 FROM accounts") == "t"
            analyst = accounts["person2"]
            payload = dict(status="confirmed", revision=revision)
            call(analyst, "POST", path, 422, json=dict(payload, actor="someone"))
            call(analyst, "POST", path, 403, json=payload, headers={"Sec-Fetch-Site": "cross-site"})
            call(analyst, "POST", "episodes/missing/reviews", 404, json=payload)
            call(analyst, "POST", path, 409, json=dict(payload, revision=1))
            report["decisions_before_browser"] = int(sql("SELECT count(*) FROM review_audit"))
            assert report["decisions_before_browser"] == 4

            user = call(analyst, "GET", "session", 200)
            sql("ALTER TABLE account_audit ADD CONSTRAINT test_rollback CHECK (username <> 'person2') NOT VALID")
            call(admin, "PUT", "users", 503, json=dict(user, roles=["viewer"]))
            assert sql("SELECT version FROM accounts WHERE username='person2'") == "1"
            sql("ALTER TABLE account_audit DROP CONSTRAINT test_rollback")
            call(admin, "PUT", "users", 204, json=dict(user, roles=["viewer"]))
            call(admin, "PUT", "users", 409, json=user)
            call(analyst, "GET", "session", 401)
            viewer = signin("person2")
            call(viewer, "POST", path, 403, json=payload)
            changed = call(viewer, "GET", "session", 200)
            replacement = secrets.token_hex(24)
            call(admin, "PUT", "users", 204, json=dict(changed, disabled=True, password=replacement))
            call(viewer, "GET", "episodes", 401)
            signin("person2", replacement, 401)
            call(admin, "PUT", "users", 204, json=dict(changed, version=3))
            signin("person2", password, 401)
            signin("person2", replacement)
            audit = call(admin, "GET", "account-audit", 200)
            assert len(audit) == 11 and audit[-1]["actor"] == "@bootstrap"
            assert audit[1]["password_changed"] and audit[1]["current_state"]["disabled"]
            assert audit[2]["actor"] == "operator" and audit[2]["previous"]["roles"] == ["analyst"]
            public = json.dumps([audit, call(admin, "GET", "users", 200)])
            assert all(secret not in public for secret in (password, key, replacement, "salt", "argon2id", "nids_session"))
            report["account_audit"] = len(audit)
            assert sql("""BEGIN; UPDATE account_audit SET changed_at='2026-01-01Z';
                SELECT expire_accounts_audit('2026-01-01Z'::timestamptz + interval '4320 hours -1 microsecond');
                SELECT count(*) FROM account_audit;
                SELECT expire_accounts_audit('2026-01-01Z'::timestamptz + interval '4320 hours');
                SELECT count(*) FROM account_audit; ROLLBACK;""").split() == ["11", "0"]

            with sync_playwright() as pw:
                browser = pw.chromium.launch(channel="chrome")
                page = browser.new_page(viewport={"width": 1440, "height": 940})
                login(page, base, password, "person1")
                expect(page.locator(".actions")).to_have_count(0)
                page.get_by_role("button", name="Выйти").click()
                expect(page.get_by_label("Логин")).to_be_visible()
                login(page, base, password, "person6")
                button = page.get_by_role("button", name="Подтвердить угрозу")
                expect(button).to_be_visible()
                connections(container, False)
                button.click()
                expect(page.locator(".review")).to_contain_text("Сохранение не подтверждено")
                assert not call(admin, "GET", "status", 200)["queue"]["records"]
                call(admin, "GET", "users", 503)
                signin("person1", password, 503)
                report["unverified_decisions_queued"] = 0
                connections(container, True)
                expect(page.get_by_role("status")).to_have_text("Подключено", timeout=10000)
                button.click()
                expect(page.locator(".tag")).to_have_text("Подтверждено")
                page.get_by_text("История решений", exact=True).click()
                expect(page.locator(".entry").first).to_contain_text("person6")
                expect(page.locator(".entry")).to_have_count(5)
                page.screenshot(path=BUILD / "dashboard-access.png", full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                call(admin, "PUT", "users", 204, json=dict(username="person6", version=1,
                                                           roles=["viewer"], disabled=False))
                expect(page.get_by_label("Логин")).to_be_visible(timeout=5000)
                assert page.request.get(base + "/api/v2/episodes").status == 401
                report["browser"] = browser.version
                browser.close()

        with server(url, key) as base:
            call(admin, "GET", "session", 401)
            after = signin("person6")
            call(after, "POST", path, 403, json=payload)
            assert len(call(after, "GET", path, 200)) == 5
            report["decisions_after_restart"] = 5
            report["account_audit_after_restart"] = int(sql("SELECT count(*) FROM account_audit"))
            assert report["account_audit_after_restart"] == 12
            report["postgresql"] = sql("SHOW server_version")
            report["checked_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

"""Check the analyst and administrator workflows against an isolated database."""
import json
import secrets
from datetime import datetime, timezone

import requests
from playwright.sync_api import expect, sync_playwright

from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, create_analyst, database, login, server
from scripts.verify_storage import wait

WIDTHS = (320, 390, 768, 1024, 1440)


def send_traffic(base, key, run):
    sample = json.loads((captures.ROOT / "contracts/examples/traffic-v2.json").read_text())
    sample["run_id"] = run
    row, = sample["intervals"]
    row["stats"].update(syn_count=1, ack_count=2)
    sample["intervals"] = [dict(row, interval_id=str(i), dst_port=i) for i in range(1, 22)]
    with requests.Session() as client:
        client.trust_env = False
        client.post(base + "/api/v2/traffic", json=sample, headers={"X-API-Key": key}, timeout=5).raise_for_status()


def seed(base, key, sql):
    # Produce one real rule alert. Only the disposable database gets the test scores.
    send_traffic(base, key, "original")
    wait(lambda: sql("SELECT count(*) FROM episodes") == "1")
    wait(lambda: sql("SELECT count(*) FROM flow_batches") == "1")
    original = json.loads(sql("SELECT payload FROM episodes"))
    assert original["rule"] == "port_scan"
    # Thirty two-minute buckets, one sample per source in each bucket.
    sql("""INSERT INTO flow_batches
        SELECT 'sensor-01', 'example', n||'-'||s, now()-(n*120+60)*interval '1 second', 1,
            jsonb_build_array(jsonb_build_object('src_ip','10.20.4.'||(s*7+11),
              'protocol',(ARRAY['TCP','UDP','TCP','ICMP','TCP'])[s],
              'stats',jsonb_build_object('packet_count',packets,'payload_bytes',packets*180)))
        FROM generate_series(0,29) n CROSS JOIN generate_series(1,5) s
        CROSS JOIN LATERAL (SELECT (300+((n*47)%160)+
            CASE WHEN n BETWEEN 5 AND 11 THEN 410 WHEN n BETWEEN 19 AND 23 THEN 190 ELSE 0 END)
            * (ARRAY[16,10,6,2,1])[s] AS packets) AS counts;""")
    now = original["detected_at_us"]
    isolation = dict(version="if-test-1", score=0.37, triggered=False)
    light = dict(version="gbm-test-1", score=0.92, triggered=True, predicted_class="brute_force")
    ml = dict(original, rule="", evidence=dict(protocol="TCP", partial=False), ml_status="ready",
              features=dict(packet_count=85, syn_count=37, iat_mean_ms=12.4, payload_bytes=1530),
              src_ip="10.20.4.18", dst_ip="10.20.1.40", dst_port=22, first_seen_us=now-130000,
              assessments=dict(isolation_forest=isolation, lightgbm=light))
    for field in ("port_count", "context"):
        ml.pop(field, None)
    events = [
        dict(ml, episode_id="ml-login", run_id="login"),
        dict(ml, episode_id="ml-other", run_id="other", src_ip="10.20.4.25", dst_port=8080,
             first_seen_us=now-1200100000, detected_at_us=now-1200000000, ml_status="partial",
             assessments=dict(isolation_forest=dict(isolation, score=0.79, triggered=True))),
        dict(original, episode_id="hybrid", run_id="combined", src_ip=ml["src_ip"], ml_status="partial",
             assessments=dict(isolation_forest=dict(isolation, score=0.84, triggered=True))),
    ]
    # Put the records of interest beyond the first unfiltered page.
    for i in range(52):
        events.append(dict(original, episode_id=f"scan-{i}", run_id=f"page-{i}",
                           review_status=["confirmed", "unreviewed", "false_positive"][i % 3],
                           detected_at_us=now-((i+1)*60_000_000), first_seen_us=now-((i+1)*60_000_000)-50000))
    sql("INSERT INTO episodes(payload) SELECT value FROM jsonb_array_elements($data$" +
        json.dumps(events) + "$data$::jsonb)")
    return now


def check_api(page, base, sql, detected):
    def get(path):
        result = page.request.get(base + "/api/v2/" + path)
        assert result.ok, result.status
        return result.json()

    report = get("overview")
    assert report["until_us"] - report["from_us"] == 3600_000_000
    alerts, flows = report["alerts"], report["flows"]
    assert alerts == dict(head=sql("SELECT max(change_id) FROM episodes"), threats=54, ml=2, unreviewed=21, unreviewed_ml=2, confirmed=18, false_positive=17), alerts
    assert flows and len(flows["series"]) == 30 and flows["intervals"] == 171, flows
    assert len(flows["sources"]) == 5 and flows["sources"][0]["ip"] == "10.20.4.18"
    assert sum(i["packets"] for i in flows["protocols"]) == flows["packets"]
    assert sum(i["bytes"] for i in flows["series"]) == flows["bytes"]
    assert get("overview?period=15m")["alerts"]["ml"] == 1
    assert get("overview?period=24h")["alerts"] == alerts
    assert get("episodes?kind=threats")["has_more"]
    assert not get("episodes?q=%25")["items"]
    assert not get("episodes?q=10.20.4.1")["items"]
    assert len(get("episodes?kind=threats&detector=both")["items"]) == 1
    assert len(get("episodes?kind=ml&q=10.20.1.40")["items"]) == 2
    assert not get("episodes?kind=ml&detector=both")["items"]
    empty = get("episodes?kind=ml&status=confirmed")
    assert empty["items"] == [] and int(empty["head"]) == int(sql("SELECT max(change_id) FROM episodes"))
    assert len(get(f"episodes?kind=ml&from_us={detected}&until_us={detected+1}")["items"]) == 1
    assert len(get(f"episodes?kind=ml&until_us={detected}")["items"]) == 1
    for table, field, other in [("flow_batches", "flows", "alerts"), ("episodes", "alerts", "flows")]:
        sql(f"ALTER TABLE {table} RENAME TO offline")
        try:
            partial = get("overview")
            assert partial[field] is None and partial[other] is not None
        finally:
            sql(f"ALTER TABLE offline RENAME TO {table}")
    return {"series_buckets": len(flows["series"]), "alerts": alerts, "intervals": flows["intervals"]}


def nav(page, name):
    page.locator("nav").get_by_role("button", name=name, exact=True).click()


def logout(page):
    page.get_by_role("button", name="Выйти").click()
    expect(page.get_by_label("Логин")).to_be_visible()


def capture(page, name):
    for width in WIDTHS:
        page.set_viewport_size({"width": width, "height": 960})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name, width)
        if width in (390, 1440):
            page.screenshot(path=BUILD / (name + ("-mobile" if width == 390 else "") + ".png"), full_page=True)
    page.evaluate("document.documentElement.style.fontSize = '200%'")
    try:
        for width in (320, 390, 768, 1024):
            page.set_viewport_size({"width": width, "height": 960})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name, width, "200%")
    finally:
        page.evaluate("document.documentElement.style.fontSize = ''")
        page.set_viewport_size({"width": 1440, "height": 960})


def analyst(page, base, password, key, sql):
    expect(page.locator("h1")).to_have_text("Обзор сегмента")
    expect(page.locator("nav")).not_to_contain_text("Пользователи")
    expect(page.locator(".period [aria-pressed=true]")).to_have_text("1 час")
    expect(page.locator(".sources button")).to_have_count(5)
    source = page.locator(".sources button").first
    visible = " ".join(source.inner_text().split())
    expect(source).to_have_accessible_name(visible)
    expect(source).to_have_accessible_description("Доля и число пакетов. Открыть угрозы для этого IP-адреса.")
    capture(page, "overview")
    page.get_by_role("button", name="Включить светлую тему").click()
    page.reload()
    expect(page.locator("html")).to_have_attribute("data-theme", "light")
    page.get_by_role("button", name="Включить тёмную тему").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    page.get_by_role("button", name="Таблица").click()
    samples = page.locator(".samples tbody tr")
    expect(samples).to_have_count(30)
    packets = sum(int("".join(s.split())) for s in samples.locator("td:last-child").all_text_contents())
    assert packets == int("".join(page.locator(".totals strong").inner_text().split()))
    page.get_by_role("button", name="Байты").click()
    expect(page.locator(".totals")).to_contain_text("полезной нагрузки")
    expect(page.locator(".samples thead")).to_contain_text("Байты")
    page.get_by_role("button", name="К графику").click()
    slider = page.get_by_role("slider")
    slider.press("ArrowLeft")
    expect(page.locator(".tooltip")).to_be_visible()
    slider.press("Escape")
    expect(page.locator(".tooltip")).to_have_count(0)
    for period, step in [("15 минут", "30 с"), ("24 часа", "48 мин"), ("1 час", "2 мин")]:
        page.get_by_role("button", name=period, exact=True).click()
        expect(page.locator(".footnote")).to_contain_text(step)
        expect(page.get_by_role("button", name="Байты")).to_have_attribute("aria-pressed", "true")
    source.press("Enter")
    expect(page.get_by_role("main")).to_be_focused()
    search = page.get_by_role("searchbox")
    period = page.get_by_label("Период обнаружения")
    expect(search).to_have_value("10.20.4.18")
    expect(period).to_have_value("1h")
    rows = page.locator(".row")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Правило + ML")
    expect(rows.locator(".severity")).to_contain_text("важность")
    rows.press("Enter")
    expect(page.locator(".detail")).to_be_focused()
    page.keyboard.press("Escape")
    expect(rows).to_be_focused()
    period.select_option("custom")
    page.get_by_label("Обнаружено с (UTC)").fill("2025-01-01T10:00")
    page.get_by_label("До (UTC)").fill("2025-01-01T09:00")
    expect(page.get_by_role("alert")).to_contain_text("Конец периода")
    expect(page.get_by_role("status")).to_have_text("Проверьте даты")
    expect(page.get_by_label("До (UTC)")).to_have_attribute("aria-describedby", "range-error")
    page.get_by_label("До (UTC)").fill("2025-01-01T11:00")
    expect(rows).to_have_count(0)
    period.select_option("1h")
    expect(rows).to_have_count(1)
    # A failed query must not look like a successful search with zero results.
    page.route("**/episodes?*", lambda route: route.fulfill(status=500), times=1)
    search.fill("missing-event")
    expect(page.get_by_role("alert")).to_contain_text("Не удалось загрузить журнал")
    expect(page.get_by_role("status")).to_have_text("Журнал недоступен")
    expect(page.locator(".feed")).to_contain_text("Неполные данные")
    expect(page.locator(".feed")).not_to_contain_text("Нет событий")
    expect(page.locator(".detail")).to_have_count(0)
    page.get_by_role("button", name="Повторить").click()
    expect(page.locator(".feed")).to_contain_text("Нет событий")
    expect(page.get_by_role("status")).to_have_text("Подключено")
    search.fill("10.20.4.18")
    expect(rows).to_have_count(1)
    nav(page, "Обзор")
    page.locator(".jump").filter(has_text="Аномалии ML").locator(".pending").click()
    expect(rows).to_have_count(2)
    status = page.get_by_label("Статус проверки")
    detector = page.get_by_label("Детектор")
    category = page.get_by_label("Тип события")
    expect(status).to_have_value("unreviewed")
    detector.select_option("isolation_forest")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Аномалия без классификации")
    detector.select_option("lightgbm")
    category.select_option("brute_force")
    search.fill("10.20.4.18")
    expect(rows).to_have_count(1)
    rows.click()
    card = page.locator("article")
    expect(card).to_have_attribute("data-episode-id", "ml-login")
    expect(card).to_contain_text("Возможный перебор паролей")
    expect(card.locator(".predictions")).to_contain_text("Без сигнала")
    expect(card.locator(".predictions")).to_contain_text("Сигнал")
    expect(card).to_contain_text("1\u00a0530")
    expect(page.locator(".feed-head")).to_contain_text("По обновлению")
    capture(page, "journal-ml")
    page.set_viewport_size({"width": 390, "height": 844})
    toggle = page.get_by_role("button", name="Фильтры · 4")
    expect(page.locator(".filter-summary")).to_contain_text("Возможный перебор паролей")
    expect(detector).to_be_hidden()
    toggle.click()
    expect(detector).to_be_visible()
    expect(detector).to_have_value("lightgbm")
    toggle.click()
    expect(search).to_have_value("10.20.4.18")
    expect(rows).to_have_count(1)
    page.set_viewport_size({"width": 1440, "height": 960})
    page.get_by_role("button", name="Подтвердить угрозу").click()
    expect(card).to_have_attribute("data-revision", "2")
    expect(card.locator(".tag")).to_have_text("Подтверждено")
    expect(rows).to_have_count(0)
    page.get_by_role("button", name="К списку").click()
    expect(card).to_have_count(0)
    nav(page, "Угрозы")
    expect(search).to_have_value("10.20.4.18")
    nav(page, "Аномалии ML")
    for field, value in [(category, "brute_force"), (detector, "lightgbm"), (status, "unreviewed"),
                         (search, "10.20.4.18"), (period, "1h")]:
        expect(field).to_have_value(value)
    logout(page)
    login(page, base, password, journal=False)
    nav(page, "Аномалии ML")
    status.select_option("confirmed")
    expect(card).to_have_attribute("data-revision", "2")
    page.get_by_text("История решений", exact=True).click()
    expect(card.locator(".entry")).to_contain_text("analyst")
    expect(card.locator(".entry")).to_contain_text("Не проверено → Подтверждено")
    with page.expect_response("**/episodes/stream?after=*"):
        nav(page, "Обзор")
    send_traffic(base, key, "live-overview")
    notice = page.locator(".recent button").first
    expect(notice).to_contain_text("Сканирование портов")
    notice.click()
    expect(rows).to_have_count(1)
    expect(card).to_contain_text("live-overview")

    # A model result can make a previously hidden rule match an empty filter.
    search.fill("original")
    expect(rows).to_have_count(1)
    original_id = card.get_attribute("data-episode-id")
    with page.expect_response("**/episodes/stream?after=*"):
        detector.select_option("both")
    expect(rows).to_have_count(0)
    sql("""UPDATE episodes SET payload=payload||jsonb_build_object('assessments',
           (SELECT payload->'assessments' FROM episodes WHERE payload->>'episode_id'='hybrid'))
           WHERE payload->>'run_id'='original'""")
    expect(rows).to_have_count(1)
    expect(card).to_have_attribute("data-episode-id", original_id)
    expect(card).to_have_attribute("data-revision", "2")
    expect(card).to_contain_text("Правило + ML")
    logout(page)


def concurrent_review(page, base, password, reviewer):
    # Hold the browser's real revision-1 POST until another session has committed its review.
    login(page, base, password, journal=False)
    nav(page, "Аномалии ML")
    page.get_by_label("Статус проверки").select_option("unreviewed")
    page.locator(".row").click()
    card = page.locator("article")
    expect(card).to_have_attribute("data-episode-id", "ml-other")
    url = base + "/api/v2/episodes/ml-other/reviews"
    pending = []
    page.route(url, lambda route: pending.append(route))
    with page.expect_request(url):
        page.get_by_role("button", name="Отметить ложной").click()
    with requests.Session() as other:
        other.trust_env = False
        other.post(base + "/api/v2/session", json=dict(username="reviewer", password=reviewer), timeout=5).raise_for_status()
        assert other.post(url, json=dict(revision=1, status="confirmed"), timeout=5).status_code == 202
    expect(card).to_have_attribute("data-revision", "2")
    with page.expect_response(url) as result:
        pending[0].continue_()
    page.unroute(url)
    assert result.value.status == 409
    expect(card.locator(".review")).to_contain_text("Карточка изменилась")
    expect(card.locator(".tag")).to_have_text("Подтверждено")
    assert len(page.request.get(url).json()) == 1
    logout(page)
    return result.value.status


def admin(page, base, password):
    login(page, base, password, "operator", journal=False)
    nav(page, "Угрозы")
    expect(page.locator(".review")).to_contain_text("Только просмотр")
    expect(page.locator(".review button")).to_have_count(0)
    nav(page, "Пользователи")
    add = page.get_by_role("button", name="Добавить")
    add.press("Enter")
    expect(page.get_by_label("Логин")).to_be_focused()
    page.keyboard.press("Escape")
    expect(add).to_be_focused()
    add.click()
    page.get_by_label("Логин").fill("observer")
    page.get_by_label("Пароль", exact=True).fill(secrets.token_hex(24))
    page.get_by_role("button", name="Создать аккаунт").click()
    user = page.locator(".person").filter(has_text="observer")
    expect(user).to_contain_text("Наблюдатель")
    user.click()
    page.get_by_role("checkbox", name="Аналитик").check()
    page.get_by_role("checkbox", name="Заблокировать вход").check()
    page.get_by_label("Новый пароль").fill(secrets.token_hex(24))
    page.get_by_role("button", name="Сохранить изменения").click()
    expect(user).to_be_focused()
    expect(user).to_contain_text("Аналитик")
    expect(user).to_contain_text("Заблокирован")
    expect(page.locator(".entry").first).to_contain_text("Пароль изменён")
    capture(page, "workspace-users")
    logout(page)


def main():
    key, password, operator = (secrets.token_hex(24) for _ in range(3))
    with database() as (url, sql, _), sync_playwright() as pw:
        bootstrap(url, operator)
        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.set_default_timeout(7000)
        with server(url, key) as base:
            create_analyst(base, operator, password)
            assert page.request.get(base + "/api/v2/overview").status == 401
            detected = seed(base, key, sql)
            login(page, base, password, journal=False)
            report = check_api(page, base, sql, detected)
            analyst(page, base, password, key, sql)
            reviewer = secrets.token_hex(24)
            create_analyst(base, operator, reviewer, username="reviewer")
            report["stale_review_http"] = concurrent_review(page, base, password, reviewer)
            admin(page, base, operator)
            report["reviews"] = int(sql("SELECT count(*) FROM review_audit"))
            report["user_changes"] = int(sql("SELECT count(*) FROM account_audit WHERE username='observer'"))
            assert report["reviews"] == report["user_changes"] == 2
            assert not errors, errors
            report.update(checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                          browser=browser.version, postgres=sql("SHOW server_version"), widths=WIDTHS)
            print(json.dumps(report, indent=2))
        browser.close()


if __name__ == "__main__":
    main()

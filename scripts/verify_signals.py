"""Exercise the real Python weights, analyzer, PostgreSQL, SSE and Chrome on local test summaries."""
import argparse
from collections import Counter
import json
import secrets
import subprocess
from threading import Event

import requests
from playwright.sync_api import expect, sync_playwright

from ml.service.__main__ import start
from ml.service.detector import light_signal, load
from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, create_analyst, database, login, server
from scripts.verify_storage import wait


def send(base, key, run, start, end):
    sample = json.loads((captures.ROOT / "contracts/examples/traffic-v2.json").read_text())
    row, = sample["intervals"]
    tick = 10_000_000 if start else 4_000_000
    row.update(start_us=tick, end_us=tick + 100_000, first_seen_us=tick, last_seen_us=tick)
    row["stats"] = dict.fromkeys(row["stats"], 0) | {"packet_count": 1, "syn_count": 1}
    rows = [dict(row, interval_id=str(i), dst_port=i+1) for i in range(start, end)]
    if not start:
        # Background replies belong to the ML context but are not scan attempts.
        rows.extend(dict(row, interval_id=f"ack-{i}", dst_port=1024+i,
                         start_us=9_000_000, end_us=9_100_000, first_seen_us=9_000_000,
                         last_seen_us=9_000_000, stats=dict(row["stats"], syn_count=0, ack_count=1))
                    for i in range(60))
    response = requests.post(base + "/api/v2/traffic", headers={"X-API-Key": key}, timeout=3,
                             json=dict(sample, run_id=run, batch_id=str(start), intervals=rows))
    response.raise_for_status()
    return response.json()


def check(address, page, gate):
    admin, analyst, key = (secrets.token_hex(24) for _ in range(3))
    with database() as (url, sql, _):
        bootstrap(url, admin)
        with server(url, key, ML_GRPC_ADDR=address, ML_TIMEOUT_MS="2000") as base:
            create_analyst(base, admin, analyst)
            login(page, base, analyst)
            card = page.locator("article")
            send(base, key, "late", 0, 1)
            send(base, key, "late", 1, 22)
            expect(card.locator(".predictions")).to_contain_text("Ожидаем ответ")
            original = card.get_attribute("data-episode-id")
            card.get_by_role("button", name="Отметить ложной").click()
            expect(card.locator(".tag")).to_have_text("Ложная тревога")
            gate.set()
            expect(card.locator(".predictions")).to_contain_text("Сигнал")
            expect(card).to_have_attribute("data-episode-id", original)
            expect(card.locator(".tag")).to_have_text("Ложная тревога")
            assert send(base, key, "late", 1, 22)["duplicate"]
            assert sql("SELECT count(*) FROM episodes") == sql("SELECT count(*) FROM review_audit") == "1"
            assert sql("SELECT count(*) FROM analysis_results") == "2"
            print("Rule first, analyst review retained, duplicate ignored")
            page.locator("nav").get_by_role("button", name="Аномалии ML", exact=True).click()
            send(base, key, "early", 0, 1)
            send(base, key, "early", 1, 18)
            expect(card).to_contain_text("Только ML")
            expect(card).to_contain_text("Сканирование портов")
            earlier = card.get_attribute("data-episode-id")
            card.get_by_text("Выше 99-го процентиля", exact=False).click()
            expect(card).to_contain_text("Порты назначения")
            page.screenshot(path=BUILD / "signals-ml.png", full_page=True)
            send(base, key, "early", 18, 22)
            expect(page.locator(".row")).to_have_count(0)
            page.locator("nav").get_by_role("button", name="Угрозы", exact=True).click()
            expect(page.locator(".row")).to_have_count(2)
            wait(lambda: sql("SELECT count(*) FROM flow_batches") == "5")
            event = json.loads(sql("SELECT payload FROM episodes WHERE payload->>'run_id'='early'"))
            assert event["episode_id"] == earlier and event["rule"] == "port_scan"
            assert event["ml_status"] == "ready" and event["assessments"]["lightgbm"]["triggered"]
            assert sql("SELECT count(*) FROM episodes") == "2"
            print("ML first, scan promoted with same ID, no extra cards")
            print("LightGBM", event["assessments"]["lightgbm"]["score"], "PostgreSQL", sql("SHOW server_version"))

            # Exercise queued ML revisions in this disposable database only.
            sql("ALTER TABLE episodes RENAME TO offline")
            try:
                send(base, key, "offline", 0, 1)
                send(base, key, "offline", 1, 22)

                def recovered_preview():
                    state = page.request.get(base + "/api/v2/status").json()
                    return state["history_failed"] and any(e["run_id"] == "offline" and e["ml_status"] == "ready"
                                                           for e in state["queue"]["alerts"])
                wait(recovered_preview)
            finally:
                sql("ALTER TABLE offline RENAME TO episodes")
            wait(lambda: sql("SELECT count(*) FROM episodes WHERE payload->>'ml_status'='ready'") == "3")
            assert sql("SELECT count(*) FROM episodes") == "3"
            print("Queued rule and scores recovered together")

        gate.clear()
        with server(url, key, crash=True, ML_GRPC_ADDR=address, ML_TIMEOUT_MS="2000") as base:
            send(base, key, "crash", 0, 1)
            send(base, key, "crash", 1, 22)
            status = "SELECT payload->>'ml_status' FROM episodes WHERE payload->>'run_id'='crash'"
            wait(lambda: sql(status) == "pending")
        gate.set()
        with server(url, key):
            wait(lambda: sql(status) == "unavailable")
            assert sql("SELECT count(*) FROM episodes WHERE payload->>'ml_status'='ready'") == "3"
            print("Interrupted ML request closed on restart, completed scores retained")


def replay(address, detector):
    import numpy as np
    from ml.training import evaluate, prepare
    from ml.service.detector import RELEASE

    _, row, revision, _ = next(item for item in prepare.sources() if item[1]["episode"] == "training-fri-scan")
    path = captures.sample(row, revision, fetch=False)
    intervals, x = zip(*((i, v) for i, v in prepare.replay(path) if v is not None))
    x = np.asarray(x)
    forest = -detector.forest.score_samples(x)
    probabilities = detector.boost.predict(x, num_threads=4)
    light = 1 - probabilities[:, 0]
    limits = RELEASE["thresholds"]
    labels = [RELEASE["classes"][j] for j in probabilities.argmax(1)]
    keys = [(i["start_us"], (evaluate.card(i), label)) for i, label in zip(intervals, labels)]
    immediate, pending = np.asarray([light_signal(label, score, limits)
                                     for label, score in zip(labels, light)]).T
    inputs = np.column_stack((np.zeros(len(x)), forest, immediate | pending))
    repeated = evaluate.confirmed(inputs, keys)[:, 2]
    detected = immediate | (pending & (repeated > 0))
    isolation = forest >= limits["isolation_forest"]
    print("Offline keys", len({k for (_, k), hit in zip(keys, isolation | detected) if hit}))
    print("LightGBM by direction", Counter(
        (i["src_ip"], i["dst_ip"], RELEASE["classes"][label])
        for i, label, hit in zip(intervals, probabilities.argmax(1), detected) if hit
    ))
    key, token = secrets.token_hex(24), secrets.token_hex(24)
    with database() as (url, sql, _), server(url, key, ML_GRPC_ADDR=address, METRICS_TOKEN=token) as base:
        subprocess.run([BUILD / "ml-nids-agent", "-sensor-id", "dev", "-run-id", "replay",
                        "-pcap", path, "-speed", "1", "-post"], check=True, timeout=45,
                       env={"BACKEND_API_KEY": key, "BACKEND_URL": base + "/api/v2/traffic"})

        def metrics():
            body = requests.get(base + "/metrics", headers={"Authorization": "Bearer " + token}, timeout=3).text
            return dict(line.split() for line in body.splitlines() if line.startswith("ml_nids_") and "{" not in line)

        wait(lambda: metrics()["ml_nids_ml_scored_intervals_total"] == str(len(x)))
        wait(lambda: metrics()["ml_nids_spool_records"] == "0")
        stats = metrics()
        assert int(stats["ml_nids_ml_lightgbm_signals_total"]) == detected.sum()
        assert int(stats["ml_nids_ml_isolation_signals_total"]) == isolation.sum()
        print("Inputs, IF, LightGBM", len(x), isolation.sum(), detected.sum())
        print(sql("""SELECT payload->>'rule',payload->>'ml_status',
                  payload#>>'{assessments,lightgbm,predicted_class}',count(*)
                  FROM episodes GROUP BY 1,2,3 ORDER BY 1,2,3"""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="store_true", help="Also compare the local training-fri-scan capture")
    args = parser.parse_args()
    detector = load(BUILD / "models-slow.zip")
    gate = Event()

    class Delayed:
        def PredictBatch(self, request, context):
            gate.wait(timeout=4)
            return detector.PredictBatch(request, context)

    service, port = start(Delayed(), "127.0.0.1:0")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome")
            print("Chrome", browser.version)
            check(f"127.0.0.1:{port}", browser.new_page(viewport={"width": 1440, "height": 940}), gate)
            browser.close()
        if args.replay:
            replay(f"127.0.0.1:{port}", detector)
    finally:
        gate.set()
        service.stop(0).wait()


if __name__ == "__main__":
    main()

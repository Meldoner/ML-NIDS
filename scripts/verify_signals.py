"""Exercise the real Python weights, analyzer, PostgreSQL, SSE and Chrome on local test summaries."""
import argparse
from collections import Counter
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
from threading import Event
import time

import grpc
import requests
from playwright.sync_api import expect, sync_playwright

from ml.service.__main__ import start
from ml.service.detector import light_signal, load
from nids.v1 import predict_pb2 as pb
from scripts import captures
from scripts.verify_dashboard import BUILD, bootstrap, create_analyst, database, login, server
from scripts.verify_storage import connections, wait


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


def check_idle_recovery(address):
    """A rule fills one disk block while PostgreSQL is down. Its scores must follow unaided."""
    key, token = secrets.token_hex(24), secrets.token_hex(24)
    with database(memory=True) as (url, sql, container), server(
        url, key, ML_GRPC_ADDR=address, METRICS_TOKEN=token, SPOOL_MAX_BYTES="4096", ML_RECOVERY_MAX_BYTES="0"
    ) as base:
        def metrics():
            response = requests.get(base + "/metrics", headers={"Authorization": "Bearer " + token}, timeout=3)
            response.raise_for_status()
            return {k.removeprefix("ml_nids_"): float(v) for k, v in
                    (line.split() for line in response.text.splitlines()
                     if line.startswith("ml_nids_") and "{" not in line)}

        connections(container, False)
        try:
            send(base, key, "idle", 0, 1)
            original = send(base, key, "idle", 1, 22)
            wait(lambda: metrics()["unconfirmed_alerts"] == 1)
            blocked = metrics()
            assert blocked["spool_records"] == blocked["spool_blocked"] == 1
            assert blocked["ml_scored_intervals_total"] == 21
        finally:
            connections(container, True)

        # No more agent requests until the complete card has reached PostgreSQL.
        wait(lambda: sql("SELECT count(*) FROM analysis_results") == "2")
        wait(lambda: metrics()["spool_records"] == 0)
        restored = metrics()
        assert restored["unconfirmed_alerts"] == restored["spool_blocked"] == 0
        assert restored["batches_total"] == 2 and restored["duplicates_total"] == 0

        def snapshot():
            assert sql("SELECT count(*) FROM episodes") == "1"
            card = json.loads(sql("SELECT payload FROM episodes"))
            assert card["ml_status"] == "ready" and card["revision"] == 2
            assert set(card["assessments"]) == {"lightgbm", "isolation_forest"}
            results = sql("SELECT result_id FROM analysis_results ORDER BY result_id").splitlines()
            assert results == sorted(m["id"] for m in card["assessments"].values())
            return card, results

        ready = snapshot()
        time.sleep(1.2)  # another retry interval must not produce an extra revision
        assert snapshot() == ready
        again = send(base, key, "idle", 1, 22)
        assert again["duplicate"] and again["received_at_us"] == original["received_at_us"]
        assert snapshot() == ready
        final = metrics()
        assert final["ml_scored_intervals_total"] == 21 and final["duplicates_total"] == 1
        assert final["write_failures_total"] == restored["write_failures_total"]
        assert final["spool_records"] == final["unconfirmed_alerts"] == 0
        print("Idle recovery after full spool: 1 card, revision 2, 2 scores, unchanged on retry")


def check_crash_recovery(address, page, gate):
    """Crash after prediction with the main queue full, then replay after SQL commit."""
    admin, analyst, key = (secrets.token_hex(24) for _ in range(3))
    with database(memory=True) as (url, sql, _), tempfile.TemporaryDirectory() as volume:
        bootstrap(url, admin)
        config = dict(SPOOL_DIR=volume, SPOOL_MAX_BYTES="4096")

        def files():
            return sorted(Path(volume).glob("*.json"))

        def history():
            cards = sql("SELECT payload FROM episodes ORDER BY payload->>'episode_id'")
            scores = sql("SELECT result_id FROM analysis_results ORDER BY result_id")
            return [json.loads(row) for row in cards.splitlines()], scores.splitlines()

        with server(url, key, crash=True, ML_GRPC_ADDR=address, ML_TIMEOUT_MS="2000", **config) as base:
            create_analyst(base, admin, analyst)
            login(page, base, analyst)
            sql("ALTER TABLE episodes RENAME TO offline")
            # Admit both jobs before the first answer fills the reserve.
            gate.clear()
            try:
                for run, end in (("rule", 22), ("only", 18)):
                    send(base, key, run, 0, 1)
                    send(base, key, run, 1, end)
            finally:
                gate.set()
            expect(page.locator(".monitor")).to_contain_text("Оценки ML сохранены в резерве")
            wait(lambda: len(files()) == 3)
            state = page.request.get(base + "/api/v2/status").json()
            q = state["queue"]
            assert q["bytes"] == 4096 and q["ml_reserve_bytes"] == 8192
            assert q["records"] == 3 and not state["unconfirmed_alerts"]
            assert len(q["alerts"]) == 2 and all(e["ml_status"] == "ready" for e in q["alerts"])
            expected = {e["episode_id"]: e["assessments"] for e in q["alerts"]}
            rule = next(e["episode_id"] for e in q["alerts"] if e["run_id"] == "rule")
        # SIGKILL. Recover from the same directory without a model client or new traffic.
        original = {f: f.read_bytes() for f in files()}
        sql("ALTER TABLE offline RENAME TO episodes")
        with server(url, key, ML_RECOVERY_MAX_BYTES="0", **config) as base:
            wait(lambda: not files())
            cards, scores = history()
            assert len(cards) == 2 and {e["run_id"]: e["revision"] for e in cards} == {"rule": 2, "only": 1}
            assert all(e["ml_status"] == "ready" and e["assessments"] == expected[e["episode_id"]] for e in cards)
            assert len(set(scores)) == 4 and scores == sorted(m["id"] for pair in expected.values() for m in pair.values())
            login_response = page.request.post(base + "/api/v2/session", data=dict(username="analyst", password=analyst))
            assert login_response.status == 204
            review = page.request.post(base + f"/api/v2/episodes/{rule}/reviews", data={"revision": 2, "status": "confirmed"})
            assert review.status == 202
            wait(lambda: not files())
            reviewed = history()
            assert any(e["episode_id"] == rule and e["review_status"] == "confirmed" and e["revision"] == 3
                       for e in reviewed[0])

        # Commit succeeded but the files survived. Replaying all detector versions
        # must preserve the newer human decision and every result ID.
        for path, data in original.items():
            path.write_bytes(data)
        with server(url, key, **config):
            wait(lambda: not files())
            assert history() == reviewed
            assert sql("SELECT count(*) FROM review_audit") == "1"
        print("SIGKILL and replay: rule and ML-only card, four scores, one review, no new traffic")


def check_targets(address, page):
    """Only submit precomputed summaries to the temporary local analyzer."""
    admin, analyst, key = (secrets.token_hex(24) for _ in range(3))
    sample = json.loads((captures.ROOT / "contracts/examples/traffic-v2.json").read_text())
    row, = sample["intervals"]

    def udp(at, source, packets):
        return dict(row, protocol="UDP", src_ip=f"192.0.2.{source}", start_us=at, end_us=at+100_000,
                    first_seen_us=at, last_seen_us=at, stats=dict.fromkeys(row["stats"], 0) | {"packet_count": packets})

    def submit(batch, intervals):
        body = dict(sample, batch_id=batch, intervals=[dict(i, interval_id=f"{batch}-{n}")
                                                       for n, i in enumerate(intervals)])
        requests.post(base + "/api/v2/traffic", json=body, headers={"X-API-Key": key}, timeout=3).raise_for_status()

    with database() as (url, sql, _):
        bootstrap(url, admin)
        with server(url, key, ML_GRPC_ADDR=address, ML_TIMEOUT_MS="2000") as base:
            create_analyst(base, admin, analyst)
            login(page, base, analyst)
            card = page.locator("article")
            submit("single", [udp(0, 1, 1), udp(10_000_000, 1, 201)])
            expect(card.locator("h2")).to_have_text("UDP-флуд")
            original = card.get_attribute("data-episode-id")
            wait(lambda: sql("SELECT count(*) FROM episodes WHERE payload->>'ml_status'='ready'") == "1")
            card.get_by_role("button", name="Отметить ложной").click()
            expect(card.locator(".tag")).to_have_text("Ложная тревога")
            # The first second has expired, but this is still the same five-second card.
            submit("group", [udp(12_000_000, src, 200) for src in (2, 3, 4)] + [udp(12_000_000, 1, 1)])
            expect(card.locator("h2")).to_have_text("Распределённый UDP-флуд")
            expect(card).to_contain_text("601")
            expect(card).to_have_attribute("data-episode-id", original)
            expect(card.locator(".tag")).to_have_text("Ложная тревога")
            event = json.loads(sql("SELECT payload FROM episodes WHERE payload->>'rule'='distributed_udp_flood'"))
            assert event["evidence"]["source_count"] == 4 and len(event["assessments"]) == 2
            submit("slow", [dict(row, src_port=port, start_us=at, end_us=at+100_000, first_seen_us=at,
                                 last_seen_us=at+50_000, stats=dict(row["stats"], payload_bytes=36,
                                 payload_min=12, payload_max=12, payload_mean=12))
                            for at in (20_000_000, 30_000_000) for port in range(51000, 51016)])
            page.locator(".row").filter(has_text="Медленные TCP-соединения").click()
            expect(card).to_contain_text("Возможен Slowloris")
            expect(card).to_contain_text("16 соединений")

            def opening(port, at, reply=False, reset=False):
                stats = dict.fromkeys(row["stats"], 0)
                flow = dict(row, src_port=port, start_us=at, end_us=at+100_000,
                            first_seen_us=at, last_seen_us=at, stats=stats)
                if reply:
                    flow.update(src_ip=row["dst_ip"], dst_ip=row["src_ip"], src_port=row["dst_port"], dst_port=port)
                    stats.update(packet_count=1, syn_ack_count=int(not reset), rst_count=int(reset), ack_count=1)
                else:
                    stats.update(packet_count=4, syn_count=1, ack_count=3, psh_count=2, payload_bytes=192,
                                 payload_max=96, payload_mean=48, payload_std=48)
                return flow

            ports = range(52000, 52016)
            submit("delayed", [opening(p, 70_000_000) for p in ports] +
                   [opening(p, 70_100_000, reply=True) for p in ports] +
                   [opening(p, 80_000_000, reply=True, reset=True) for p in ports] +
                   [opening(52016, 81_000_000)])
            rows = page.locator(".row").filter(has_text="Медленные TCP-соединения")
            expect(rows).to_have_count(2)
            rows.first.click()
            expect(card).to_contain_text("сервис сбросил 16 соединений")
            expect(card).to_contain_text("256 байт")
            print("Target evidence rendered, reviewed UDP card retained its ID and both assessments")

            # One HTTP batch, two RPCs. The successful tail must not hide the failed first 500.
            send(base, key, "split", 0, 1)
            send(base, key, "split", 1, 502)
            notice = page.get_by_text("В последней порции есть сводки без оценок ML", exact=False)
            expect(notice).to_be_visible()
            assert page.request.get(base + "/api/v2/status").json()["ml_status"] == "unavailable"
            send(base, key, "partial", 0, 1)
            send(base, key, "partial", 1, 502)
            partial = page.get_by_text("доступна только одна модель", exact=False)
            expect(partial).to_be_visible()
            expect(notice).to_have_count(0)
            assert page.request.get(base + "/api/v2/status").json()["ml_status"] == "partial"
            send(base, key, "partial", 502, 503)
            expect(partial).to_have_count(0)
            assert page.request.get(base + "/api/v2/status").json()["ml_status"] == "ready"
            print("Split batch failure and single-model warning visible, complete batch cleared the warning")


def replay(address, detector):
    import numpy as np
    from ml.training import acceptance, evaluate, prepare
    from ml.service.detector import RELEASE, forest_signal

    _, row, revision, _ = next(item for item in prepare.sources() if item[1]["episode"] == "training-fri-scan")
    path = captures.sample(row, revision, fetch=False)
    intervals, x = zip(*((i, v) for _, i, _, v in acceptance.replay(path, {}, confirmation=True) if v is not None))
    x = np.asarray(x)
    forest = -detector.forest.score_samples(x)
    probabilities = detector.boost.predict(x, num_threads=4)
    light = 1 - probabilities[:, 0]
    limits = RELEASE["thresholds"]
    labels = [RELEASE["classes"][j] for j in probabilities.argmax(1)]
    keys = [(i["start_us"], (evaluate.card(i), label)) for i, label in zip(intervals, labels)]
    immediate, pending = np.asarray([light_signal(label, score, limits)
                                     for label, score in zip(labels, light)]).T
    pending &= np.asarray([not (label == "dos" and i.get("prior_syns_answered"))
                           for i, label in zip(intervals, labels)])
    inputs = np.column_stack((np.zeros(len(x)), forest, immediate | pending))
    repeated = evaluate.confirmed(inputs, keys)[:, 2]
    detected = immediate | (pending & (repeated > 0))
    isolation = np.asarray([forest_signal(row, score, limits) for row, score in zip(x, forest)])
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
    detector = load(BUILD / "models-early.zip")
    gate = Event()

    class Delayed:
        def PredictBatch(self, request, context):
            gate.wait(timeout=4)
            if request.run_id == "split" and len(request.intervals) == 500:
                context.abort(grpc.StatusCode.UNAVAILABLE, "simulated first RPC failure")
            reply = detector.PredictBatch(request, context)
            if request.run_id == "partial" and len(request.intervals) == 500:
                model = reply.results[0].isolation_forest
                model.Clear()
                model.status = pb.MODEL_STATUS_UNAVAILABLE
            return reply

    service, port = start(Delayed(), "127.0.0.1:0")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome")
            print("Chrome", browser.version)
            check(f"127.0.0.1:{port}", browser.new_page(viewport={"width": 1440, "height": 940}), gate)
            gate.set()
            check_targets(f"127.0.0.1:{port}", browser.new_page(viewport={"width": 1440, "height": 940}))
            check_crash_recovery(f"127.0.0.1:{port}", browser.new_page(), gate)
            browser.close()
        check_idle_recovery(f"127.0.0.1:{port}")
        if args.replay:
            replay(f"127.0.0.1:{port}", detector)
    finally:
        gate.set()
        service.stop(0).wait()


if __name__ == "__main__":
    main()

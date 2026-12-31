"""Small offline PCAPs exercise all four independent checks and the model archive."""
import csv
import json
import shutil
from zipfile import ZipFile

import pytest

np = pytest.importorskip("numpy")
duckdb = pytest.importorskip("duckdb")
zstandard = pytest.importorskip("zstandard")
lgb = pytest.importorskip("lightgbm")

from ml import features
from ml.training import download, external, prepare, train


def capture(path, times, src="192.0.2.1", dst="192.0.2.2", port=8883):
    from scapy.all import Ether, IP, TCP, wrpcap

    packets = []
    for t in times:
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(dport=port)
        p.time = t
        packets.append(p)
    wrpcap(str(path), packets)
    return path


def test_training_and_external_sources(tmp_path, monkeypatch):
    x = np.random.default_rng(42).random((200, 26))
    y = np.arange(200) % len(train.CLASSES)
    monkeypatch.setattr(prepare, "prepare", lambda fetch: None)
    monkeypatch.setattr(train, "read_training", lambda path: (x, y, {"classes": {}, "sha256": {}}))
    sample = capture(tmp_path / "run1256.pcap", [1, 8, 9, 10])
    source = {"CICIDS2018": {"archive": capture(tmp_path / "ssh.pcap",
              [1518631312, 1518631321, 1518631620], "13.58.98.64", "172.31.69.25", 22)}}
    csv_file = tmp_path / "captures.csv"
    key = "data/pcaps/low_background/benign/run1256.pcap"
    csv_file.write_text("run_id,traffic_condition,capture_kind,benchmark_label,public_class_name,pcap_path,file_size_bytes\n"
                        f"run1256,low_background,benign,No attack detected,Benign,{key},{sample.stat().st_size}\n")
    source["agentic-pcap"] = {"metadata/captures.csv": csv_file, key: sample}
    iot = source["CIC-IoT-2023"] = {}
    table = tmp_path / "iot.csv"
    table.write_text("Header_Length,Protocol Type,IAT\n55,6,0.2\n")
    for label in ("Recon-PingSweep", "DictionaryBruteForce"):
        iot[f"PCAP/{label}/{label}.pcap"] = sample
        iot[f"CSV/CSV/{label}/{label}.pcap.csv"] = table
    mqtt = source["gazi-mqtt-2026"] = {}
    raw = mqtt["captures/gynuro-train-tls.pcap.zst"] = tmp_path / "tls.zst"
    raw.write_bytes(zstandard.ZstdCompressor().compress(sample.read_bytes()))
    run = mqtt["runs/gynuro-train/run.json"] = tmp_path / "run.json"
    run.write_text(json.dumps(dict(start_us=0, broker=dict(ip="192.0.2.2", port=8883))))
    messages = mqtt["data/messages/gynuro/train.parquet"] = tmp_path / "messages.parquet"
    events = mqtt["data/events/gynuro/train.parquet"] = tmp_path / "events.parquet"
    duckdb.sql("""select * from (values (1,'password-guess','attack'), (2,'publish-flood','attack'))
                  t(event,type,class)""").write_parquet(str(events))
    duckdb.sql("""select *, '192.0.2.1' as src, '192.0.2.2' as dst, true as attack, 'up' as dir
                  from (values (2,8,1,'password-guess'),(3,9,2,'publish-flood'),(1,1,NULL,'password-guess'))
                  t(frame,time,event,attack_type)""").write_parquet(str(messages))
    monkeypatch.setattr(download, "inputs", lambda name, *args: source[name])

    # The binaries stay in the real build directory, while all output is isolated.
    binaries = prepare.BUILD
    for cmd in binaries.glob("ml-nids-*"):
        if cmd.name.removesuffix(".exe") in ("ml-nids-agent", "ml-nids-analyzer"):
            shutil.copy(cmd, tmp_path)
    monkeypatch.setattr(prepare, "BUILD", tmp_path)
    train.run()
    with ZipFile(tmp_path / "models.zip") as archive:
        assert set(archive.namelist()) == {"lightgbm.txt", "isolation-forest.joblib", "manifest.json"}
        report = json.loads(archive.read("manifest.json"))
    assert report["thresholds"] is None
    assert report["features"] == features.schema()
    assert "feature_contri" not in report["lightgbm"]
    results = report["external_checks"]
    assert results["gazi-mqtt-2026"]["matched_frames"] == 2
    assert results["gazi-mqtt-2026"]["missing_event"] == 1
    assert results["CICIDS2018"]["groups"]["SSH-BruteForce"]["rows"] == 1
    assert results["CIC-IoT-2023"]["level"] == "scenario_directory"
    assert results["agentic-pcap"]["captures"]["run1256"]["label"] == "Benign"
    # Window/packet misalignment and a bogus benign label must be reported independently.
    run.write_text(run.read_text().replace('"start_us": 0', '"start_us": 100'))
    csv_file.write_text(csv_file.read_text().replace("Benign", "Unknown"))
    monkeypatch.setattr(external, "summarize", lambda *args: {"groups": {"stub": {}}})
    with pytest.raises(ValueError, match="agentic-pcap, gazi-mqtt-2026"):
        external.audit((None, None), train.CLASSES, False)


def test_refuse_changed_training_csv(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "SOURCES", tmp_path / "training-sources.json")
    with (tmp_path / "features.csv").open("w", newline="") as f:
        csv.writer(f).writerow(features.NAMES)
    report = dict(split="dev", feature_version=features.VERSION, fields=features.schema(),
                  classes=train.CLASSES, sha256={"features.csv": "0"*64})
    for name in ("training.json", "report.json"):
        (tmp_path / name).write_text(json.dumps(report))
    with pytest.raises(ValueError, match="checksum"):
        train.read_training(tmp_path)


def test_expanded_resume_and_cse_selection(tmp_path, monkeypatch):
    from ml.training import expanded

    row = expanded.plan()["training"]["CICIDS2018"]["episodes"][0]
    start, end = expanded.bounds(row)
    times = [start / 1e6 - 8, *(start / 1e6 + k for k in range(50)), end / 1e6]
    sample = capture(tmp_path / "cse.pcap", times, row["sources"][0], row["targets"][0], 80)
    paths = {row["pcap"]: sample}
    monkeypatch.setattr(expanded, "LIMIT", 7)
    a, r = expanded.checkpoint(tmp_path, "CICIDS2018", paths, row)
    assert a.shape == (7, 26) and r["counts"]["selected"] == 49
    assert r["agent"]["frames"] == len(times) - 1
    assert expanded.collect("CICIDS2018", paths, dict(row, dst_port=22), tmp_path)[0].size == 0
    monkeypatch.setattr(expanded, "collect", lambda *args: pytest.fail("unnecessary replay"))
    b, report = expanded.checkpoint(tmp_path, "CICIDS2018", paths, row)
    np.testing.assert_array_equal(a, b)
    assert r == report
    np.savez(tmp_path / (row["id"] + ".npz"), x=a + 1, report=json.dumps(report))
    with pytest.raises(ValueError, match="invalid checkpoint"):
        expanded.checkpoint(tmp_path, "CICIDS2018", paths, row)


def test_parallel_episodes_keep_order_vectors_and_checkpoints(tmp_path):
    from ml.training import expanded

    name = "CICIDS2018"
    rows = expanded.plan()["training"][name]["episodes"][:2]
    jobs = []
    for row, seconds in zip(rows, (80, 10), strict=True):
        start = expanded.bounds(row)[0] // 1_000_000
        path = capture(tmp_path / (row["id"] + ".pcap"), range(start - 8, start + seconds),
                       row["sources"][0], row["targets"][0], 80)
        jobs.append((name, {row["pcap"]: path}, row))

    def run(folder, workers):
        folder.mkdir(exist_ok=True)
        tasks = ((folder, *job) for job in jobs)
        return list(expanded.samples(tasks, workers))

    serial = run(tmp_path / "serial", 1)
    parallel = run(tmp_path / "parallel", 2)
    # Reading the parallel checkpoints with one worker must not require another replay.
    for _, paths, row in jobs:
        paths[row["pcap"]].unlink()
    resumed = run(tmp_path / "parallel", 1)
    for output in (parallel, resumed):
        assert [key for _, key, _, _ in output] == [r["id"] for r in rows]
        for (_, _, x, stats), (_, _, expected, reference) in zip(output, serial, strict=True):
            assert len(x) and stats == reference
            np.testing.assert_array_equal(x, expected)


def test_expanded_blocks_holdout_and_warmup_overlap(tmp_path, monkeypatch):
    from ml.training import expanded

    spec = json.loads(expanded.MANIFEST.read_text())
    ssh = spec["training"]["cic-ids-2017"]["episodes"][1]
    ssh["start"] = "2017-07-04T13:00:15Z"  # History would include the end of validation FTP.
    path = tmp_path / "expanded.json"
    path.write_text(json.dumps(spec))
    monkeypatch.setattr(expanded, "MANIFEST", path)
    with pytest.raises(ValueError, match="reserved episode: tue-ftp"):
        expanded.plan()


def test_mqtt_labels_and_mixed_windows(tmp_path):
    from ml.training import expanded

    # One labelled frame for each event, followed by two in the same 100 ms flow window.
    sample = capture(tmp_path / "events.pcap", [1, 8, 9, 10, 10.02, 11])
    paths = {k: tmp_path / k for k in (
        "runs/general-train/run.json", "captures/general-train-tls.pcap.zst",
        "data/messages/general/train.parquet", "data/events/general/train.parquet")}
    for path in paths.values():
        path.parent.mkdir(parents=True, exist_ok=True)
    paths["runs/general-train/run.json"].write_text(json.dumps(
        dict(start_us=0, broker=dict(ip="192.0.2.2", port=8883))))
    paths["captures/general-train-tls.pcap.zst"].write_bytes(zstandard.ZstdCompressor().compress(sample.read_bytes()))
    duckdb.sql("""select * from (values (1,'password-guess','attack'), (2,'publish-flood','attack'))
                  t(event,type,class)""").write_parquet(str(paths["data/events/general/train.parquet"]))
    duckdb.sql("""select *, '192.0.2.1' as src, '192.0.2.2' as dst, true as attack, 'up' as dir
                  from (values (2,8.0,1,'password-guess'),(3,9.0,2,'publish-flood'),
                  (4,10.0,1,'password-guess'),(5,10.02,2,'publish-flood'))
                  t(frame,time,event,attack_type)""").write_parquet(str(paths["data/messages/general/train.parquet"]))
    groups = expanded.plan()["training"][expanded.MQTT]["episodes"]
    assert {(r["network"], r["label"]) for r in groups} == {
        (network, label) for network in ("general", "thoracic") for label in ("brute_force", "dos")}
    expected = {i["start_us"]: v for i, v in prepare.replay(sample, audit={}) if v is not None}
    for row in (r for r in groups if r["network"] == "general"):
        x, report = expanded.checkpoint(tmp_path, expanded.MQTT, paths, row)
        assert report["network"] == "general" and report["event"] == expanded.MQTT_EVENTS[row["label"]]
        assert report["conflicting_windows"] == 1 and report["counts"]["selected"] == 1
        assert sum(report["counts"].values()) == report["agent"]["intervals"]
        when = 8_000_000 if row["label"] == "brute_force" else 9_000_000
        np.testing.assert_array_equal(x, [expected[when]])
        with pytest.raises(ValueError, match="invalid MQTT checkpoint"):
            expanded.checkpoint(tmp_path, expanded.MQTT, {}, dict(row, network="thoracic"))
        if row["label"] == "brute_force":
            # The original Windows checkpoints only recorded the source and class.
            del report["network"], report["event"]
            np.savez(tmp_path / (row["id"] + ".npz"), x=x, report=json.dumps(report))
            np.testing.assert_array_equal(expanded.checkpoint(tmp_path, expanded.MQTT, {}, row)[0], x)
    with pytest.raises(ValueError, match="invalid MQTT"):
        expanded.collect(expanded.MQTT, paths, dict(groups[0], network="gynuro"), tmp_path)


def test_expanded_training_and_archive(tmp_path, monkeypatch):
    from ml.training import expanded

    spec = expanded.plan()
    rng = np.random.default_rng(42)
    monkeypatch.setattr(prepare, "BUILD", tmp_path)
    monkeypatch.setattr(download, "inputs", lambda *args: {})

    def collect(name, paths, row, tmp):
        report = dict(source=name, label=row["label"], rows=500, counts=dict(selected=500))
        if name == expanded.MQTT:
            report.update(network=row["network"], event=expanded.MQTT_EVENTS[row["label"]])
        return rng.random((500, 26)), report

    monkeypatch.setattr(expanded, "collect", collect)
    monkeypatch.setattr(external, "audit", lambda models, classes, fetch, extra: dict(extra=list(extra)))
    (tmp_path / "models.zip").write_bytes(b"pilot")
    (tmp_path / "models-86gb.zip").write_bytes(b"original")
    train.run(expanded=True)
    assert (tmp_path / "models.zip").read_bytes() == b"pilot"
    assert (tmp_path / "models-86gb.zip").read_bytes() == b"original"
    with ZipFile(tmp_path / "models-86gb-mqtt.zip") as archive:
        manifest = json.loads(archive.read("manifest.json"))
        model = lgb.Booster(model_str=archive.read("lightgbm.txt").decode())
    assert model.feature_name() == features.NAMES
    mask = manifest["lightgbm"]["feature_contri"]
    assert mask == [int(n not in {"service_short_tcp_per_sec", "target_packets"}) for n in features.NAMES]
    splits = model.feature_importance()
    assert splits.sum() > 0 and not splits[np.array(mask) == 0].any()
    assert manifest["external_checks"]["extra"] == list(spec["extra_agentic_checks"])
    training = manifest["training"]
    assert training["rows"] == sum(training["classes"].values()) == 13_000
    assert set(training["classes"]) == set(train.CLASSES)
    assert len(training["episodes"]) == 26
    assert training["mqtt_events"] == {"brute_force": "password-guess", "dos": "publish-flood"}
    monkeypatch.setattr(download, "inputs", lambda *args: pytest.fail("unnecessary download"))
    assert expanded.training(spec, train.CLASSES, False)[2]["sha256"] == training["sha256"]
    assert manifest["thresholds"] is None

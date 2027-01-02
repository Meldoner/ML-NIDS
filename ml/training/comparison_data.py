"""Export complete records once for the offline 0.16.6 Windows comparison."""
import argparse
from collections import Counter
import io
from itertools import batched
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

import numpy as np

from ml import features
from ml.service import detector
from ml.training import acceptance, cross_network as network, slow, train, transfer

ROOT = acceptance.BUILD / "compare/data"
RESERVE = 14 * 2**30
# One source per file. Select by scenario before computing any new classifier scores.
CALIBRATION = ("BF1_DDoS_AD_3.pcap", "BF1_DoS_AD_30.pcap", "Delay_DDoS_AD_30.pcap",
               "Delay_DoS_AD_30.pcap", "Sub_DDoS_AD_3.pcap", "WILL_DoS_AD_30.pcap",
               "run1252.pcap", "NormalData35.pcap", "Sound_Sensor.pcap", "facebook_audio1a.pcap")


def selection():
    seen = set()
    for split, manifest, selected in (
        ("calibration", network.SLOW, CALIBRATION),
        ("calibration", network.MANIFEST, ("scan1254.pcap",)),
        ("test", network.MANIFEST, ("scan1251.pcap",)),
        ("test", network.CALIBRATION, ("Password attacks.pcap",)),
        ("test", network.SLOW, ("phValue.pcap", "vpn_hangouts_audio1.pcap")),
        ("test", network.TARGETS, ("vpn_ftps_B.pcap",)),
        ("test", network.HOLDOUT, None),
    ):
        sources = network.sources(manifest)
        for name in selected or sources:
            row = sources[name]
            if (name in slow.SOURCES or name in slow.EXTRA or name in transfer.EXTRA
                    or name in seen or row["sha256"] in seen):
                raise ValueError(f"{name}: reused comparison capture")
            seen.update((name, row["sha256"]))
            yield split, manifest, name, row


def encode(replay, select, forest):
    # Keep every context row for Go confirmation, also outside the labelled direction.
    # Compact identifiers preserve equality within a capture, never enter x.
    addresses, rules, protocols = {}, {}, {}
    batches = {}
    counts, eligible = Counter(), Counter()
    vectors, context, isolation = [], [], []
    for chunk in batched(replay, 16384):
        rows, values = [], []
        for batch, interval, hits, x in chunk:
            key = select(interval)
            counts[key or "outside"] += 1
            if x is None and not hits:
                continue
            if x is not None:
                eligible[key or "outside"] += 1
                values.append(x)
            first = interval["first_seen_us"]
            rows.append((interval["start_us"], first - interval["start_us"],
                         batches.setdefault(batch, len(batches)),
                         addresses.setdefault(interval["src_ip"], len(addresses)),
                         addresses.setdefault(interval["dst_ip"], len(addresses)),
                         protocols.setdefault(interval["protocol"], len(protocols)),
                         interval.get("dst_port", -1), rules.setdefault(tuple(hits), len(rules)),
                         x is not None, bool(key), interval.get("prior_syns_answered", False)))
        if not rows:
            continue
        context.append(np.asarray(rows, dtype=np.int64))
        if values:
            matrix = np.asarray(values, dtype=np.float64)
            scores = detector.predict(forest, detector.FOREST, matrix)
            if scores is None:
                raise ValueError("fixed Isolation Forest unavailable")
            isolation.append(np.array([s if detector.forest_signal(x, s, detector.RELEASE["thresholds"]) else 0.
                                       for x, s in zip(matrix, scores, strict=True)]))
            vectors.append(matrix)
    if not vectors:
        raise ValueError("empty ML input")
    return (np.concatenate(vectors), np.concatenate(context), np.concatenate(isolation),
            dict(rules=list(rules), protocols=list(protocols), labelled_counts=counts, eligible=eligible))


def generate(split, manifest, name, row, forest, fetch):
    free = shutil.disk_usage(ROOT).free
    print(split, name, "free bytes", free, flush=True)
    copies = (not (network.CACHE / name).exists()) + 2 * bool(row.get("raw_ip"))
    if free < RESERVE + copies * row["bytes"] + 32 * 2**20:
        raise OSError("insufficient free space for capture and reserve")
    with TemporaryDirectory(dir=ROOT) as folder:
        path, select, events, slots, audit = network.record(
            name, Path(folder), fetch, manifest, transient=True, reserve=RESERVE)
        agent = {}
        x, context, isolation, info = encode(acceptance.replay(path, agent, confirmation=True), select, forest)
    if not info["eligible"].get(name if events else "background") or (not events and not slots):
        raise ValueError(f"{name}: no labelled inputs")
    info.update(split=split, name=name, source_sha256=audit["sha256"], label=row["label"],
                events=events, background_utc_5s=sorted(slots), agent=agent, schema=features.schema(),
                isolation_sha256=detector.RELEASE["sha256"][detector.FOREST],
                thresholds=detector.RELEASE["thresholds"])
    # Transpose before compression. Float64 and timestamps are lossless.
    data = io.BytesIO()
    np.savez_compressed(data, x=x.T.copy(), context=context.T.copy(), isolation=isolation,
                        info=json.dumps(info, sort_keys=True))
    if shutil.disk_usage(ROOT).free < RESERVE + data.tell() + 16 * 2**20:
        raise OSError("insufficient free space for evaluation data and reserve")
    with TemporaryDirectory(dir=ROOT) as folder:
        dest = Path(folder) / (name + ".npz")
        dest.write_bytes(data.getbuffer())
        dest.replace(ROOT / dest.name)
    print(name, len(x), "inputs", len(slots)*5, "s", data.tell(), "bytes", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--resume", action="store_true", help="reuse previously exported comparison records")
    args = parser.parse_args()
    ROOT.mkdir(parents=True, exist_ok=True)
    expected = {r["name"]: r for r in json.loads(Path(__file__).with_name("comparison.json").read_text())}
    forest = detector.load(slow.EARLY_WEIGHTS).forest
    for split, manifest, name, row in selection():
        path = ROOT / (name + ".npz")
        if not args.resume or not path.is_file():
            generate(split, manifest, name, row, forest, args.fetch)
        spec = expected[name]
        if (spec["split"] != split or spec["source_sha256"] != row["sha256"]
                or spec["label"] != row["label"] or train.digest(path) != spec["sha256"]):
            raise ValueError(f"{name}: export inconsistent with comparison manifest")


if __name__ == "__main__":
    main()

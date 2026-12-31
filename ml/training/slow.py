"""Additional supervised examples for LightGBM. The original forest fit stays fixed."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np

from ml import features
from ml.training import train, transfer

ROOT = transfer.BUILD / "slow"
DATA = ROOT / "supplement.npz"
WEIGHTS = transfer.BUILD / "models-slow.zip"
CONFIG = Path(__file__).with_name("slow.json")
# These are former comparison records. Keep their order fixed for reproducibility.
SOURCES = {
    "Distance.pcap": ("benign", 25_000),
    "NormalData25.pcap": ("benign", 25_000),
    "Delay_DoS_AD_25.pcap": ("dos", 12_000),
    "Delay_DDoS_AD_25.pcap": ("ddos", 12_000),
    "run1241.pcap": ("dos", 3_000),
}


def sample(name, folder, fetch):
    from ml.training import acceptance, cross_network, retest

    label, limit = SOURCES[name]
    source = retest if name == "run1241.pcap" else cross_network
    path, select, events, _, _ = source.record(name, folder, fetch)
    if label != (events[name]["label"] if events else "benign"):
        raise ValueError(f"{name}: label mismatch")
    key = name if events else "background"
    eligible = [v for _, i, _, v in acceptance.replay(path, {}) if v is not None and select(i) == key]
    if len(eligible) < limit:
        raise ValueError(f"{name}: incomplete capture")
    indices = np.random.default_rng(42).choice(len(eligible), limit, replace=False)
    return np.asarray(eligible)[indices], len(eligible)


def digest(x, y):
    return dict(x=hashlib.sha256(x).hexdigest(), y=hashlib.sha256(y).hexdigest())


def labels():
    return np.concatenate([np.full(n, train.CLASSES.index(k), dtype=np.int32) for k, n in SOURCES.values()])


def prepare(fetch):
    ROOT.mkdir(exist_ok=True, parents=True)
    rows = []
    for name in SOURCES:
        with TemporaryDirectory(dir=ROOT) as folder:
            values, count = sample(name, Path(folder), fetch)
        rows.append(values)
        print(name, count, len(values), flush=True)
    x, y = np.concatenate(rows), labels()
    print(DATA, digest(x, y), flush=True)
    with TemporaryDirectory(dir=ROOT) as folder:
        path = Path(folder) / DATA.name
        np.savez_compressed(path, x=x, y=y)
        path.replace(DATA)


def supplement(path=DATA):
    config = json.loads(CONFIG.read_text())
    with np.load(path, allow_pickle=False) as archive:
        x, y = archive["x"], archive["y"]
    if (x.dtype != np.float64 or y.dtype != np.int32 or x.shape != (len(y), len(features.NAMES))
            or not np.array_equal(y, labels()) or not np.isfinite(x).all() or (x < 0).any()
            or digest(x, y) != config["sha256"]):
        raise ValueError("invalid LightGBM supplement")
    return x, y


def fit():
    transfer.fit(target=WEIGHTS, supplement=supplement())

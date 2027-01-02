"""Additional supervised examples for LightGBM. The original forest fit stays fixed."""
import hashlib
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np

from ml import features
from ml.training import train, transfer

ROOT = transfer.BUILD / "slow"
DATA = ROOT / "supplement.npz"
WEIGHTS = transfer.BUILD / "models-slow.zip"
EARLY_DATA = ROOT / "early.npz"
EARLY_WEIGHTS = transfer.BUILD / "models-early.zip"
CONFIG = Path(__file__).with_name("slow.json")
# These are former comparison records. Keep their order fixed for reproducibility.
SOURCES = {
    "Distance.pcap": ("benign", 25_000),
    "NormalData25.pcap": ("benign", 25_000),
    "Delay_DoS_AD_25.pcap": ("dos", 12_000),
    "Delay_DDoS_AD_25.pcap": ("ddos", 12_000),
    "run1241.pcap": ("dos", 3_000),
}


# Former comparisons used for development in 0.16.4. No targets or snapshots.
EXTRA = {
    "vpn_ftps_A.pcap": ("benign", 3589),
    "vpn_sftp_A.pcap": ("benign", 2995),
    "IR_Receiver.pcap": ("benign", 20_000),
    "BF1_DoS_AD_25.pcap": ("dos", 20_000),
    "BF1_DDoS_AD_25.pcap": ("ddos", 20_000),
    "WILL_DoS_AD_25.pcap": ("dos", 11_850),
    "WILL_DDoS_AD_25.pcap": ("ddos", 20_000),
    "Sub_DDoS_AD_25.pcap": ("ddos", 20_000),
    "Sub_DoS_AD_25.pcap": ("dos", 15_502),
}


def sample(name, folder, fetch):
    from ml.training import acceptance, cross_network, retest

    if name in EXTRA:
        label, limit = EXTRA[name]
        manifest, = (m for m in (cross_network.MANIFEST, cross_network.CONFIRMATION, cross_network.SLOW)
                     if name in cross_network.sources(m))
        size = cross_network.sources(manifest)[name]["bytes"]
        if shutil.disk_usage(folder).free < 14 * 2**30 + 3 * size:
            raise OSError(f"{name}: insufficient free space for training capture and reserve")
        path, select, events, _, _ = cross_network.record(name, folder, fetch, manifest, transient=True)
    else:
        label, limit = SOURCES[name]
        source = retest if name == "run1241.pcap" else cross_network
        path, select, events, _, _ = source.record(name, folder, fetch)
    if label != (events[name]["label"] if events else "benign"):
        raise ValueError(f"{name}: label mismatch")
    key = name if events else "background"
    if name in EXTRA:
        # Fixed memory even for high-volume sources. Retain all smaller files in order.
        rows = np.empty((limit, len(features.NAMES)))
        rng = np.random.default_rng(42)
        count = 0
        for _, i, _, x in acceptance.replay(path, {}):
            if x is None or select(i) != key:
                continue
            index = count if count < limit else rng.integers(count + 1)
            if index < limit:
                rows[index] = x
            count += 1
        if count < limit:
            raise ValueError(f"{name}: incomplete capture")
        return rows, count
    eligible = [v for _, i, _, v in acceptance.replay(path, {}) if v is not None and select(i) == key]
    if len(eligible) < limit:
        raise ValueError(f"{name}: incomplete capture")
    indices = np.random.default_rng(42).choice(len(eligible), limit, replace=False)
    return np.asarray(eligible)[indices], len(eligible)


def digest(x, y):
    return dict(x=hashlib.sha256(x).hexdigest(), y=hashlib.sha256(y).hexdigest())


def labels(early=False):
    sources = SOURCES | EXTRA if early else SOURCES
    return np.concatenate([np.full(n, train.CLASSES.index(k), dtype=np.int32) for k, n in sources.values()])


def prepare(fetch, early=False):
    ROOT.mkdir(exist_ok=True, parents=True)
    target = EARLY_DATA if early else DATA
    rows = [supplement()[0]] if early else []
    for name in (EXTRA if early else SOURCES):
        with TemporaryDirectory(dir=ROOT) as folder:
            values, count = sample(name, Path(folder), fetch)
        rows.append(values)
        print(name, count, len(values), flush=True)
    if early and shutil.disk_usage(ROOT).free < 14 * 2**30 + 64 * 2**20:
        raise OSError("insufficient free space for training matrix and reserve")
    x, y = np.concatenate(rows), labels(early)
    print(target, digest(x, y), flush=True)
    with TemporaryDirectory(dir=ROOT) as folder:
        path = Path(folder) / target.name
        np.savez_compressed(path, x=x, y=y)
        supplement(path, early=early)
        path.replace(target)


def supplement(path=DATA, *, early=False):
    config = json.loads(CONFIG.read_text())
    with np.load(path, allow_pickle=False) as archive:
        x, y = archive["x"], archive["y"]
    if (x.dtype != np.float64 or y.dtype != np.int32 or x.shape != (len(y), len(features.NAMES))
            or not np.array_equal(y, labels(early)) or not np.isfinite(x).all() or (x < 0).any()
            or digest(x, y) != config["early_sha256" if early else "sha256"]):
        raise ValueError("invalid LightGBM supplement")
    return x, y


def fit(early=False):
    data = supplement(EARLY_DATA, early=True) if early else supplement()
    transfer.fit(target=EARLY_WEIGHTS if early else WEIGHTS, supplement=data,
                 sources=SOURCES | EXTRA if early else SOURCES,
                 release_path=CONFIG.parents[1] / "service/release.json" if early else transfer.RELEASE)

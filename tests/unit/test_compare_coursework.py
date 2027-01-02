from copy import deepcopy

import pytest

from ml.training import acceptance
from scripts import compare_coursework as run


def test_mvp_flow_keeps_endpoints_and_syn_count_for_label_filter():
    flow = dict(first_seen=2.000003, last_seen=2.000002, src_ip="a", dst_ip="b",
                protocol="TCP", dst_port=1883, syn_count=0)
    assert run.interval(flow) == dict(start_us=2_000_002, end_us=2_000_004, src_ip="a", dst_ip="b",
                                      protocol="TCP", dst_port=1883, stats={"syn_count": 0})


def test_same_controls_require_matching_frames_labels_and_background():
    rows = run.controls()
    assert len(rows) == 23 and sum(r["label"] == "benign" for _, _, r in rows) == 13
    python = {}
    for name, _, row in rows:
        benign = row["label"] == "benign"
        python[name] = dict(annotations={"sha256": row["sha256"]}, agent={"frames": 5},
                            events={} if benign else {name: {"label": row["label"]}},
                            background_utc_5s=[10] if benign else [], labelled_counts={name: 1},
                            eligible={}, hits={"outside": {"first_us": {"R": 1}}},
                            background={mode: dict(signals=0, cards={}) for mode in acceptance.MODES})
    go = deepcopy(python)
    attack = next(n for n, _, r in rows if r["label"] == "dos")
    benign = next(n for n, _, r in rows if r["label"] == "benign")
    go[attack]["hits"][attack] = dict(first_us={"L": 2}, predicted="dos")
    result = run.paired(python, go)
    assert result["seconds"] == 65 and result["frames"] == 115
    assert [result["modes"][m]["detected"] for m in ("python", "go", "go_ml")] == [0, 0, 1]
    for name, field, changed in [(benign, "background_utc_5s", [11]), (attack, "events", {}),
                                 (attack, "agent", {"frames": 4}), (attack, "annotations", {"sha256": "bad"})]:
        invalid = deepcopy(go)
        invalid[name][field] = changed
        with pytest.raises(ValueError, match="different input"):
            run.paired(python, invalid)
    del go[benign]
    with pytest.raises(ValueError, match="unpaired"):
        run.paired(python, go)

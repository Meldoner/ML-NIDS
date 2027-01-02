import json
from zipfile import ZipFile

import numpy as np
import pytest

from ml.training import sample_audit
from scripts import compare_platforms


def test_audit_keeps_first_occurrence_per_class_and_preserves_conflicts():
    x = np.array([[2., 3.], [1., 0.], [2., 3.], [2., 3.], [1., 0.], [1., 1.]])
    stats, keep = sample_audit.inspect(x, np.array([0, 0, 0, 1, 0, 1]))
    assert keep.tolist() == [0, 1, 3, 5]
    assert stats["distinct"] == 3 and stats["retained"] == 4
    assert (stats["shared"], stats["shared_rows"]) == (1, 3)
    assert stats["classes"]["benign"] == dict(rows=4, distinct=2, shared_rows=2)


def test_platforms_recount_joint_budget_from_profiles_and_check_episode_labels():
    specs = [dict(name="file", label="dos"), dict(name="normal", label="benign")]
    profile = dict(seconds=3600, cards=2, additional=1)
    hybrid = dict(episodes=1, by_profile={"normal": profile}, additional=1, additional_per_hour=1, limit_met=True)
    report = dict(events=[dict(record="file", label="dos")], unmatched=[], modes={"RIL": hybrid}, seconds=3600)
    compare_platforms.check_split(report, specs)
    profile["additional"] = 2
    with pytest.raises(ValueError, match="budget"):
        compare_platforms.check_split(report, specs)
    hybrid.update(additional=2, additional_per_hour=2)
    with pytest.raises(ValueError, match="budget"):
        compare_platforms.check_split(report, specs)
    hybrid["limit_met"] = False
    compare_platforms.check_split(report, specs)
    report["events"][0]["label"] = "ddos"
    with pytest.raises(ValueError, match="episodes"):
        compare_platforms.check_split(report, specs)


def test_archive_must_contain_original_split(tmp_path):
    path = tmp_path / "results.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("summary.json", json.dumps(dict(platform="Windows-11")))
        archive.writestr("comparison.json", "[]")
    with pytest.raises(ValueError, match="unexpected experiment"):
        compare_platforms.read(path, "Windows")

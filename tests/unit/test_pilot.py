import hashlib
import tarfile
from types import SimpleNamespace

import pytest

from scripts import pack_pilot as pilot


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    for name in pilot.REQUIRED | pilot.INPUTS.keys():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"NIDS_VERSION ?= {pilot.VERSION}\n" if name == "Makefile" else name)
    monkeypatch.setattr(pilot, "INPUTS", {n: hashlib.sha256(n.encode()).hexdigest() for n in pilot.INPUTS})
    monkeypatch.setattr(pilot.shutil, "disk_usage", lambda _: SimpleNamespace(free=pilot.RESERVE + 2**30))
    return tmp_path, sorted(pilot.REQUIRED)


def test_pilot_reproducible_checksums_and_permissions(candidate):
    root, names = candidate
    script = root / "scripts/check_kubernetes.sh"
    script.parent.mkdir()
    script.write_text("test")
    script.chmod(0o755)
    names.append("scripts/check_kubernetes.sh")
    path, checksum = pilot.pack(root, names)
    assert pilot.pack(root, names[::-1]) == (path, checksum)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == checksum
    with tarfile.open(path) as archive:
        prefix = pilot.NAME + "/"
        sums = archive.extractfile(prefix + "SHA256SUMS").read().decode().splitlines()
        assert len(sums) == len(names) + 2
        for line in sums:
            sha, name = line.split("  ")
            assert hashlib.sha256(archive.extractfile(prefix + name).read()).hexdigest() == sha
        assert archive.getmember(prefix + names[-1]).mode == 0o755
    (root / "README.md").write_text("another release")
    with pytest.raises(FileExistsError):
        pilot.pack(root, names)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == checksum


@pytest.mark.parametrize("name", ["data/compose/api_key", "deploy/systemd/agent.env", "web/.env",
                                  "build/private.zip", "docs/../README.md", "docs/local.md"])
def test_pilot_excludes_secrets_unsafe_paths_and_links(candidate, name):
    root, names = candidate
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if name == "docs/local.md":
        path.symlink_to(root / "README.md")
    else:
        path.touch()
    with pytest.raises(ValueError):
        pilot.pack(root, names + [name])


def test_pilot_enforces_reserve_and_rejects_changed_inputs(candidate, monkeypatch):
    root, names = candidate
    with monkeypatch.context() as m:
        m.setattr(pilot.shutil, "disk_usage", lambda _: SimpleNamespace(free=pilot.RESERVE))
        with pytest.raises(OSError, match="14 GiB"):
            pilot.pack(root, names)
    for name in pilot.INPUTS:
        path = root / name
        path.write_text("changed")
        with pytest.raises(ValueError, match="demo input"):
            pilot.pack(root, names)
        path.write_text(name)
    assert not list((root / "build").glob("*.tar.gz"))


def test_pilot_defaults_match_compose_and_kubernetes():
    import yaml

    deploy = pilot.ROOT / "deploy"
    services = yaml.safe_load((deploy / "compose/compose.yaml").read_text())["services"]
    for service in ("analyzer", "ml", "web", "migrate", "replay"):
        image = "ml-nids/" + ("agent" if service == "replay" else service)
        assert services[service]["image"] == image + ":${NIDS_VERSION:-" + pilot.VERSION + "}"
        if service != "replay":
            assert f"image: {image}:{pilot.VERSION}\n" in (deploy / f"kubernetes/{service}.yaml").read_text()


def test_published_chart_matches_both_report_tables():
    from scripts import pilot_chart
    report = pilot_chart.REPORT.read_text(encoding="utf-8")
    svg = pilot_chart.render(report)
    assert svg == pilot_chart.CHART.read_text(encoding="utf-8")
    assert "89/99 · 89,9 %" in svg
    with pytest.raises(ValueError, match="fraction"):
        pilot_chart.render(report.replace("89/99", "100/99"))

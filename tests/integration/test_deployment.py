"""Cross-check deployment settings without a Docker daemon, private files or cluster."""
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
COMPOSE = yaml.safe_load((DEPLOY / "compose/compose.yaml").read_text())
KUBE = DEPLOY / "kubernetes"


def test_compose_keeps_state_and_limits_published_ports():
    services = COMPOSE["services"]
    assert {name for name, cfg in services.items() if "ports" in cfg} == {"web", "analyzer", "grafana"}
    assert all(port.startswith("127.0.0.1:") for cfg in services.values() for port in cfg.get("ports", []))
    assert "spool:/queue" in services["analyzer"]["volumes"]
    assert "pgdata:/var/lib/postgresql/data" in services["db"]["volumes"]
    assert services["db"]["network_mode"] == "none"
    assert services["ml"]["networks"] == ["inference"] and COMPOSE["networks"]["inference"]["internal"]
    assert services["replay"]["profiles"] == ["demo"]
    assert services["prometheus"]["profiles"] == services["grafana"]["profiles"] == ["monitor"]
    for name in ("analyzer", "ml", "web", "migrate", "replay"):
        assert not services[name].get("privileged")
        assert services[name]["cap_drop"] == ["ALL"]


def test_common_release_and_single_queue_owner():
    kustomization = yaml.safe_load((KUBE / "kustomization.yaml").read_text())
    resources = [doc for name in kustomization["resources"] for doc in yaml.safe_load_all((KUBE / name).read_text())]
    workloads = {doc["metadata"]["name"]: doc for doc in resources if doc["kind"] in ("StatefulSet", "Deployment", "Job")}
    services = {doc["metadata"]["name"]: doc["spec"] for doc in resources if doc["kind"] == "Service"}
    assert set(workloads) == {"web", "ml", "analyzer", "migrate-005"}
    assert all(s.get("type", "ClusterIP") == "ClusterIP" for s in services.values())
    for name, resource in workloads.items():
        spec = resource["spec"]["template"]["spec"]
        container, = spec["containers"]
        image = COMPOSE["services"][container["name"]]["image"].replace("${NIDS_VERSION:-", "").rstrip("}")
        assert container["image"] == image
        assert {"requests", "limits"} <= container["resources"].keys()
        if resource["kind"] != "Job":
            assert "readinessProbe" in container
            assert services[name]["selector"] == resource["spec"]["selector"]["matchLabels"]
    analyzer = workloads["analyzer"]
    assert analyzer["kind"] == "StatefulSet" and analyzer["spec"]["replicas"] == 1
    claim, = analyzer["spec"]["volumeClaimTemplates"]
    assert claim["metadata"]["name"] == "spool"
    assert claim["spec"]["accessModes"] == ["ReadWriteOnce"]

"""Tests for GKE discovery and shared check behavior."""

from __future__ import annotations

import pytest

from secassess.providers.gke.environment import GkeEnvironment
from tests.providers.gcp.fake import FakeGcpApi
from tests.providers.gke.fake import secure_cluster, secure_node_pool


def test_cluster_discovery_filters_targets_and_caches() -> None:
    """REQ-0005-04, REQ-0005-11"""
    api = FakeGcpApi().set(
        "list_gke_clusters",
        "p1",
        value=[
            secure_cluster(name="b", location="us-central1"),
            secure_cluster(name="a", location="europe-north1"),
        ],
    )
    env = GkeEnvironment(
        api,
        projects=["p1", "p1"],
        clusters=["europe-north1/a"],
    )

    clusters = env.clusters("p1")
    assert env.projects == ("p1",)
    assert [cluster.target for cluster in clusters] == ["europe-north1/a"]
    assert clusters[0].resource == "projects/p1/locations/europe-north1/clusters/a"
    assert clusters[0].mode == "STANDARD"
    assert env.unknown_targets() == set()
    assert env.clusters("p1") == clusters
    assert api.calls.count(("list_gke_clusters", "p1")) == 1


def test_unknown_targets_and_autopilot_mode() -> None:
    """REQ-0005-04, REQ-0005-11"""
    api = FakeGcpApi().set(
        "list_gke_clusters",
        "p1",
        value=[secure_cluster(autopilot=True)],
    )
    env = GkeEnvironment(api, projects=["p1"], clusters=["europe-north1/missing"])
    assert env.clusters("p1") == []
    assert env.unknown_targets() == {"europe-north1/missing"}

    all_clusters = GkeEnvironment(api, projects=["p1"]).clusters("p1")
    assert all_clusters[0].mode == "AUTOPILOT"


def test_node_pool_discovery_is_sorted_and_cached() -> None:
    """REQ-0005-02, REQ-0005-04"""
    cluster = secure_cluster()
    api = (
        FakeGcpApi()
        .set("list_gke_clusters", "p1", value=[cluster])
        .set(
            "list_gke_node_pools",
            "p1",
            "europe-north1",
            "cluster-1",
            value=[secure_node_pool("b"), secure_node_pool("a")],
        )
    )
    env = GkeEnvironment(api, projects=["p1"])
    discovered = env.clusters("p1")[0]
    assert [pool["name"] for pool in env.node_pools(discovered)] == ["a", "b"]
    env.node_pools(discovered)
    assert api.calls.count(("list_gke_node_pools", "p1", "europe-north1", "cluster-1")) == 1


def test_invalid_cluster_response_is_explicit() -> None:
    """REQ-0005-04"""
    api = FakeGcpApi().set("list_gke_clusters", "p1", value=[{"name": "c"}])
    with pytest.raises(ValueError, match="location"):
        GkeEnvironment(api, projects=["p1"]).clusters("p1")


def test_bare_cluster_name_selects_matching_clusters() -> None:
    """REQ-0005-11"""
    api = FakeGcpApi().set(
        "list_gke_clusters",
        "p1",
        value=[
            secure_cluster(name="a", location="europe-north1"),
            secure_cluster(name="a", location="us-central1"),
            secure_cluster(name="b", location="us-central1"),
        ],
    )
    env = GkeEnvironment(api, projects=["p1"], clusters=["a"])
    assert [cluster.target for cluster in env.clusters("p1")] == [
        "europe-north1/a",
        "us-central1/a",
    ]
    assert env.unknown_targets() == set()
    assert GkeEnvironment(api, projects=["p1"], clusters=["nope"]).unknown_targets() == {"nope"}

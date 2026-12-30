"""Tests for evidence-backed exposure graph paths, choke points, toxic combos & CSV export."""

from __future__ import annotations

from app.services.exposure_graph import (
    GraphEdge,
    GraphNode,
    detect_toxic_combinations,
    export_paths_csv,
    find_exposure_paths,
)


def test_no_path_when_host_isolated() -> None:
    nodes = [
        GraphNode(id="inet", node_type="internet", label="Internet", internet_exposed=True),
        GraphNode(id="web", node_type="host", label="web-01", internet_exposed=False),
        GraphNode(id="db", node_type="host", label="crown-db", is_crown_jewel=True),
    ]
    edges = [
        GraphEdge(
            src="inet", dst="web", relation="exposes", source="agent_ports", confidence="high"
        ),
    ]
    res = find_exposure_paths(nodes=nodes, edges=edges)
    assert res["path_count"] == 0
    assert res["choke_points"] == []


def test_many_paths_rank_shared_choke_point_first() -> None:
    nodes = [
        GraphNode(id="inet", node_type="internet", label="Internet", internet_exposed=True),
        GraphNode(id="svc-a", node_type="service", label="svc-a"),
        GraphNode(id="svc-b", node_type="service", label="svc-b"),
        GraphNode(id="choke", node_type="host", label="pivot-host"),
        GraphNode(id="cj-1", node_type="host", label="payments-db", is_crown_jewel=True),
        GraphNode(id="cj-2", node_type="host", label="pii-vault", is_crown_jewel=True),
    ]
    edges = [
        GraphEdge(
            src="inet", dst="svc-a", relation="reaches", source="cloud_alb", confidence="high"
        ),
        GraphEdge(
            src="inet", dst="svc-b", relation="reaches", source="cloud_alb", confidence="high"
        ),
        GraphEdge(
            src="svc-a", dst="choke", relation="hosts", source="agent_ports", confidence="high"
        ),
        GraphEdge(
            src="svc-b", dst="choke", relation="hosts", source="agent_ports", confidence="medium"
        ),
        GraphEdge(
            src="choke", dst="cj-1", relation="allows", source="cloud_sg", confidence="medium"
        ),
        GraphEdge(src="choke", dst="cj-2", relation="allows", source="cloud_sg", confidence="low"),
    ]
    res = find_exposure_paths(nodes=nodes, edges=edges)
    assert res["path_count"] == 4
    assert res["choke_points"][0]["node_id"] == "choke"
    assert res["choke_points"][0]["paths_removed_if_fixed"] == 4
    for path in res["paths"]:
        for edge in path["edges"]:
            assert edge["source"]
            assert edge["confidence"] in ("high", "medium", "low")

    csv_text = export_paths_csv(res)
    assert "pivot-host" in csv_text
    assert "cloud_sg" in csv_text


def test_toxic_combination_detection() -> None:
    combos = detect_toxic_combinations(
        [
            {
                "asset_name": "edge-01",
                "internet_exposed": True,
                "is_kev": True,
                "service_running": True,
                "weak_config": True,
            },
            {
                "asset_name": "bucket-01",
                "open_management_port": True,
                "unencrypted_storage": True,
            },
        ]
    )
    assert len(combos) == 2
    assert combos[0]["priority_boost"] == "critical"
    assert combos[1]["combo"] == "open_mgmt_port_unencrypted_storage"

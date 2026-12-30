"""Evidence-backed exposure graph analysis (only claims what collected data supports).

- Every edge carries an explicit ``source`` and ``confidence`` ('high' | 'medium' | 'low').
- Does NOT simulate attacks; computes simple, explainable reachability paths from
  internet-exposed services -> vulnerable hosts -> reachable hosts (via SG/segment edges)
  -> tenant-tagged crown-jewel assets.
- Ranks choke points where fixing one node removes the most exposure paths.
- Flags toxic combinations (e.g. internet-exposed + KEV + running service + weak config).
"""

from __future__ import annotations

import csv
import io
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from app.core.encoding import sanitize_csv_cell

VALID_NODE_TYPES: frozenset[str] = frozenset(
    {"internet", "host", "service", "network", "identity", "software", "finding"}
)
VALID_CONFIDENCE: frozenset[str] = frozenset({"high", "medium", "low"})


@dataclass(frozen=True)
class GraphNode:
    id: str
    node_type: str
    label: str
    is_crown_jewel: bool = False
    internet_exposed: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.node_type,
            "label": self.label,
            "is_crown_jewel": self.is_crown_jewel,
            "internet_exposed": self.internet_exposed,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class GraphEdge:
    src: str
    dst: str
    relation: str
    source: str  # provenance, e.g. "agent_ports", "cloud_security_group", "matcher_kb"
    confidence: str = "high"  # "high" | "medium" | "low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "relation": self.relation,
            "source": self.source,
            "confidence": self.confidence,
        }


def find_exposure_paths(
    *,
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    max_hops: int = 6,
    max_paths: int = 100,
) -> dict[str, Any]:
    """Compute bounded, explainable exposure paths from internet-facing nodes to crown jewels."""
    node_map = {n.id: n for n in nodes}
    adj: dict[str, list[GraphEdge]] = defaultdict(list)
    for edge in edges:
        if edge.confidence not in VALID_CONFIDENCE:
            raise ValueError(f"Invalid edge confidence: {edge.confidence}")
        if not edge.source.strip():
            raise ValueError("Every edge must specify its data source.")
        adj[edge.src].append(edge)

    starts = [n.id for n in nodes if n.node_type == "internet" or n.internet_exposed]
    targets = {n.id for n in nodes if n.is_crown_jewel}

    paths: list[dict[str, Any]] = []
    if starts and targets:
        queue: deque[tuple[list[str], list[GraphEdge]]] = deque()
        for sid in starts:
            queue.append(([sid], []))

        while queue and len(paths) < max_paths:
            node_chain, edge_chain = queue.popleft()
            curr = node_chain[-1]
            if len(edge_chain) >= 1 and curr in targets:
                paths.append(
                    {
                        "node_ids": list(node_chain),
                        "labels": [node_map[nid].label for nid in node_chain],
                        "edges": [e.to_dict() for e in edge_chain],
                        "hops": len(edge_chain),
                        "min_confidence": _min_confidence([e.confidence for e in edge_chain]),
                    }
                )
                continue
            if len(edge_chain) >= max_hops:
                continue
            for edge in adj.get(curr, []):
                if edge.dst in node_chain:
                    continue  # prevent cycles
                queue.append(([*node_chain, edge.dst], [*edge_chain, edge]))

    choke_points = rank_choke_points(paths=paths, node_map=node_map, targets=targets)
    return {
        "nodes": [n.to_dict() for n in nodes],
        "edges": [e.to_dict() for e in edges],
        "paths": paths,
        "path_count": len(paths),
        "choke_points": choke_points,
    }


def _min_confidence(values: list[str]) -> str:
    rank = {"low": 0, "medium": 1, "high": 2}
    if not values:
        return "low"
    return min(values, key=lambda v: rank.get(v, 0))


def rank_choke_points(
    *,
    paths: list[dict[str, Any]],
    node_map: dict[str, GraphNode],
    targets: set[str],
) -> list[dict[str, Any]]:
    """Rank nodes where a single fix removes the largest number of exposure paths."""
    counts: Counter[str] = Counter()
    for path in paths:
        # Exclude pure internet root and crown-jewel leaf when intermediate hops exist.
        for nid in path["node_ids"]:
            node = node_map.get(nid)
            if node is None or node.node_type == "internet" or nid in targets:
                continue
            counts[nid] += 1
    ranked = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return [
        {
            "node_id": nid,
            "label": node_map[nid].label,
            "node_type": node_map[nid].node_type,
            "paths_removed_if_fixed": count,
        }
        for nid, count in ranked
    ]


def detect_toxic_combinations(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flag high-risk toxic combinations with visible plain-English explanations."""
    combos: list[dict[str, Any]] = []
    for item in items:
        exposed = bool(item.get("internet_exposed"))
        is_kev = bool(item.get("is_kev"))
        running = bool(item.get("service_running"))
        weak_cfg = bool(item.get("weak_config"))
        mgmt_open = bool(item.get("open_management_port"))
        unencrypted = bool(item.get("unencrypted_storage"))
        ref = str(item.get("asset_name") or item.get("resource_ref") or "unknown")

        if exposed and is_kev and running and weak_cfg:
            combos.append(
                {
                    "resource_ref": ref,
                    "combo": "internet_kev_running_weak_config",
                    "priority_boost": "critical",
                    "explanation": (
                        "Internet-exposed + active CISA KEV + running service + weak "
                        "configuration."
                    ),
                }
            )
        elif exposed and is_kev and running:
            combos.append(
                {
                    "resource_ref": ref,
                    "combo": "internet_kev_running",
                    "priority_boost": "high",
                    "explanation": "Internet-exposed + active CISA KEV + running service.",
                }
            )
        elif mgmt_open and unencrypted:
            combos.append(
                {
                    "resource_ref": ref,
                    "combo": "open_mgmt_port_unencrypted_storage",
                    "priority_boost": "high",
                    "explanation": "Management port open to internet + unencrypted storage.",
                }
            )
    return combos


def export_paths_csv(analysis: dict[str, Any]) -> str:
    """Export explainable exposure paths as formula-safe CSV for reports."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Path #", "Hops", "Min Confidence", "Path Chain", "Edge Sources"])
    for idx, path in enumerate(analysis.get("paths", []), start=1):
        chain = " -> ".join(path.get("labels", []))
        sources = ", ".join(sorted({e.get("source", "") for e in path.get("edges", [])}))
        writer.writerow(
            [
                idx,
                path.get("hops", 0),
                sanitize_csv_cell(path.get("min_confidence", "")),
                sanitize_csv_cell(chain),
                sanitize_csv_cell(sources),
            ]
        )
    return buf.getvalue()

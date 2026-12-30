"""FastAPI endpoints for grounded exposure graph path analysis & CSV export."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field

from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.services.exposure_graph import (
    GraphEdge,
    GraphNode,
    detect_toxic_combinations,
    export_paths_csv,
    find_exposure_paths,
)

exposure_graph_v1_router = APIRouter(prefix="/exposure-graph", tags=["exposure-graph"])


class GraphNodeSchema(BaseModel):
    id: str
    node_type: str
    label: str
    is_crown_jewel: bool = False
    internet_exposed: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeSchema(BaseModel):
    src: str
    dst: str
    relation: str
    source: str
    confidence: str = "high"


class AnalyzeGraphRequest(BaseModel):
    nodes: list[GraphNodeSchema] = Field(default_factory=list)
    edges: list[GraphEdgeSchema] = Field(default_factory=list)
    toxic_candidates: list[dict[str, Any]] = Field(default_factory=list)
    max_hops: int = Field(default=6, ge=1, le=10)
    max_paths: int = Field(default=100, ge=1, le=500)


@exposure_graph_v1_router.post(
    "/analyze",
    operation_id="analyzeExposureGraph",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Compute explainable exposure paths, choke points, and toxic combinations",
)
async def analyze_graph(
    payload: AnalyzeGraphRequest,
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
            Role.EXECUTIVE,
        )
    ),
) -> dict[str, Any]:
    nodes = [GraphNode(**n.model_dump()) for n in payload.nodes]
    edges = [GraphEdge(**e.model_dump()) for e in payload.edges]
    analysis = find_exposure_paths(
        nodes=nodes,
        edges=edges,
        max_hops=payload.max_hops,
        max_paths=payload.max_paths,
    )
    analysis["toxic_combinations"] = detect_toxic_combinations(payload.toxic_candidates)
    return analysis


@exposure_graph_v1_router.post(
    "/export",
    operation_id="exportExposureGraphCsv",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Export explainable exposure paths as formula-safe CSV",
)
async def export_graph_csv(
    payload: AnalyzeGraphRequest,
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
        )
    ),
) -> Response:
    nodes = [GraphNode(**n.model_dump()) for n in payload.nodes]
    edges = [GraphEdge(**e.model_dump()) for e in payload.edges]
    analysis = find_exposure_paths(
        nodes=nodes,
        edges=edges,
        max_hops=payload.max_hops,
        max_paths=payload.max_paths,
    )
    return Response(
        content=export_paths_csv(analysis),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="kavach-exposure-paths.csv"'},
    )

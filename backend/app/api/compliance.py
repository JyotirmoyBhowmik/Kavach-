"""FastAPI routes for openly licensed configuration assessment & compliance reporting."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.models.agent_inventory import AssetConfigResult
from app.services.compliance.catalog import COMPLIANCE_CHECKS, SUPPORTED_FRAMEWORKS
from app.services.compliance.engine import (
    ComplianceResult,
    evaluate_compliance_dashboard,
    export_compliance_csv,
)

compliance_v1_router = APIRouter(prefix="/compliance", tags=["compliance"])


async def _load_tenant_compliance_results(
    session: AsyncSession,
    tenant_id: Any,
) -> list[ComplianceResult]:
    rows = (
        (
            await session.execute(
                select(AssetConfigResult)
                .where(AssetConfigResult.tenant_id == tenant_id)
                .limit(2000)
            )
        )
        .scalars()
        .all()
    )
    out: list[ComplianceResult] = []
    for r in rows:
        raw_status = str(getattr(r, "status", "") or "").lower()
        status_norm = (
            "pass"
            if raw_status == "pass"
            else ("fail" if raw_status == "fail" else "not_applicable")
        )
        out.append(
            ComplianceResult(
                asset_id=str(getattr(r, "asset_id", "")),
                check_id=str(getattr(r, "check_id", "")),
                status=status_norm,
                evidence=str(getattr(r, "evidence", "") or ""),
            )
        )
    return out


@compliance_v1_router.get(
    "/catalog",
    operation_id="getComplianceCatalog",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List openly licensed configuration checks and framework mappings",
)
async def get_compliance_catalog(
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
        )
    ),
) -> dict[str, Any]:
    return {
        "frameworks": list(SUPPORTED_FRAMEWORKS),
        "checks": [c.to_dict() for c in COMPLIANCE_CHECKS],
    }


@compliance_v1_router.get(
    "/dashboard",
    operation_id="getComplianceDashboard",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Per-framework compliance pass rates, drift alerts, and check results",
)
async def get_compliance_dashboard(
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
            Role.EXECUTIVE,
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> dict[str, Any]:
    results = await _load_tenant_compliance_results(session, principal.tenant_id)
    return evaluate_compliance_dashboard(results)


@compliance_v1_router.get(
    "/export",
    operation_id="exportComplianceEvidence",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Export auditor-ready compliance evidence as CSV or JSON",
)
async def export_compliance_evidence(
    fmt: Literal["csv", "json"] = Query(default="csv", alias="format"),
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> Response:
    results = await _load_tenant_compliance_results(session, principal.tenant_id)
    dashboard = evaluate_compliance_dashboard(results)
    if fmt == "csv":
        csv_text = export_compliance_csv(dashboard)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="kavach-compliance-evidence.csv"'
            },
        )
    import json

    return Response(
        content=json.dumps(dashboard, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="kavach-compliance-evidence.json"'},
    )

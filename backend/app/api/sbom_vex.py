"""Tenant-scoped FastAPI endpoints for CycloneDX/SPDX SBOM & OpenVEX/CSAF VEX import/export."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.models.matching import VexSuppression
from app.services.sbom_vex import (
    export_csaf_vex,
    export_cyclonedx_sbom,
    export_openvex,
    export_spdx_sbom,
    import_csaf_vex,
    import_cyclonedx_sbom,
    import_openvex,
    import_spdx_sbom,
)

sbom_vex_v1_router = APIRouter(tags=["sbom-vex"])


@sbom_vex_v1_router.post(
    "/sbom/import",
    operation_id="importSbomDocument",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Parse and normalize a CycloneDX 1.5/1.6 or SPDX 2.3 JSON SBOM",
)
async def import_sbom(
    document: dict[str, Any],
    fmt: Literal["cyclonedx", "spdx"] = Query(default="cyclonedx", alias="format"),
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
) -> dict[str, Any]:
    packages = import_cyclonedx_sbom(document) if fmt == "cyclonedx" else import_spdx_sbom(document)
    return {"format": fmt, "count": len(packages), "packages": packages}


@sbom_vex_v1_router.post(
    "/sbom/export",
    operation_id="exportSbomDocument",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Export normalized package dicts as CycloneDX 1.5 or SPDX 2.3 JSON SBOM",
)
async def export_sbom(
    packages: list[dict[str, Any]],
    fmt: Literal["cyclonedx", "spdx"] = Query(default="cyclonedx", alias="format"),
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
) -> dict[str, Any]:
    return export_cyclonedx_sbom(packages) if fmt == "cyclonedx" else export_spdx_sbom(packages)


@sbom_vex_v1_router.get(
    "/vex/export",
    operation_id="exportVexDocument",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Export active tenant VEX statements as OpenVEX v0.2 or CSAF 2.0 JSON",
)
async def export_vex(
    fmt: Literal["openvex", "csaf"] = Query(default="openvex", alias="format"),
    principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> dict[str, Any]:
    rows = (
        (
            await session.execute(
                select(VexSuppression).where(
                    VexSuppression.tenant_id == principal.tenant_id,
                    VexSuppression.active.is_(True),
                )
            )
        )
        .scalars()
        .all()
    )
    payload = [
        {
            "cve_or_advisory_id": r.cve_or_advisory_id,
            "state": r.state,
            "justification": r.justification,
            "impact_statement": r.impact_statement,
            "package_name": r.package_name,
        }
        for r in rows
    ]
    return export_openvex(payload) if fmt == "openvex" else export_csaf_vex(payload)


@sbom_vex_v1_router.post(
    "/vex/import",
    operation_id="importVexDocument",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Import OpenVEX v0.2 or CSAF 2.0 VEX statements into the active tenant",
)
async def import_vex(
    document: dict[str, Any],
    fmt: Literal["openvex", "csaf"] = Query(default="openvex", alias="format"),
    principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> dict[str, Any]:
    items = import_openvex(document) if fmt == "openvex" else import_csaf_vex(document)
    created = 0
    for st in items:
        row = VexSuppression(
            tenant_id=principal.tenant_id,
            cve_or_advisory_id=st["cve_or_advisory_id"][:96],
            state=st["state"][:32],
            justification=st.get("justification"),
            impact_statement=st.get("impact_statement"),
            package_name=st.get("package_name"),
            active=True,
            created_by_user_id=principal.user_id,
            created_by_email=principal.email,
        )
        session.add(row)
        created += 1
    await session.commit()
    return {"format": fmt, "imported": created}

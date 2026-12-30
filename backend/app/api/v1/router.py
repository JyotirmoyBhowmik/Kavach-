from __future__ import annotations

from fastapi import APIRouter

from app.api.agent_downloads import agent_downloads_v1_router
from app.api.agentless import agentless_v1_router
from app.api.agents_admin import agents_admin_v1_router
from app.api.assessments import assessments_v1_router
from app.api.assistant import assistant_v1_router
from app.api.assets import assets_v1_router
from app.api.auth import auth_v1_router
from app.api.collectors import collectors_v1_router
from app.api.compliance import compliance_v1_router
from app.api.connectors import connectors_v1_router
from app.api.enterprise import enterprise_v1_router
from app.api.exposure import exposure_v1_router
from app.api.exposure_graph import exposure_graph_v1_router
from app.api.findings import findings_v1_router
from app.api.health import system_v1_router
from app.api.iam import iam_v1_router
from app.api.identity import identity_v1_router
from app.api.integrations import integrations_v1_router
from app.api.knowledge_base import kb_v1_router
from app.api.matching import matching_v1_router
from app.api.notifications import notifications_v1_router
from app.api.onboarding import onboarding_v1_router
from app.api.platform import platform_v1_router
from app.api.programmable import programmable_v1_router
from app.api.ratings import ratings_v1_router
from app.api.reporting import reporting_v1_router
from app.api.retention import retention_v1_router
from app.api.sbom_vex import sbom_vex_v1_router
from app.api.scans import scans_v1_router
from app.api.sessions import sessions_v1_router
from app.api.tenants import tenants_v1_router
from app.api.vulnerabilities import vulnerabilities_v1_router
from app.api.webhooks import webhooks_v1_router

api_v1_router = APIRouter()
api_v1_router.include_router(tenants_v1_router)
api_v1_router.include_router(platform_v1_router)
api_v1_router.include_router(programmable_v1_router)
api_v1_router.include_router(assets_v1_router)
api_v1_router.include_router(auth_v1_router)
api_v1_router.include_router(sessions_v1_router)
api_v1_router.include_router(notifications_v1_router)
api_v1_router.include_router(iam_v1_router)
api_v1_router.include_router(scans_v1_router)
api_v1_router.include_router(connectors_v1_router)
api_v1_router.include_router(enterprise_v1_router)
api_v1_router.include_router(exposure_v1_router)
api_v1_router.include_router(exposure_graph_v1_router)
api_v1_router.include_router(collectors_v1_router)
api_v1_router.include_router(compliance_v1_router)
api_v1_router.include_router(agentless_v1_router)
api_v1_router.include_router(agent_downloads_v1_router)
api_v1_router.include_router(agents_admin_v1_router)
api_v1_router.include_router(identity_v1_router)
api_v1_router.include_router(matching_v1_router)
api_v1_router.include_router(onboarding_v1_router)
api_v1_router.include_router(findings_v1_router)
api_v1_router.include_router(integrations_v1_router)
api_v1_router.include_router(kb_v1_router)
api_v1_router.include_router(ratings_v1_router)
api_v1_router.include_router(reporting_v1_router)
api_v1_router.include_router(retention_v1_router)
api_v1_router.include_router(sbom_vex_v1_router)
api_v1_router.include_router(assessments_v1_router)
api_v1_router.include_router(assistant_v1_router)
api_v1_router.include_router(vulnerabilities_v1_router)
api_v1_router.include_router(webhooks_v1_router)
api_v1_router.include_router(system_v1_router)

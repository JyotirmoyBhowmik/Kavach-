"""FastAPI routes for Kavach's tenant-opt-in, guardrail-protected AI Security Assistant."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.services.assistant.service import run_assistant_query
from app.services.assistant.tools import READONLY_TOOLS

assistant_v1_router = APIRouter(prefix="/assistant", tags=["assistant"])


class AssistantAskRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    tenant_opt_in: bool = False
    untrusted_context: str = Field(default="", max_length=8000)


@assistant_v1_router.get(
    "/tools",
    operation_id="listAssistantTools",
    responses={401: {"model": ErrorEnvelope}},
    summary="List fixed read-only, tenant-scoped tools available to the AI Assistant",
)
async def list_tools(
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
    return {
        "read_only": True,
        "raw_sql_allowed": False,
        "zero_data_training_required": True,
        "tools": list(READONLY_TOOLS),
    }


@assistant_v1_router.post(
    "/ask",
    operation_id="askSecurityAssistant",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Ask a natural-language question using fixed read-only tenant-scoped tools",
)
async def ask_assistant(
    payload: AssistantAskRequest,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
            Role.EXECUTIVE,
        )
    ),
) -> dict[str, Any]:
    return run_assistant_query(
        tenant_id=str(principal.tenant_id),
        user_query=payload.query,
        tenant_opt_in=payload.tenant_opt_in,
        untrusted_context=payload.untrusted_context,
    )

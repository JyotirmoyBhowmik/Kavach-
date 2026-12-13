from __future__ import annotations

from fastapi import APIRouter

from app.api.health import system_v1_router

api_v1_router = APIRouter()
api_v1_router.include_router(system_v1_router)

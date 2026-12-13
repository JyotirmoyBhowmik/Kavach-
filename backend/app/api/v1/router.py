from __future__ import annotations

from fastapi import APIRouter

from app.api.assets import assets_v1_router
from app.api.auth import auth_v1_router
from app.api.health import system_v1_router
from app.api.iam import iam_v1_router
from app.api.scans import scans_v1_router

api_v1_router = APIRouter()
api_v1_router.include_router(assets_v1_router)
api_v1_router.include_router(auth_v1_router)
api_v1_router.include_router(iam_v1_router)
api_v1_router.include_router(scans_v1_router)
api_v1_router.include_router(system_v1_router)

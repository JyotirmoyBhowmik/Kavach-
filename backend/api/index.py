"""Vercel serverless ASGI entrypoint for the Kavach FastAPI backend.

Vercel uses ``backend/`` as the project root and routes all incoming HTTP requests
to this module via ``backend/vercel.json``. Alembic migrations are intentionally
never executed at startup and must be run manually against Neon PostgreSQL.
"""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.main import app  # noqa: E402

__all__ = ["app"]

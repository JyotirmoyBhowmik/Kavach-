from __future__ import annotations

from typing import Any, TypeVar
from uuid import UUID

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

ModelT = TypeVar("ModelT")


class TenantScopedRepository:
    """Base SQLAlchemy 2.0 repository enforcing mandatory tenant_id predicates on every query.

    Provides Layer-2 tenant isolation (in addition to JWT server-set tenant_id and PostgreSQL RLS)
    so every read, list, update, search, bulk action, and delete explicitly filters by ``tenant_id``.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _require_tenant_id(tenant_id: UUID | None) -> UUID:
        if tenant_id is None:
            raise ValueError("tenant_id is strictly required for tenant-scoped repository queries.")
        return tenant_id

    @classmethod
    def _scoped_select(cls, model: type[ModelT], tenant_id: UUID) -> Select[tuple[ModelT]]:
        tid = cls._require_tenant_id(tenant_id)
        tenant_col: Any = model.tenant_id  # type: ignore[attr-defined]
        return select(model).where(tenant_col == tid)

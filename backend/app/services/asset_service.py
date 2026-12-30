from __future__ import annotations

import csv
import io
import json
import math
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.security import Principal, enforce_object_access_with_audit
from app.models.asset import Asset, AssetType, Environment
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.asset import (
    AssetBulkDeleteResponse,
    AssetCreateRequest,
    AssetDeleteResponse,
    AssetListResponse,
    AssetResponse,
    AssetSortField,
    AssetUpdateRequest,
    CsvImportResult,
    CsvImportRowError,
    SortDirection,
)

MAX_CSV_BYTES = 2 * 1024 * 1024  # 2 MiB hard upload cap
MAX_CSV_ROWS = 2000


def _asset_to_response(asset: Asset) -> AssetResponse:
    tenant_id = getattr(asset, "tenant_id", None) or asset.organization_id
    owner_group_id = getattr(asset, "owner_group_id", None) or asset.owner_team_id
    return AssetResponse(
        id=asset.id,
        tenant_id=tenant_id,
        organization_id=tenant_id,
        owner_group_id=owner_group_id,
        owner_team_id=owner_group_id,
        name=asset.name,
        type=AssetType(asset.type),
        hostname=asset.hostname,
        ip=asset.ip,
        environment=Environment(asset.environment),
        criticality=asset.criticality,
        internet_exposed=asset.internet_exposed,
        tags={str(k): str(v) for k, v in (asset.tags or {}).items()},
        last_inventory_at=getattr(asset, "last_inventory_at", None),
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


def _parse_bool_cell(raw: str | None) -> bool:
    cleaned = (raw or "").strip().lower()
    if cleaned in ("", "false", "0", "no", "n"):
        return False
    if cleaned in ("true", "1", "yes", "y"):
        return True
    raise ValueError("internet_exposed must be true/false (or yes/no, 1/0).")


def _parse_tags_cell(raw: str | None) -> dict[str, str]:
    cleaned = (raw or "").strip()
    if not cleaned:
        return {}
    if cleaned.startswith("{"):
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("JSON tags cell must be an object of key/value pairs.")
        return {str(k): str(v) for k, v in parsed.items()}

    tags: dict[str, str] = {}
    for pair in cleaned.split(";"):
        item = pair.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"Tag entry '{item}' must use key=value format separated by ';'.")
        k, v = item.split("=", 1)
        tags[k.strip()] = v.strip()
    return tags


class AssetService:
    """Tenant- and domain/group-scoped business logic for Assets CRUD, bulk delete, search, and CSV import."""

    def __init__(
        self,
        *,
        asset_repo: AssetRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        enrichment_repo: Any = None,
        agent_repo: Any = None,
    ) -> None:
        self._asset_repo = asset_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._enrichment_repo = enrichment_repo
        self._agent_repo = agent_repo

    async def list_assets(
        self,
        *,
        principal: Principal,
        asset_type: AssetType | None = None,
        environment: Environment | None = None,
        criticality: int | None = None,
        internet_exposed: bool | None = None,
        owner_team_id: UUID | None = None,
        tag_key: str | None = None,
        tag_value: str | None = None,
        search: str | None = None,
        sort_by: AssetSortField = AssetSortField.UPDATED_AT,
        sort_dir: SortDirection = SortDirection.DESC,
        page: int = 1,
        page_size: int = 20,
        cursor: str | None = None,
    ) -> AssetListResponse:
        group_scope = None if principal.has_tenant_wide_read else principal.group_ids
        fetched, total = await self._asset_repo.list_assets(
            tenant_id=principal.tenant_id,
            group_scope=group_scope,
            asset_type=asset_type.value if asset_type else None,
            environment=environment.value if environment else None,
            criticality=criticality,
            internet_exposed=internet_exposed,
            owner_group_id=owner_team_id,
            tag_key=tag_key.strip() if tag_key and tag_key.strip() else None,
            tag_value=tag_value.strip() if tag_value and tag_value.strip() else None,
            search=search,
            sort_by=sort_by,
            sort_dir=sort_dir,
            page=page,
            page_size=page_size,
            cursor=cursor,
        )
        has_more = len(fetched) > page_size
        rows = fetched[:page_size]
        next_cursor = (
            encode_cursor(
                sort_by=sort_by.value,
                sort_dir=sort_dir.value,
                sort_value=getattr(rows[-1], sort_by.value),
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        return AssetListResponse(
            items=[_asset_to_response(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_asset(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetResponse:
        # Tenant-scoped fetch prevents cross-tenant ID enumeration (returns 404 identically to missing UUID)
        asset = await self._asset_repo.get_by_id(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if asset is None:
            raise NotFoundError("Asset not found.")

        await enforce_object_access_with_audit(
            principal,
            asset,
            target_type="asset",
            target_id=str(asset_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return _asset_to_response(asset)

    async def create_asset(
        self,
        *,
        payload: AssetCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetResponse:
        assert payload.owner_group_id is not None
        await self._verify_group_write_access(
            owner_group_id=payload.owner_group_id,
            principal=principal,
            ip_address=ip_address,
        )

        duplicate = await self._asset_repo.get_active_by_name_in_tenant(
            tenant_id=principal.tenant_id,
            name=payload.name,
        )
        if duplicate is not None:
            raise ConflictError(f"An active asset named '{payload.name}' already exists.")

        created = await self._asset_repo.create_asset(
            tenant_id=principal.tenant_id,
            owner_group_id=payload.owner_group_id,
            name=payload.name,
            asset_type=payload.type.value,
            hostname=payload.hostname,
            ip=payload.ip,
            environment=payload.environment.value,
            criticality=payload.criticality,
            internet_exposed=payload.internet_exposed,
            tags=payload.tags,
        )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="asset.created",
            target_type="asset",
            target_id=str(created.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "name": created.name,
                "type": created.type,
                "environment": created.environment,
                "criticality": created.criticality,
                "owner_group_id": str(created.owner_group_id),
            },
        )
        return _asset_to_response(created)

    async def update_asset(
        self,
        *,
        asset_id: UUID,
        payload: AssetUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetResponse:
        asset = await self._asset_repo.get_by_id(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if asset is None:
            raise NotFoundError("Asset not found.")

        await enforce_object_access_with_audit(
            principal,
            asset,
            target_type="asset",
            target_id=str(asset_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        await self._verify_group_write_access(
            owner_group_id=asset.owner_group_id,
            principal=principal,
            ip_address=ip_address,
        )

        raw_updates = payload.model_dump(exclude_unset=True)
        if not raw_updates:
            return _asset_to_response(asset)

        target_group_id = raw_updates.get("owner_group_id") or raw_updates.get("owner_team_id")
        if target_group_id is not None:
            await self._verify_group_write_access(
                owner_group_id=target_group_id,
                principal=principal,
                ip_address=ip_address,
            )
            raw_updates["owner_group_id"] = target_group_id
            raw_updates.pop("owner_team_id", None)

        if "name" in raw_updates and raw_updates["name"] and raw_updates["name"] != asset.name:
            duplicate = await self._asset_repo.get_active_by_name_in_tenant(
                tenant_id=principal.tenant_id,
                name=raw_updates["name"],
            )
            if duplicate is not None and duplicate.id != asset.id:
                raise ConflictError(
                    f"An active asset named '{raw_updates['name']}' already exists."
                )

        normalized_updates: dict[str, Any] = {}
        audit_diff: dict[str, dict[str, Any]] = {}
        for field_name, new_val in raw_updates.items():
            serialized_new = (
                new_val.value if isinstance(new_val, AssetType | Environment) else new_val
            )
            old_val = getattr(asset, field_name)
            if old_val != serialized_new:
                normalized_updates[field_name] = serialized_new
                audit_diff[field_name] = {
                    "from": str(old_val) if isinstance(old_val, UUID) else old_val,
                    "to": (
                        str(serialized_new) if isinstance(serialized_new, UUID) else serialized_new
                    ),
                }

        if not normalized_updates:
            return _asset_to_response(asset)

        updated = await self._asset_repo.update_asset(asset, normalized_updates)

        recomputed_findings = 0
        if self._enrichment_repo is not None and (
            "criticality" in normalized_updates or "internet_exposed" in normalized_updates
        ):
            recomputed_findings = await self._enrichment_repo.recompute_findings_risk(
                tenant_id=principal.tenant_id,
                asset_id=updated.id,
            )

        audit_details: dict[str, Any] = {"name": updated.name, "changes": audit_diff}
        if recomputed_findings > 0:
            audit_details["recomputed_findings_count"] = recomputed_findings

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="asset.updated",
            target_type="asset",
            target_id=str(updated.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details=audit_details,
        )
        return _asset_to_response(updated)

    async def soft_delete_asset(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetDeleteResponse:
        asset = await self._asset_repo.get_by_id(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if asset is None:
            raise NotFoundError("Asset not found.")

        await enforce_object_access_with_audit(
            principal,
            asset,
            target_type="asset",
            target_id=str(asset_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        if self._agent_repo is not None:
            blocking_agents = await self._agent_repo.list_non_decommissioned_agents_for_asset(
                tenant_id=principal.tenant_id,
                asset_id=asset.id,
            )
            if blocking_agents:
                raise ConflictError(
                    f"Asset has {len(blocking_agents)} enrolled agent(s) not yet decommissioned. "
                    "Decommission all enrolled agents before deleting this asset."
                )

        deleted = await self._asset_repo.soft_delete_asset(asset)
        assert deleted.deleted_at is not None

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="asset.deleted",
            target_type="asset",
            target_id=str(deleted.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "name": deleted.name,
                "owner_group_id": str(deleted.owner_group_id),
                "soft_deleted": True,
            },
        )
        return AssetDeleteResponse(id=deleted.id, deleted=True, deleted_at=deleted.deleted_at)

    async def bulk_soft_delete(
        self,
        *,
        asset_ids: list[UUID],
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetBulkDeleteResponse:
        """Bulk soft-delete assets strictly inside caller's tenant and group scope."""
        deduped_ids = list(dict.fromkeys(asset_ids))
        group_scope = None if principal.is_tenant_admin else principal.group_ids
        blocked_set: set[UUID] = set()
        if self._agent_repo is not None and deduped_ids:
            blocked_set = await self._agent_repo.list_non_decommissioned_asset_ids(
                tenant_id=principal.tenant_id,
                asset_ids=deduped_ids,
            )
        eligible_ids = [aid for aid in deduped_ids if aid not in blocked_set]
        deleted_ids = (
            await self._asset_repo.bulk_soft_delete(
                tenant_id=principal.tenant_id,
                asset_ids=eligible_ids,
                group_scope=group_scope,
            )
            if eligible_ids
            else []
        )
        deleted_set = set(deleted_ids)
        blocked_ids = [aid for aid in deduped_ids if aid in blocked_set]
        not_found_ids = [
            aid for aid in deduped_ids if aid not in deleted_set and aid not in blocked_set
        ]

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="asset.bulk_deleted",
            target_type="asset",
            target_id=None,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "requested_count": len(deduped_ids),
                "deleted_count": len(deleted_ids),
                "blocked_count": len(blocked_ids),
                "not_found_count": len(not_found_ids),
            },
        )
        return AssetBulkDeleteResponse(
            deleted_ids=deleted_ids,
            deleted_count=len(deleted_ids),
            not_found_ids=not_found_ids,
            blocked_ids=blocked_ids,
        )

    async def import_csv(
        self,
        *,
        raw_bytes: bytes,
        principal: Principal,
        ip_address: str | None = None,
    ) -> CsvImportResult:
        if len(raw_bytes) == 0:
            raise KavachError(
                code="INVALID_CSV",
                message="Uploaded CSV file is empty.",
                status_code=400,
            )
        if len(raw_bytes) > MAX_CSV_BYTES:
            raise KavachError(
                code="CSV_TOO_LARGE",
                message="CSV upload exceeds the maximum 2 MiB size limit.",
                status_code=413,
            )

        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise KavachError(
                code="INVALID_CSV_ENCODING",
                message="CSV file must be valid UTF-8 text.",
                status_code=400,
            ) from exc

        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise KavachError(
                code="INVALID_CSV",
                message="CSV header row is missing.",
                status_code=400,
            )

        headers = {h.strip().lower() for h in reader.fieldnames if h}
        required_base = {"name", "type", "environment"}
        missing_base = sorted(required_base - headers)
        if missing_base:
            raise KavachError(
                code="MISSING_CSV_HEADERS",
                message=f"CSV is missing required column(s): {', '.join(missing_base)}.",
                status_code=422,
            )
        group_columns = {"owner_team_id", "owner_team_slug", "owner_group_id", "owner_group_slug"}
        if not (headers & group_columns):
            raise KavachError(
                code="MISSING_CSV_HEADERS",
                message="CSV must include 'owner_group_id', 'owner_group_slug', 'owner_team_id', or 'owner_team_slug'.",
                status_code=422,
            )

        # Preload groups strictly inside caller's tenant for O(1) lookup by ID or slug
        tenant_groups = await self._iam_repo.list_groups_for_tenant(
            tenant_id=principal.tenant_id,
            group_ids=None,
        )
        groups_by_id = {g.id: g for g in tenant_groups}
        groups_by_slug = {g.slug.lower(): g for g in tenant_groups}

        created_ids: list[UUID] = []
        errors: list[CsvImportRowError] = []
        seen_names: set[str] = set()
        total_rows = 0

        for idx, raw_row in enumerate(reader, start=2):
            row = {
                (k.strip().lower() if k else ""): (v.strip() if isinstance(v, str) else "")
                for k, v in raw_row.items()
            }
            if not any(row.values()):
                continue

            total_rows += 1
            if total_rows > MAX_CSV_ROWS:
                raise KavachError(
                    code="CSV_ROW_LIMIT_EXCEEDED",
                    message=f"CSV import supports at most {MAX_CSV_ROWS} rows per batch.",
                    status_code=422,
                )

            raw_name = row.get("name") or None

            # Resolve owner group strictly inside caller's tenant
            resolved_group_id: UUID | None = None
            raw_group_id = row.get("owner_group_id") or row.get("owner_team_id", "")
            raw_group_slug = (row.get("owner_group_slug") or row.get("owner_team_slug", "")).lower()

            if raw_group_id:
                try:
                    parsed_gid = UUID(raw_group_id)
                except ValueError:
                    errors.append(
                        CsvImportRowError(
                            row_number=idx,
                            field="owner_team_id",
                            message="owner_team_id is not a valid UUID.",
                            raw_name=raw_name,
                        )
                    )
                    continue
                if parsed_gid not in groups_by_id:
                    errors.append(
                        CsvImportRowError(
                            row_number=idx,
                            field="owner_team_id",
                            message="Group not found in your tenant.",
                            raw_name=raw_name,
                        )
                    )
                    continue
                resolved_group_id = parsed_gid
            elif raw_group_slug:
                group_match = groups_by_slug.get(raw_group_slug)
                if group_match is None:
                    errors.append(
                        CsvImportRowError(
                            row_number=idx,
                            field="owner_team_slug",
                            message=f"Group slug '{raw_group_slug}' not found in your tenant.",
                            raw_name=raw_name,
                        )
                    )
                    continue
                resolved_group_id = group_match.id
            else:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="owner_team_id",
                        message="Either owner_group_id/owner_team_id or slug is required.",
                        raw_name=raw_name,
                    )
                )
                continue

            matched_group = groups_by_id[resolved_group_id]
            if not principal.has_group_write_role(
                resolved_group_id,
                domain_id=getattr(matched_group, "domain_id", None),
            ):
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="owner_team_id",
                        message="You are not authorized to import assets into this group.",
                        raw_name=raw_name,
                    )
                )
                continue

            try:
                crit_raw = row.get("criticality", "")
                criticality = int(crit_raw) if crit_raw != "" else 3
            except ValueError:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="criticality",
                        message="criticality must be an integer between 1 and 5.",
                        raw_name=raw_name,
                    )
                )
                continue

            try:
                internet_exposed = _parse_bool_cell(row.get("internet_exposed"))
            except ValueError as exc:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="internet_exposed",
                        message=str(exc),
                        raw_name=raw_name,
                    )
                )
                continue

            try:
                tags = _parse_tags_cell(row.get("tags"))
            except (ValueError, json.JSONDecodeError) as exc:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="tags",
                        message=f"Invalid tags value: {exc}",
                        raw_name=raw_name,
                    )
                )
                continue

            try:
                validated = AssetCreateRequest(
                    name=row.get("name", ""),
                    type=row.get("type", "").lower(),  # type: ignore[arg-type]
                    hostname=row.get("hostname") or None,
                    ip=row.get("ip") or None,
                    environment=row.get("environment", "").lower(),  # type: ignore[arg-type]
                    criticality=criticality,
                    internet_exposed=internet_exposed,
                    owner_group_id=resolved_group_id,
                    tags=tags,
                )
            except ValidationError as exc:
                first = exc.errors()[0]
                loc = ".".join(str(p) for p in first.get("loc", ("row",)))
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field=loc,
                        message=str(first.get("msg", "Validation error.")),
                        raw_name=raw_name,
                    )
                )
                continue

            lowered_name = validated.name.lower()
            if lowered_name in seen_names:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="name",
                        message=f"Duplicate asset name '{validated.name}' inside CSV batch.",
                        raw_name=validated.name,
                    )
                )
                continue

            existing = await self._asset_repo.get_active_by_name_in_tenant(
                tenant_id=principal.tenant_id,
                name=validated.name,
            )
            if existing is not None:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="name",
                        message=f"Active asset '{validated.name}' already exists.",
                        raw_name=validated.name,
                    )
                )
                continue

            assert validated.owner_group_id is not None
            created = await self._asset_repo.create_asset(
                tenant_id=principal.tenant_id,
                owner_group_id=validated.owner_group_id,
                name=validated.name,
                asset_type=validated.type.value,
                hostname=validated.hostname,
                ip=validated.ip,
                environment=validated.environment.value,
                criticality=validated.criticality,
                internet_exposed=validated.internet_exposed,
                tags=validated.tags,
            )
            seen_names.add(lowered_name)
            created_ids.append(created.id)

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="asset.bulk_imported",
            target_type="asset",
            target_id=None,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "total_rows": total_rows,
                "created_count": len(created_ids),
                "failed_count": len(errors),
            },
        )

        return CsvImportResult(
            total_rows=total_rows,
            created_count=len(created_ids),
            failed_count=len(errors),
            created_ids=created_ids,
            errors=errors,
        )

    async def _verify_group_write_access(
        self,
        *,
        owner_group_id: UUID,
        principal: Principal,
        ip_address: str | None,
    ) -> None:
        # Tenant-scoped lookup: cross-tenant group UUIDs return 404 (no enumeration!)
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=owner_group_id,
        )
        if group is None:
            raise NotFoundError("Owner group was not found in your tenant.")

        if not principal.has_group_write_role(
            owner_group_id,
            domain_id=getattr(group, "domain_id", None),
        ):
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="group",
                target_id=str(owner_group_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_group_idor", "caller_role": principal.role.value},
            )
            raise AuthorizationError(
                "You can only manage assets belonging to your assigned groups."
            )

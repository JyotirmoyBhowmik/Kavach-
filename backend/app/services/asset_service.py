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
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.asset import Asset, AssetType, Environment
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.asset import (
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
    return AssetResponse(
        id=asset.id,
        organization_id=asset.organization_id,
        owner_team_id=asset.owner_team_id,
        name=asset.name,
        type=AssetType(asset.type),
        hostname=asset.hostname,
        ip=asset.ip,
        environment=Environment(asset.environment),
        criticality=asset.criticality,
        internet_exposed=asset.internet_exposed,
        tags={str(k): str(v) for k, v in (asset.tags or {}).items()},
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
    """Business logic for Assets CRUD, filtering/sorting, CSV import, IDOR enforcement, and audit logs."""

    def __init__(
        self,
        *,
        asset_repo: AssetRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._asset_repo = asset_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo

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
    ) -> AssetListResponse:
        team_scope = None if principal.role in (Role.ADMIN, Role.AUDITOR) else principal.team_ids
        rows, total = await self._asset_repo.list_assets(
            organization_id=principal.organization_id,
            team_scope=team_scope,
            asset_type=asset_type.value if asset_type else None,
            environment=environment.value if environment else None,
            criticality=criticality,
            internet_exposed=internet_exposed,
            owner_team_id=owner_team_id,
            tag_key=tag_key.strip() if tag_key and tag_key.strip() else None,
            tag_value=tag_value.strip() if tag_value and tag_value.strip() else None,
            search=search,
            sort_by=sort_by,
            sort_dir=sort_dir,
            page=page,
            page_size=page_size,
        )
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        return AssetListResponse(
            items=[_asset_to_response(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
        )

    async def get_asset(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetResponse:
        asset = await self._asset_repo.get_by_id(asset_id)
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
        await self._verify_team_write_access(
            owner_team_id=payload.owner_team_id,
            principal=principal,
            ip_address=ip_address,
        )

        duplicate = await self._asset_repo.get_active_by_name_in_org(
            organization_id=principal.organization_id,
            name=payload.name,
        )
        if duplicate is not None:
            raise ConflictError(f"An active asset named '{payload.name}' already exists.")

        created = await self._asset_repo.create_asset(
            organization_id=principal.organization_id,
            owner_team_id=payload.owner_team_id,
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
            organization_id=principal.organization_id,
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
                "owner_team_id": str(created.owner_team_id),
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
        asset = await self._asset_repo.get_by_id(asset_id)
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

        raw_updates = payload.model_dump(exclude_unset=True)
        if not raw_updates:
            return _asset_to_response(asset)

        if "owner_team_id" in raw_updates and raw_updates["owner_team_id"] is not None:
            await self._verify_team_write_access(
                owner_team_id=raw_updates["owner_team_id"],
                principal=principal,
                ip_address=ip_address,
            )

        if "name" in raw_updates and raw_updates["name"] and raw_updates["name"] != asset.name:
            duplicate = await self._asset_repo.get_active_by_name_in_org(
                organization_id=principal.organization_id,
                name=raw_updates["name"],
            )
            if duplicate is not None and duplicate.id != asset.id:
                raise ConflictError(f"An active asset named '{raw_updates['name']}' already exists.")

        normalized_updates: dict[str, Any] = {}
        audit_diff: dict[str, dict[str, Any]] = {}
        for field_name, new_val in raw_updates.items():
            serialized_new = new_val.value if isinstance(new_val, (AssetType, Environment)) else new_val
            old_val = getattr(asset, field_name)
            if old_val != serialized_new:
                normalized_updates[field_name] = serialized_new
                audit_diff[field_name] = {
                    "from": str(old_val) if isinstance(old_val, UUID) else old_val,
                    "to": str(serialized_new) if isinstance(serialized_new, UUID) else serialized_new,
                }

        if not normalized_updates:
            return _asset_to_response(asset)

        updated = await self._asset_repo.update_asset(asset, normalized_updates)

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="asset.updated",
            target_type="asset",
            target_id=str(updated.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"name": updated.name, "changes": audit_diff},
        )
        return _asset_to_response(updated)

    async def soft_delete_asset(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetDeleteResponse:
        asset = await self._asset_repo.get_by_id(asset_id)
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

        deleted = await self._asset_repo.soft_delete_asset(asset)
        assert deleted.deleted_at is not None

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="asset.deleted",
            target_type="asset",
            target_id=str(deleted.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "name": deleted.name,
                "owner_team_id": str(deleted.owner_team_id),
                "soft_deleted": True,
            },
        )
        return AssetDeleteResponse(id=deleted.id, deleted=True, deleted_at=deleted.deleted_at)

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
        if "owner_team_id" not in headers and "owner_team_slug" not in headers:
            raise KavachError(
                code="MISSING_CSV_HEADERS",
                message="CSV must include either 'owner_team_id' or 'owner_team_slug'.",
                status_code=422,
            )

        # Preload organization teams once for O(1) lookup by ID or slug
        org_teams = await self._iam_repo.list_teams_for_organization(
            organization_id=principal.organization_id,
            team_ids=None,
        )
        teams_by_id = {t.id: t for t in org_teams}
        teams_by_slug = {t.slug.lower(): t for t in org_teams}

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

            # Resolve owner team
            resolved_team_id: UUID | None = None
            raw_team_id = row.get("owner_team_id", "")
            raw_team_slug = row.get("owner_team_slug", "").lower()

            if raw_team_id:
                try:
                    parsed_tid = UUID(raw_team_id)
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
                if parsed_tid not in teams_by_id:
                    errors.append(
                        CsvImportRowError(
                            row_number=idx,
                            field="owner_team_id",
                            message="Team not found in your organization.",
                            raw_name=raw_name,
                        )
                    )
                    continue
                resolved_team_id = parsed_tid
            elif raw_team_slug:
                team_match = teams_by_slug.get(raw_team_slug)
                if team_match is None:
                    errors.append(
                        CsvImportRowError(
                            row_number=idx,
                            field="owner_team_slug",
                            message=f"Team slug '{raw_team_slug}' not found in your organization.",
                            raw_name=raw_name,
                        )
                    )
                    continue
                resolved_team_id = team_match.id
            else:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="owner_team_id",
                        message="Either owner_team_id or owner_team_slug is required.",
                        raw_name=raw_name,
                    )
                )
                continue

            if principal.role != Role.ADMIN and resolved_team_id not in principal.team_ids:
                errors.append(
                    CsvImportRowError(
                        row_number=idx,
                        field="owner_team_id",
                        message="You are not authorized to import assets into this team.",
                        raw_name=raw_name,
                    )
                )
                continue

            # Parse criticality, boolean, and tags cleanly before Pydantic validation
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
                    owner_team_id=resolved_team_id,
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

            existing = await self._asset_repo.get_active_by_name_in_org(
                organization_id=principal.organization_id,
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

            created = await self._asset_repo.create_asset(
                organization_id=principal.organization_id,
                owner_team_id=validated.owner_team_id,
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
            organization_id=principal.organization_id,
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

    async def _verify_team_write_access(
        self,
        *,
        owner_team_id: UUID,
        principal: Principal,
        ip_address: str | None,
    ) -> None:
        team = await self._iam_repo.get_team_by_id(owner_team_id)
        if team is None or team.organization_id != principal.organization_id:
            if team is not None and team.organization_id != principal.organization_id:
                await self._audit_repo.create_event(
                    organization_id=principal.organization_id,
                    actor_user_id=principal.user_id,
                    actor_email=principal.email,
                    action="permission.denied",
                    target_type="team",
                    target_id=str(owner_team_id),
                    request_id=request_id_ctx.get(),
                    ip_address=ip_address,
                    outcome="denied",
                    details={"reason": "cross_organization_idor", "caller_role": principal.role.value},
                )
                raise AuthorizationError("Cannot assign an asset to a team outside your organization.")
            raise NotFoundError("Owner team was not found in your organization.")

        if principal.role != Role.ADMIN and owner_team_id not in principal.team_ids:
            await self._audit_repo.create_event(
                organization_id=principal.organization_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="team",
                target_id=str(owner_team_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_team_idor", "caller_role": principal.role.value},
            )
            raise AuthorizationError("You can only manage assets belonging to your assigned teams.")

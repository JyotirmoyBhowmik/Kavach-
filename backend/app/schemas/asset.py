from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.asset import AssetType, Environment

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
_TAG_KEY_RE = re.compile(r"^[a-zA-Z0-9_.:/-]{1,64}$")


def _validate_optional_hostname(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if not _HOSTNAME_RE.match(cleaned):
        raise ValueError("Hostname must be a valid RFC-1123 DNS name.")
    return cleaned


def _validate_optional_ip(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError("IP must be a valid IPv4 or IPv6 address.") from exc
    return str(parsed)


def _validate_tags(value: dict[str, str]) -> dict[str, str]:
    if len(value) > 30:
        raise ValueError("An asset can have at most 30 tags.")
    cleaned: dict[str, str] = {}
    for raw_key, raw_val in value.items():
        key = raw_key.strip()
        val = str(raw_val).strip()
        if not _TAG_KEY_RE.match(key):
            raise ValueError(
                f"Tag key '{key}' contains invalid characters (allowed: letters, digits, _ . : / -)."
            )
        if len(val) > 128:
            raise ValueError(f"Tag value for '{key}' exceeds 128 characters.")
        cleaned[key] = val
    return cleaned


class AssetSortField(StrEnum):
    """Allowlisted sortable fields for GET /api/v1/assets."""

    NAME = "name"
    TYPE = "type"
    ENVIRONMENT = "environment"
    CRITICALITY = "criticality"
    INTERNET_EXPOSED = "internet_exposed"
    CREATED_AT = "created_at"
    UPDATED_AT = "updated_at"


class SortDirection(StrEnum):
    ASC = "asc"
    DESC = "desc"


class AssetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=160)
    type: AssetType
    hostname: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=45)
    environment: Environment
    criticality: int = Field(ge=1, le=5, default=3)
    internet_exposed: bool = False
    owner_team_id: UUID | None = None
    owner_group_id: UUID | None = None
    tags: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _resolve_owner_group(self) -> AssetCreateRequest:
        resolved = self.owner_group_id or self.owner_team_id
        if resolved is None:
            raise ValueError("Either owner_group_id or owner_team_id is required.")
        self.owner_group_id = resolved
        self.owner_team_id = resolved
        return self

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters.")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        return _validate_optional_hostname(value)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        return _validate_optional_ip(value)

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, value: dict[str, str]) -> dict[str, str]:
        return _validate_tags(value)


class AssetUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=160)
    type: AssetType | None = None
    hostname: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=45)
    environment: Environment | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    internet_exposed: bool | None = None
    owner_team_id: UUID | None = None
    owner_group_id: UUID | None = None
    tags: dict[str, str] | None = None

    @model_validator(mode="before")
    @classmethod
    def _sync_group_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "owner_group_id" in data and "owner_team_id" not in data:
            copied = dict(data)
            copied["owner_team_id"] = copied["owner_group_id"]
            return copied
        return data

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters.")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        return _validate_optional_hostname(value)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        return _validate_optional_ip(value)

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        return _validate_tags(value)


class AssetResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    organization_id: UUID
    owner_group_id: UUID
    owner_team_id: UUID
    name: str
    type: AssetType
    hostname: str | None
    ip: str | None
    environment: Environment
    criticality: int
    internet_exposed: bool
    tags: dict[str, str]
    last_inventory_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class AssetListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AssetResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    next_cursor: str | None = None
    has_more: bool = False


class AssetDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    deleted: bool = True
    deleted_at: datetime


class AssetBulkDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: list[UUID] = Field(min_length=1, max_length=200)


class AssetBulkDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deleted_ids: list[UUID]
    deleted_count: int
    not_found_ids: list[UUID]
    blocked_ids: list[UUID] = Field(default_factory=list)


class CsvImportRowError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    row_number: int
    field: str
    message: str
    raw_name: str | None = None


class CsvImportResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_rows: int
    created_count: int
    failed_count: int
    created_ids: list[UUID]
    errors: list[CsvImportRowError]

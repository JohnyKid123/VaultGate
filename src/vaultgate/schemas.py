"""Pydantic v2 request and response models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from vaultgate.auth import PERMISSIONS
from vaultgate.paths import PathError, normalize_path, normalize_prefix

PermissionName = Literal["read", "write", "rotate", "admin"]


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HealthResponse(APIModel):
    status: str
    service: str
    version: str


class SecretWriteRequest(APIModel):
    path: str
    value: str = Field(min_length=1, max_length=65536)
    tags: dict[str, str] = Field(default_factory=dict)

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        try:
            return normalize_path(value)
        except PathError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 32:
            raise ValueError("at most 32 tags are allowed")
        for key, item in value.items():
            if not key or len(key) > 64 or len(item) > 256:
                raise ValueError("tag keys and values exceed allowed length")
        return value


class SecretRollbackRequest(APIModel):
    path: str
    version: int = Field(ge=1)

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        try:
            return normalize_path(value)
        except PathError as exc:
            raise ValueError(str(exc)) from exc


class SecretTagsRequest(APIModel):
    path: str
    tags: dict[str, str]

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        try:
            return normalize_path(value)
        except PathError as exc:
            raise ValueError(str(exc)) from exc


class SecretMetadata(APIModel):
    path: str
    current_version: int
    tags: dict[str, Any]
    deleted: bool
    created_at: datetime
    updated_at: datetime


class SecretReadResponse(SecretMetadata):
    version: int
    value: str


class SecretVersionInfo(APIModel):
    version: int
    kek_version: int
    created_at: datetime
    created_by: str


class SecretWriteResponse(APIModel):
    path: str
    version: int
    tags: dict[str, Any]
    created_at: datetime


class LeaseCreateRequest(APIModel):
    namespace_prefix: str = "*"
    permissions: list[PermissionName] = Field(min_length=1)
    ttl_seconds: int | None = Field(default=None, ge=1)

    @field_validator("namespace_prefix")
    @classmethod
    def _prefix(cls, value: str) -> str:
        try:
            return normalize_prefix(value)
        except PathError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("permissions")
    @classmethod
    def _permissions(cls, value: list[PermissionName]) -> list[PermissionName]:
        unique = list(dict.fromkeys(value))
        unknown = [item for item in unique if item not in PERMISSIONS]
        if unknown:
            raise ValueError(f"unknown permissions: {unknown}")
        return unique


class LeaseRenewRequest(APIModel):
    ttl_seconds: int | None = Field(default=None, ge=1)


class LeaseCreatedResponse(APIModel):
    id: str
    token: str
    namespace_prefix: str
    permissions: list[str]
    expires_at: datetime
    created_at: datetime


class LeaseResponse(APIModel):
    id: str
    namespace_prefix: str
    permissions: list[str]
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime
    created_by: str
    renewed_at: datetime | None
    active: bool


class KeyStatusResponse(APIModel):
    active_kek_version: int
    kek_versions: list[int]
    secret_versions: int


class RotationReportResponse(APIModel):
    id: str
    from_kek_version: int
    to_kek_version: int
    rewrapped_count: int
    status: str
    actor: str
    started_at: datetime
    completed_at: datetime
    details: dict[str, Any]


class AuditEntryResponse(APIModel):
    seq: int
    prev_hash: str
    entry_hash: str
    action: str
    actor: str
    resource: str
    outcome: str
    details: dict[str, Any]
    created_at: datetime


class AuditVerifyResponse(APIModel):
    valid: bool
    checked: int
    head_hash: str | None = None
    broken_at: int | None = None
    reason: str | None = None

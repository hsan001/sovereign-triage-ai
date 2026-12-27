"""Pydantic v2 OCSF v1.10.0 telemetry models and DLQ record schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

OCSF_VERSION = "1.10.0"

SeverityId = Literal[0, 1, 2, 3, 4, 5, 6, 99]
StatusId = Literal[0, 1, 2, 99]
ProcessActivityId = Literal[0, 1, 2, 3, 4, 5, 99]
FileActivityId = Literal[0, 1, 2, 3, 4, 5, 6, 14, 99]
NetworkActivityId = Literal[0, 1, 2, 3, 4, 5, 6, 99]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _StrictOcsfModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OcsfHash(_StrictOcsfModel):
    algorithm_id: Literal[3] = 3  # SHA-256 in OCSF v1.10.0
    value: Sha256Hex


class OcsfFile(_StrictOcsfModel):
    name: str = Field(min_length=1)
    path: str = Field(min_length=1)
    parent_folder: str | None = None
    type_id: int = Field(default=1, ge=0)
    uid: str | None = None
    hashes: list[OcsfHash] = Field(default_factory=list)


class OcsfUser(_StrictOcsfModel):
    name: str = Field(min_length=1)
    uid: str | None = None
    domain: str | None = None
    session_id: str | None = None


class OcsfProcess(_StrictOcsfModel):
    uid: str = Field(min_length=1)
    pid: int = Field(ge=0)
    name: str = Field(min_length=1)
    cmd_line: str | None = None
    file: OcsfFile | None = None


class OcsfActor(_StrictOcsfModel):
    user: OcsfUser | None = None
    process: OcsfProcess | None = None


class OcsfOs(_StrictOcsfModel):
    type: Literal["Windows", "Linux"]
    type_id: Literal[100, 200]


class OcsfDevice(_StrictOcsfModel):
    hostname: str = Field(min_length=1)
    os: OcsfOs


class OcsfEndpoint(_StrictOcsfModel):
    ip: str | None = None
    port: int | None = Field(default=None, ge=0, le=65535)
    domain: str | None = None


class OcsfConnectionInfo(_StrictOcsfModel):
    protocol_name: str = Field(min_length=1)
    protocol_num: int | None = Field(default=None, ge=0, le=255)
    direction_id: Literal[0, 1, 2, 3, 99] = 0


class OcsfProduct(_StrictOcsfModel):
    name: str = Field(min_length=1)
    vendor_name: str = Field(min_length=1)


class OcsfMetadata(_StrictOcsfModel):
    version: Literal["1.10.0"] = OCSF_VERSION
    product: OcsfProduct
    log_name: str = Field(min_length=1)
    log_provider: str = Field(min_length=1)
    event_code: str = Field(min_length=1)
    original_time: str = Field(min_length=1)


class OcsfBaseEvent(_StrictOcsfModel):
    ocsf_version: Literal["1.10.0"] = OCSF_VERSION
    category_uid: int = Field(ge=0)
    class_uid: int = Field(ge=0)
    activity_id: int = Field(ge=0)
    type_uid: int = Field(ge=0)
    severity_id: SeverityId
    status_id: StatusId = 1
    event_time: datetime
    time: int = Field(ge=0)
    raw_sha256: Sha256Hex
    metadata: OcsfMetadata
    device: OcsfDevice
    actor: OcsfActor = Field(default_factory=OcsfActor)

    @field_validator("event_time")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _check_type_uid(self) -> OcsfBaseEvent:
        expected = self.class_uid * 100 + self.activity_id
        if self.type_uid != expected:
            raise ValueError(f"type_uid {self.type_uid} does not match class_uid*100+activity_id ({expected})")
        return self


class OcsfProcessActivity(OcsfBaseEvent):
    category_uid: Literal[1] = 1
    class_uid: Literal[1007] = 1007
    activity_id: ProcessActivityId
    process: OcsfProcess


class OcsfFileSystemActivity(OcsfBaseEvent):
    category_uid: Literal[1] = 1
    class_uid: Literal[1001] = 1001
    activity_id: FileActivityId
    file: OcsfFile


class OcsfNetworkActivity(OcsfBaseEvent):
    category_uid: Literal[4] = 4
    class_uid: Literal[4001] = 4001
    activity_id: NetworkActivityId
    src_endpoint: OcsfEndpoint
    dst_endpoint: OcsfEndpoint
    connection_info: OcsfConnectionInfo


OcsfEvent = Union[OcsfProcessActivity, OcsfFileSystemActivity, OcsfNetworkActivity]


class DlqRecord(_StrictOcsfModel):
    """Validated dead-letter queue record safe for PostgreSQL TEXT + BYTEA storage."""

    source_type: str = Field(min_length=1, max_length=64)
    stream_id: str | None = None
    sha256_hash: Sha256Hex
    raw_payload: str
    raw_bytes: bytes
    error_code: str = Field(min_length=1, max_length=64)
    error_detail: str = Field(min_length=1, max_length=1024)
    retry_count: int = Field(default=0, ge=0)

    @field_validator("stream_id")
    @classmethod
    def _normalize_empty_stream_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

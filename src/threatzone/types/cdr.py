"""CDR (Content Disarm and Reconstruction) result type definitions.

Mirrors the `cdr.response.dto.ts` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CdrAction = Literal["removed", "sanitized", "skipped"] | str


class CdrSanitizedFileInfoDetail(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    name: str | None = None
    action: CdrAction | None = None
    data: list[str] | dict[str, object] | str | None = None
    count: int | None = None
    sha256: list[str] | None = None
    description: str | None = None
    file_name: str | None = Field(default=None, alias="fileName")
    details: list[CdrSanitizedFileInfoDetail] = Field(default_factory=list)


class CdrSanitizedFileInfo(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    description: str | None = None
    file_type: str | None = Field(default=None, alias="fileType")
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Size of the sanitized file in bytes."""
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    name: str | None = None
    download_link: str | None = Field(default=None, alias="downloadLink")
    """Path of the route that downloads the sanitized file."""
    details: list[CdrSanitizedFileInfoDetail] = Field(default_factory=list)


class CdrResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    submission: str
    status: str
    sanitized: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    sanitized_file_info: CdrSanitizedFileInfo | None = Field(
        default=None, alias="sanitizedFileInfo"
    )
    elapsed_seconds: float | None = Field(default=None, alias="elapsedSeconds")
    """CDR processing time in seconds. ``None`` when the engine did not report it."""

"""Signature check type definitions.

Mirrors the `signature-check.response.dto.ts` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from .common import ListEnvelopeFields


class SignatureCheckCertificate(BaseModel):
    """One certificate of a signer or counter-signer chain."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    issuer: str | None = None
    valid_from: datetime | None = Field(default=None, alias="validFrom")
    valid_to: datetime | None = Field(default=None, alias="validTo")
    valid_usage: str | None = Field(default=None, alias="validUsage")
    algorithm: str | None = None
    thumbprint: str | None = None
    serial_number: str | None = Field(default=None, alias="serialNumber")
    status: str | None = None


class SignatureCheckData(BaseModel):
    """Authenticode signature facts of one artifact."""

    model_config = ConfigDict(populate_by_name=True)

    signed: bool = False
    """``True`` when the file has a signature."""
    verified: bool = False
    """``True`` when the signature verified."""
    verify_description: str | None = Field(default=None, alias="verifyDescription")
    publisher: str | None = None
    company: str | None = None
    description: str | None = None
    product: str | None = None
    prod_version: str | None = Field(default=None, alias="prodVersion")
    file_version: str | None = Field(default=None, alias="fileVersion")
    binary_version: str | None = Field(default=None, alias="binaryVersion")
    original_name: str | None = Field(default=None, alias="originalName")
    internal_name: str | None = Field(default=None, alias="internalName")
    copyright: str | None = None
    comments: str | None = None
    date_signed: datetime | None = Field(default=None, alias="dateSigned")
    verification_time: datetime | None = Field(default=None, alias="verificationTime")
    signers: list[SignatureCheckCertificate] = Field(default_factory=list)
    counter_signers: list[SignatureCheckCertificate] = Field(
        default_factory=list, alias="counterSigners"
    )
    tags: list[str] = Field(default_factory=list)


class SignatureCheckResult(BaseModel):
    """A single signature check result for an artifact."""

    model_config = ConfigDict(populate_by_name=True)

    artifact_id: str = Field(alias="artifactId")
    """ID of the artifact that the check applies to."""
    data: SignatureCheckData


class SignatureCheckResponse(ListEnvelopeFields):
    """Signature check results in the list envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[SignatureCheckResult]

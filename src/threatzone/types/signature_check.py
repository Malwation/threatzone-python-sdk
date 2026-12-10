"""Signature check type definitions.

Mirrors the `signature-check.response.dto.ts` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .common import ListEnvelopeFields

SignatureVerificationStatus = (
    Literal[
        "verified",
        "unsigned",
        "invalid_signature",
        "revoked_certificate",
        "expired_certificate",
        "self_signed_certificate",
        "untrusted_certificate",
        "not_verified",
        "failed",
        "unknown",
    ]
    | str
)
"""Result of the signature verification. A newer server can send another value."""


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

    signed: bool | None = None
    """``True`` when the file carries a digital signature, also when the signature is not
    valid, and always when the engine sent signer certificates. ``None`` when the response has
    no value."""
    verified: bool | None = None
    """``True`` only when the engine verified the signature and its certificate chain.
    ``None`` when the response has no value."""
    verification_status: SignatureVerificationStatus | None = Field(
        default=None, alias="verificationStatus"
    )
    """Result of the verification: ``verified``, ``unsigned``, a reason that the verification
    did not pass (``invalid_signature``, ``revoked_certificate``, ``expired_certificate``,
    ``self_signed_certificate``, ``untrusted_certificate``), ``not_verified``, ``failed`` or
    ``unknown``."""
    verify_description: str | None = Field(default=None, alias="verifyDescription")
    publisher: str | None = None
    company: str | None = None
    description: str | None = None
    product: str | None = None
    product_version: str | None = Field(default=None, alias="productVersion")
    file_version: str | None = Field(default=None, alias="fileVersion")
    binary_version: str | None = Field(default=None, alias="binaryVersion")
    original_name: str | None = Field(default=None, alias="originalName")
    internal_name: str | None = Field(default=None, alias="internalName")
    copyright: str | None = None
    comments: str | None = None
    signed_at: datetime | None = Field(default=None, alias="signedAt")
    """Signing time (UTC, to the minute). ``None`` for an unsigned file and when the engine
    recorded no time."""
    verified_at: datetime | None = Field(default=None, alias="verifiedAt")
    """Time of the verification (UTC, to the minute). ``None`` when the engine recorded no
    time."""
    signers: list[SignatureCheckCertificate] = Field(default_factory=list)
    counter_signers: list[SignatureCheckCertificate] = Field(
        default_factory=list, alias="counterSigners"
    )
    tags: list[str] = Field(default_factory=list)


class SignatureCheckResult(BaseModel):
    """A single signature check result for an artifact."""

    model_config = ConfigDict(populate_by_name=True)

    artifact_id: str | None = Field(default=None, alias="artifactId")
    """ID of the artifact that the check applies to. ``None`` when the job has no stored
    artifact."""
    data: SignatureCheckData


class SignatureCheckResponse(ListEnvelopeFields):
    """Signature check results in the list envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[SignatureCheckResult]

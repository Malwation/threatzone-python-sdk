"""EML analysis type definitions.

Mirrors the `EmlAnalysisDto` family from the `indicators.response.dto.ts`
DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from .common import NullableStrMap


class EmlAnalysisHeaders(BaseModel):
    """Parsed email headers."""

    model_config = ConfigDict(populate_by_name=True)

    message_id: str | None = Field(default=None, alias="messageId")
    subject: str | None = None
    date: str | None = None
    from_email: str | None = Field(default=None, alias="fromEmail")
    to_emails: list[str] = Field(alias="toEmails")
    cc_emails: list[str] = Field(alias="ccEmails")
    bcc_emails: list[str] = Field(alias="bccEmails")


class EmlAnalysisAttachment(BaseModel):
    """An email attachment."""

    model_config = ConfigDict(populate_by_name=True)

    filename: str | None = None
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Attachment size in bytes."""
    extension: str | None = None
    mime_type: str | None = Field(default=None, alias="mimeType")
    hash: NullableStrMap = Field(default_factory=dict)
    """Hashes of the attachment, keyed by algorithm. Empty when the server has none."""
    artifact_id: str | None = Field(default=None, alias="artifactId")
    """``Artifact.id`` of the attachment. ``None`` when the attachment has no artifact."""


class EmlAnalysisQrResult(BaseModel):
    """A QR code detected inside the email body or attachments."""

    model_config = ConfigDict(populate_by_name=True)

    data: str | None = None
    filename: str | None = None


class EmlAuthenticationSpf(BaseModel):
    """SPF result of the email."""

    model_config = ConfigDict(populate_by_name=True)

    result: str | None = None
    """For example ``pass``, ``fail``, ``neutral`` or ``none``."""
    detail: str | None = None
    smtp_mailfrom: str | None = Field(default=None, alias="smtpMailfrom")
    client_ip: str | None = Field(default=None, alias="clientIp")


class EmlAuthenticationDkim(BaseModel):
    """DKIM result of the email."""

    model_config = ConfigDict(populate_by_name=True)

    result: str | None = None
    """For example ``pass``, ``fail``, ``neutral`` or ``none``."""
    detail: str | None = None
    selector: str | None = None
    domain: str | None = None
    algorithm: str | None = None
    signature_expired: bool | None = Field(default=None, alias="signatureExpired")
    expiry_date: str | None = Field(default=None, alias="expiryDate")
    """Expiry date of the signature (RFC 3339 text)."""


class EmlAuthenticationDmarc(BaseModel):
    """DMARC result of the email."""

    model_config = ConfigDict(populate_by_name=True)

    result: str | None = None
    """For example ``pass``, ``fail`` or ``none``."""
    detail: str | None = None
    from_domain: str | None = Field(default=None, alias="fromDomain")
    policy: str | None = None
    """For example ``none``, ``quarantine`` or ``reject``."""
    spf_aligned: bool | None = Field(default=None, alias="spfAligned")
    dkim_aligned: bool | None = Field(default=None, alias="dkimAligned")


class EmlAuthentication(BaseModel):
    """SPF, DKIM and DMARC results of the email."""

    model_config = ConfigDict(populate_by_name=True)

    spf: EmlAuthenticationSpf | None = None
    dkim: EmlAuthenticationDkim | None = None
    dmarc: EmlAuthenticationDmarc | None = None


class EmlLink(BaseModel):
    """One link of the email body."""

    model_config = ConfigDict(populate_by_name=True)

    url: str | None = None
    text: str | None = None


class EmlAnalysis(BaseModel):
    """Parsed analysis of a single .eml artifact."""

    model_config = ConfigDict(populate_by_name=True)

    headers: EmlAnalysisHeaders
    other_headers: dict[str, str] = Field(alias="otherHeaders")
    """Other headers of the email. The keys are the header names as written."""
    attachments: list[EmlAnalysisAttachment]
    qr_results: list[EmlAnalysisQrResult] = Field(alias="qrResults")
    artifact: str = Field(alias="artifact")
    authentication: EmlAuthentication | None = None
    """``None`` when the email has no authentication results."""
    links: list[EmlLink] = Field(default_factory=list)
    """The links of the email body in document order. At most 30."""
    sender_domain: str | None = Field(default=None, alias="senderDomain")
    """The domain of the From address. ``None`` when the email names none."""

"""EML analysis type definitions.

Mirrors the `EmlAnalysisDto` family from the `indicators.response.dto.ts`
DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class EmlAnalysisHeaders(BaseModel):
    """Parsed email headers."""

    model_config = ConfigDict(populate_by_name=True)

    message_id: str = Field(alias="messageId")
    subject: str
    date: str
    from_email: str = Field(alias="fromEmail")
    to_emails: list[str] = Field(alias="toEmails")
    cc_emails: list[str] = Field(alias="ccEmails")
    bcc_emails: list[str] = Field(alias="bccEmails")


class EmlAnalysisAttachment(BaseModel):
    """An email attachment."""

    model_config = ConfigDict(populate_by_name=True)

    filename: str
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Attachment size in bytes."""
    extension: str
    mime_type: str = Field(alias="mimeType")
    hash: dict[str, str]


class EmlAnalysisQrResult(BaseModel):
    """A QR code detected inside the email body or attachments."""

    model_config = ConfigDict(populate_by_name=True)

    data: str
    filename: str


class EmlAnalysis(BaseModel):
    """Parsed analysis of a single .eml artifact."""

    model_config = ConfigDict(populate_by_name=True)

    headers: EmlAnalysisHeaders
    other_headers: dict[str, str] = Field(alias="otherHeaders")
    """Other headers of the email. The keys are the header names as written."""
    attachments: list[EmlAnalysisAttachment]
    qr_results: list[EmlAnalysisQrResult] = Field(alias="qrResults")
    artifact: str = Field(alias="artifact")

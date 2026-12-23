"""Retention availability type definitions."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RetentionCategory = (
    Literal[
        "original_samples",
        "extracted_files",
        "memory_dumps",
        "dynamic_details",
        "static_details",
        "url_details",
        "cdr_details",
        "engine_results",
        "pcap",
        "screenshots",
        "recordings",
        "cdr_files",
        "exports",
        "job_events",
        "engine_logs",
        "network_dns_queries",
        "network_http_requests",
        "network_http_packets",
        "network_threats",
        "network_tcp_udp_packets",
        "network_tcp_udp_requests",
        "network_exfil_requests",
        "ai_reports",
        "raw_sandbox_archive",
        "failure_archives",
        "submission_record",
    ]
    | str
)
"""The kind of data that one retention period covers. A newer server can send another value."""

RetentionState = Literal["available", "expired", "unresolved", "not_produced", "partial"] | str
"""The availability of one category. ``unresolved``: the server cannot tell now. ``partial``: the
items have different states. A newer server can send another value."""

RetentionExpiryReason = Literal["age", "pressure", "deleted", "legacy_cleaner"] | str
"""Why data expired: ``age`` (the retention period ended), ``pressure`` (storage pressure),
``deleted`` (the submission was deleted) or ``legacy_cleaner`` (an older storage cleaner removed
it). A newer server can send another value."""


class RetentionAvailability(BaseModel):
    """The retention availability of one data category of a submission."""

    model_config = ConfigDict(populate_by_name=True)

    category: RetentionCategory
    state: RetentionState
    available: int = 0
    """Number of available items."""
    expired: int = 0
    """Number of expired items."""
    unresolved: int = 0
    """Number of items whose state the server cannot tell now."""
    not_produced: int = Field(default=0, alias="notProduced")
    """Number of items that the analysis did not produce."""
    expires_at: datetime | None = Field(default=None, alias="expiresAt")
    """Earliest time an available item expires. ``None`` when no item has an expiry time."""
    expired_at: datetime | None = Field(default=None, alias="expiredAt")
    """Latest time an item expired. ``None`` when no item expired."""
    expiry_reason: RetentionExpiryReason | None = Field(default=None, alias="expiryReason")
    """Why the items expired. ``None`` when no item expired."""

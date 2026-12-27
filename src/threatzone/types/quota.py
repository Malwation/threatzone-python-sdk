"""Quota group types for ``GET /quota``."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

QuotaGroupName = Literal["create", "status", "read", "list_search", "download", "free"] | str
"""The request groups of the API. Any other string is also accepted, so a group that a newer
server adds does not fail the parse."""


class QuotaMonthly(BaseModel):
    """Monthly window of one group."""

    model_config = ConfigDict(populate_by_name=True)

    limit: int
    """Requests allowed in the UTC month. ``-1`` is unlimited. ``0`` means that the plan
    does not include the group."""
    used: int
    remaining: int
    """Requests left in the month. ``-1`` when the limit is unlimited."""


class QuotaPerMinute(BaseModel):
    """Per-minute window of one group. The window is per API token."""

    model_config = ConfigDict(populate_by_name=True)

    limit: int
    """Requests allowed in one UTC minute for one token. ``-1`` or ``0`` means that the group
    has no per-minute limit."""


class QuotaGroup(BaseModel):
    """Usage and limits of one request group."""

    model_config = ConfigDict(populate_by_name=True)

    group: QuotaGroupName
    monthly: QuotaMonthly | None = None
    """``None`` for a group with no monthly limit (the ``free`` group). The server sends
    ``null``; an absent key parses the same way."""
    per_minute: QuotaPerMinute = Field(alias="perMinute")


class Quota(BaseModel):
    """Response of ``GET /quota``: usage and limits of every request group."""

    model_config = ConfigDict(populate_by_name=True)

    period: str
    """The UTC month of the counters, for example ``2026-12``."""
    resets_at: datetime = Field(alias="resetsAt")
    """Start of the next UTC month. The monthly counters restart then."""
    groups: list[QuotaGroup]

    def group(self, name: str) -> QuotaGroup | None:
        """Return the entry of one group, or ``None`` when the response has no such group."""
        for entry in self.groups:
            if entry.group == name:
                return entry
        return None

"""Live sandbox view type definitions.

Mirrors the ``dynamic-session.response.dto.ts`` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from .common import SessionStateValue


class DynamicSession(BaseModel):
    """State of the live VNC view of the sandbox VM that runs a file submission."""

    model_config = ConfigDict(populate_by_name=True)

    state: SessionStateValue
    """``running`` while the dynamic report is ``in_progress`` and the sandbox VM of the run is
    live, ``unavailable`` before the VM starts and after the run ends."""
    vnc_available: bool = Field(alias="vncAvailable")
    """``True`` when the live view of the VM is up. It does not depend on the caller: a caller
    without access to the view gets ``True`` with ``link`` ``None``."""
    link: str | None = None
    """``wss://`` URL of the live VNC view (RFB over WebSocket). The token in it is a random
    secret for this run, so treat the link as a credential: anyone who has it can open the VM
    while the run is in progress. Only the user who submitted the file and the admins of its
    workspace get it. ``None`` for every other caller and when ``state`` is ``unavailable``."""
    expires_at: datetime | None = Field(default=None, alias="expiresAt")
    """Time when the analysis ends and the VM stops. Extend Time and Human
    Simulation can move it later. ``None`` when the end time is not recorded."""
    remaining_seconds: int | None = Field(default=None, alias="remainingSeconds")
    """Whole seconds left until ``expires_at`` at the time of the response. Never negative.
    ``None`` when the end time is not recorded."""
    extensions_used: int | None = Field(default=None, alias="extensionsUsed")
    """The number of time extensions that the run used."""
    extensions_max: int | None = Field(default=None, alias="extensionsMax")
    """The maximum number of time extensions of the run."""


class SessionState(BaseModel):
    """State of a live session after an extend or stop request."""

    model_config = ConfigDict(populate_by_name=True)

    state: SessionStateValue
    """``stopped`` after a stop request. ``running`` after an extend request."""
    expires_at: datetime = Field(alias="expiresAt")
    """Absolute end of the session. After a stop request it is the stop time."""
    remaining_seconds: int = Field(alias="remainingSeconds")
    """Whole seconds left until ``expires_at`` at the time of the response. Never negative.
    ``0`` after a stop request."""
    extensions_used: int = Field(alias="extensionsUsed")
    """The number of time extensions that the session used."""
    extensions_max: int = Field(alias="extensionsMax")
    """The maximum number of time extensions of the session."""

"""Behaviour event type definitions.

Mirrors the `behaviours.response.dto.ts` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .common import ListEnvelopeFields
from .processes import ProcessRef

BehaviourOs = Literal["windows", "linux", "android", "macos"] | str

BehaviourEventSort = Literal["eventId", "time"]
"""Row order that ``get_behaviours(sort=...)`` asks for."""

BehaviourPageOrder = Literal["eventId", "time", "file"] | str
"""Row order of a returned page. ``file`` is the order of the behaviour file when its event
IDs are not in order."""

BehaviourFacetField = Literal["operation", "type", "processName", "function", "subject"]
"""Event field that ``get_behaviour_facets()`` counts values of."""

BehaviourExitStatus = Literal["succeeded", "failed", "signalled", "unknown"] | str
"""How a process ended. ``failed`` carries a non-zero ``exit_code``."""

BehaviourFieldFilterKey = (
    Literal[
        "path",
        "key",
        "mutex",
        "cmd",
        "status",
        "value",
        "handle",
        "method",
        "function",
        "filename",
        "argv",
        "flags",
        "executable_path",
        "target_path",
        "csflags",
        "file_flag",
        "source",
        "protection",
        "category",
        "arg",
        "args",
        "fd",
    ]
    | str
)
"""Detail key of a ``field.<key>`` behaviour filter. ``cmd`` also matches the Android
``command`` detail."""


class BehaviourEvent(BaseModel):
    """A single behaviour event captured during dynamic analysis."""

    model_config = ConfigDict(populate_by_name=True)

    type: str
    process: ProcessRef
    """The process of the event. ``(process.pid, process.pid_gen)`` identifies one process when
    the OS reuses a PID."""
    ppid: int
    operation: str
    event_id: int = Field(alias="eventId")
    event_count: int = Field(alias="eventCount")
    syscall_line_number: int | None = Field(default=None, alias="syscallLineNumber")
    timestamp: float | None = None
    subject: str | None = None
    """The object the event acted on, as the web UI shows it: a command line, file path,
    registry key, mutex, endpoint or API name. ``None`` when no detail names an object and on
    older servers."""
    # OS-specific structured payload. Shape depends on the submission OS and event type.
    details: dict[str, Any]


class BehavioursResponse(ListEnvelopeFields):
    """Paginated behaviour event list."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[BehaviourEvent]
    total_exact: bool | None = Field(default=None, alias="totalExact")
    """``True`` when ``total`` counts every matching event. ``False`` when a read limit
    stopped the count: ``total`` is then a lower bound. ``None`` on older
    servers."""
    sorted_by: BehaviourPageOrder | None = Field(default=None, alias="sortedBy")
    """Row order of the page. Set only when the request used an index parameter."""
    many_processes_match: bool | None = Field(default=None, alias="manyProcessesMatch")
    """``True`` when more than 50 process names contain the ``process_name_contains`` text.
    The page then holds the events of the 50 names with the most events. Set only when the
    request used an index parameter."""


class BehaviourValueCount(BaseModel):
    """Number of behaviour events with one field value."""

    model_config = ConfigDict(populate_by_name=True)

    value: str
    count: int


class BehaviourProcessCount(BaseModel):
    """Number of behaviour events of one process."""

    model_config = ConfigDict(populate_by_name=True)

    process: ProcessRef
    """The process. ``process.name`` is the process name of its first event."""
    count: int
    first_timestamp: float | None = Field(default=None, alias="firstTimestamp")
    """Time of the first event of the process, in unix seconds."""
    last_timestamp: float | None = Field(default=None, alias="lastTimestamp")
    """Time of the last event of the process, in unix seconds."""


class BehaviourExit(BaseModel):
    """The first exit event of one process."""

    model_config = ConfigDict(populate_by_name=True)

    pid: int
    """Process ID."""
    event_id: int = Field(alias="eventId")
    status: BehaviourExitStatus | None = None
    """How the process ended. ``None`` when the event has no status."""
    exit_code: int | None = Field(default=None, alias="exitCode")
    """Exit code of the process as an unsigned number: the 32-bit status on Windows, for
    example ``3221225477`` for ``0xC0000005``, and the 8-bit exit status on Linux, macOS and
    Android, for example ``255`` for ``exit(-1)``. ``None`` when the process was signalled,
    the code is not known, or the code is negative and the platform of the run is not
    known."""


class BehaviourSummary(BaseModel):
    """Behaviour event counts that the web UI shows above the Behaviour view."""

    model_config = ConfigDict(populate_by_name=True)

    total: int
    """Number of behaviour events."""
    first_timestamp: float | None = Field(default=None, alias="firstTimestamp")
    """Time of the first event, in unix seconds."""
    last_timestamp: float | None = Field(default=None, alias="lastTimestamp")
    """Time of the last event, in unix seconds."""
    by_type: list[BehaviourValueCount] = Field(alias="byType")
    """Event counts by type, most frequent first. At most 200 values."""
    by_operation: list[BehaviourValueCount] = Field(alias="byOperation")
    """Event counts by operation, most frequent first. At most 200 values."""
    by_process: list[BehaviourProcessCount] = Field(alias="byProcess")
    """Event counts by process, most frequent first. At most 500 processes."""
    exits: list[BehaviourExit]
    """The first exit event of each process that exited."""


class BehaviourFacets(ListEnvelopeFields):
    """The most frequent values of one behaviour event field, in the list envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[BehaviourValueCount]
    """Value counts, most frequent first."""
    complete: bool
    """``False`` when the read limit stopped the row scan. The counts are then too low."""
    scanned_rows: int = Field(alias="scannedRows")
    """Rows that the request examined."""


class BehaviourMatch(BaseModel):
    """The behaviour events whose subject contains one text."""

    model_config = ConfigDict(populate_by_name=True)

    needle: str
    """The text of the request, as sent."""
    count: int
    """Number of events whose ``subject`` contains the text. The match does not use case."""
    first_event_id: int | None = Field(alias="firstEventId")
    """The smallest ``event_id`` of the matching events. ``None`` when no event matches.
    Read the event with ``get_behaviours(uuid, event_ids=[first_event_id])``."""
    samples: list[str]
    """Up to three distinct matching subjects, in file order. The values are not masked."""
    complete: bool
    """``False`` when the read limit stopped the row scan. The count is then too low."""
    scanned_rows: int = Field(alias="scannedRows")
    """Rows that the request examined."""


class BehaviourMatches(ListEnvelopeFields):
    """The "find in events" counts that the web UI shows for a list of texts, in the list
    envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[BehaviourMatch]
    """One entry for each distinct text, in the request order. Texts that differ only in
    case get the same counts. Empty when the run has no behaviour file."""

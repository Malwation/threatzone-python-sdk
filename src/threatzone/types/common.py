"""Common type definitions shared across the SDK."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

ReportTypeFilter = Literal["dynamic", "static", "cdr", "url_analysis"]
"""Report type of the ``report_type`` filter of ``list_submissions()``."""
ReportType = ReportTypeFilter | str
ReportStatusFilter = Literal[
    "error", "not_started", "accepted", "in_progress", "clean_up", "completed"
]
"""Report status of the ``report_status`` filter of ``list_submissions()``."""
ReportStatusValue = ReportStatusFilter | str
ThreatLevel = Literal["unknown", "informative", "benign", "suspicious", "malicious"]
"""Threat level. Use it for a request parameter. A response field is ``ThreatLevel | str``,
so a level that the server adds later does not fail the parse."""
LEVEL_PRIORITY: Mapping[str, int] = {
    "unknown": 0,
    "informative": 1,
    "benign": 2,
    "suspicious": 3,
    "malicious": 4,
}
"""Sort position of each level, from lowest to highest. A level that is not in the map is
unknown to this SDK version."""
NetworkProtocol = Literal["tcp", "udp", "dns", "http", "tls", "other"] | str
"""Network protocol of a row, in lower case. ``other`` is a protocol outside the five named
ones. A newer server can send another value."""
LevelReason = (
    Literal[
        "did_not_run",
        "no_registered_program",
        "equation_editor_missing",
        "missing_companion_file",
        "sample_crash_location",
        "sample_crashed",
        "url_unresolved",
        "url_not_found",
        "sample_exited_early",
        "exit_after_checks",
        "exit_after_checkin",
        "environment_check_exit",
        "region_check_exit",
        "hosting_check_exit",
        "usage_exit",
        "sleep_request",
        "console_input_wait",
        "gui_input_wait",
        "c2_unreachable",
        "c2_not_reached",
        "bot_key_refused",
        "platform_disabled_sample",
        "analysis_cut_short",
        "ended_without_behaviour",
    ]
    | str
)
"""Code that explains a submission level. A newer server can send another value."""
OperatingSystemPlatform = Literal["windows", "linux", "android", "macos"] | str
TagOrigin = (
    Literal[
        "dynamic",
        "network",
        "static",
        "yara",
        "config_extractor",
        "signature",
        "email",
        "url",
        "import",
    ]
    | str
)
TagAuthor = Literal["system", "user"] | str
TagType = (
    Literal["user", "unknown", "informative", "benign", "suspicious", "malicious", "general"] | str
)
"""Source and tone of a tag, not a level: ``user`` for a tag of a workspace member, a level
name for an engine tag, or ``general``. A newer server can send another value."""
SessionStateValue = (
    Literal[
        "running", "unavailable", "starting", "queued", "finished", "error", "capacity", "stopped"
    ]
    | str
)
"""State of a live sandbox view or an interactive browser session. ``stopped`` follows a stop
request. A newer server can send another value."""
MediaSource = Literal["dynamic", "url_analysis"]
"""Report family of the ``source`` parameter of the media routes."""
SubmissionSort = Literal["createdAt"]
"""Sort field of ``list_submissions()``."""
SortOrder = Literal["asc", "desc"]
"""Sort direction of a list route."""
UrlAnalysisNetworkConfigSource = Literal["submit", "admin_default"] | str
"""Where a ``network_config`` value came from: ``submit`` (the create request) or
``admin_default`` (the workspace default)."""


class MetafieldEntry(BaseModel):
    """One analysis option of a run: the stored value and its display label."""

    model_config = ConfigDict(populate_by_name=True)

    value: bool | int | float | str | None = None
    """The option value. A choice option holds its option slug."""
    label: str | None = None
    """Display text of the value. ``None`` when the option has no label."""
    source: UrlAnalysisNetworkConfigSource | None = None
    """Where the value came from: ``submit`` (the create request) or ``admin_default`` (the
    workspace default). Set only on ``network_config``."""


MetafieldMap = dict[str, MetafieldEntry]
"""Analysis options of a run, keyed by the create-request option key (for example
``timeout``, ``device_preset`` or ``network_config``)."""


def _empty_map_for_null(value: object) -> object:
    return {} if value is None else value


NullableStrMap = Annotated[dict[str, str], BeforeValidator(_empty_map_for_null)]
"""Field type of a ``dict[str, str]`` that the server can send as ``null``. A ``null`` reads as
``{}``."""


NullableMetafieldMap = Annotated[MetafieldMap, BeforeValidator(_empty_map_for_null)]
"""Field type of a ``MetafieldMap`` that the server can send as ``null``. A ``null`` reads as
``{}``."""

DeclineReasonCode = (
    Literal[
        "vpn_credentials_missing",
        "vpn_auth_rejected",
        "vpn_profile_invalid",
        "vpn_unreachable",
        "sample_too_large",
        "sample_unsupported",
        "archive_unreadable",
        "timeout_out_of_range",
        "start_arguments_rejected",
        "ended_without_behaviour",
    ]
    | str
)
"""Why a dynamic analysis did not start, or ``ended_without_behaviour`` for a run that ended
without sending back any behaviour. The API documents a closed set; treat an unknown code as
no reason."""


_RowT = TypeVar("_RowT")


class ListEnvelopeFields(BaseModel):
    """Paging fields of the list envelope ``{items, total, page, pageSize, next}``.

    Every list route sends these keys. Use ``iter_*`` methods to read every page.
    """

    model_config = ConfigDict(populate_by_name=True)

    total: int
    """Rows that match the request on all pages."""
    page: int
    """1-based page number."""
    page_size: int = Field(alias="pageSize")
    """Page size of the request."""
    next: str | None
    """Path and query of the next page, or ``None`` on the last page."""


class CursorEnvelopeFields(BaseModel):
    """Paging fields of a list that follows a cursor: ``{items, total, page, pageSize, next}``
    with ``total`` always ``None``. Follow ``next`` to read the next page."""

    model_config = ConfigDict(populate_by_name=True)

    total: int | None
    """``None``: the server does not count the rows of a cursor list."""
    page: int
    """1-based page number along the chain of ``next`` links."""
    page_size: int = Field(alias="pageSize")
    """Page size of the request."""
    next: str | None
    """Path and query of the next page, or ``None`` on the last page."""


class ListEnvelope(ListEnvelopeFields, Generic[_RowT]):
    """The list envelope ``{items, total, page, pageSize, next}`` of a route with plain rows."""

    items: list[_RowT]


class Message(BaseModel):
    """A one-line acknowledgement returned by an action endpoint."""

    model_config = ConfigDict(populate_by_name=True)

    message: str


class Hashes(BaseModel):
    """File hash values. A hash that the server does not have is ``None``."""

    model_config = ConfigDict(populate_by_name=True)

    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None


class FileEntrypoint(BaseModel):
    """Entrypoint metadata for archive submissions."""

    model_config = ConfigDict(populate_by_name=True)

    filename: str
    file_limit_reached: bool | None = Field(default=None, alias="fileLimitReached")
    """``True`` when the archive held more files than the archive file limit (1,000 files by
    default), so only ``analyzed_files`` of its ``total_files`` files were analyzed. ``False``
    for an archive within the limit. ``None`` on submissions created before the field existed,
    and on older servers."""
    total_files: int | None = Field(default=None, alias="totalFiles")
    """How many files the archive held. Set only when ``file_limit_reached`` is ``True``."""
    analyzed_files: int | None = Field(default=None, alias="analyzedFiles")
    """How many of its files were analyzed. Set only when ``file_limit_reached`` is ``True``."""


class FileSource(BaseModel):
    """How a submitted file arrived at the platform."""

    model_config = ConfigDict(populate_by_name=True)

    type: Literal["upload", "url"] | str
    url: str | None = None


class FileHistory(BaseModel):
    """Other file names of the same sample (same SHA256) on the platform."""

    model_config = ConfigDict(populate_by_name=True)

    filenames: list[str]
    """Every file name of the sample, newest first, without duplicates.

    The list includes names from other workspaces, the same as the web UI.
    """
    last_received_at: datetime | None = Field(default=None, alias="lastReceivedAt")
    """Time of the latest other submission of the sample (ISO 8601 UTC)."""


class FileInfo(BaseModel):
    """File metadata for a submission."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    """File name. ``None`` when the submission does not record it."""
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """File size in bytes. ``None`` when the submission does not record it."""
    mime_type: str | None = Field(default=None, alias="mimeType")
    """MIME type of the file. ``None`` when the submission does not record it."""
    is_mimetype_checked: bool = Field(alias="isMimetypeChecked")
    declared_extension: str | None = Field(default=None, alias="declaredExtension")
    real_extension: str | None = Field(default=None, alias="realExtension")
    is_mimetype_mismatched: bool | None = Field(default=None, alias="isMimetypeMismatched")
    entrypoint: FileEntrypoint | None = None
    source: FileSource
    history: FileHistory | None = None
    """Other names of the same sample. Only ``get_submission()`` sends it.

    ``None`` when the sample has one file name, when the server cannot read the
    sample index, and on older servers.
    """


class Tag(BaseModel):
    """Submission tag."""

    model_config = ConfigDict(populate_by_name=True)

    type: TagType
    value: str
    origins: list[TagOrigin] = Field(default_factory=list)
    """Engines that set the tag. Empty when no engine set it, for example a user tag."""
    author: TagAuthor | None = None
    """``system`` for an analysis engine, ``user`` for a workspace member.

    ``None`` on older servers.
    """


class ReportOperatingSystem(BaseModel):
    """Operating system the dynamic report ran on."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    platform: OperatingSystemPlatform


class DeclineReason(BaseModel):
    """Why the dynamic analysis did not start, for a cause that the submitter can fix, or that
    the run ended without recording any behaviour (``ended_without_behaviour``)."""

    model_config = ConfigDict(populate_by_name=True)

    code: DeclineReasonCode
    """One key of a closed set, for example ``vpn_credentials_missing``."""
    text: str
    """The message for the user. Show it as it is."""


class ReportRegion(BaseModel):
    """Region of a report run."""

    model_config = ConfigDict(populate_by_name=True)

    key: str
    """Slug of the region, for example ``tr``."""
    label: str
    country_code: str | None = Field(default=None, alias="countryCode")


class ReportStatus(BaseModel):
    """Status of an analysis report."""

    model_config = ConfigDict(populate_by_name=True)

    type: ReportType
    status: ReportStatusValue
    level: ThreatLevel | str | None = None
    score: float | None = None
    duration_seconds: float | None = Field(default=None, alias="durationSeconds")
    """Run time of the report in seconds (one decimal), from start to finish without the queue
    wait. ``None`` when the report has not finished."""
    format: str | None = None
    operating_system: ReportOperatingSystem | None = Field(default=None, alias="operatingSystem")
    """The operating system of the run. The server sends it on ``dynamic`` rows only."""
    metafields: NullableMetafieldMap = Field(default_factory=dict)
    """Analysis options of the report, keyed by the option key. Each entry holds the stored
    ``value`` and its display ``label``. Only ``get_submission()`` sends it. Empty when the
    report has no options."""
    region: ReportRegion | None = None
    """The region the run used. ``None`` when the report has no region."""
    decline_reason: DeclineReason | None = Field(default=None, alias="declineReason")
    """Why the dynamic analysis did not start, when the submitter can fix the cause, for
    example an OpenVPN profile without a username and password, or that the run ended without
    recording any behaviour (``ended_without_behaviour``). Set only on a ``dynamic`` report
    with ``status`` ``error``. ``None`` on every other report, on an internal failure, after a
    restart and on older servers."""

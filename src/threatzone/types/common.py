"""Common type definitions shared across the SDK."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

ReportType = Literal["dynamic", "static", "cdr", "url_analysis", "open_in_browser"] | str
ReportStatusValue = (
    Literal["error", "not_started", "accepted", "in_progress", "clean_up", "completed"] | str
)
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
MetafieldValue = bool | int | float | str
"""A stored analysis option value with its type."""
SessionStateValue = (
    Literal[
        "running", "unavailable", "starting", "queued", "finished", "error", "capacity", "stopped"
    ]
    | str
)
"""State of a live sandbox view or an interactive browser session. ``stopped`` follows a stop
request. A newer server can send another value."""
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


class ListEnvelope(ListEnvelopeFields, Generic[_RowT]):
    """The list envelope ``{items, total, page, pageSize, next}`` of a route with plain rows."""

    items: list[_RowT]


class Message(BaseModel):
    """A one-line acknowledgement returned by an action endpoint."""

    model_config = ConfigDict(populate_by_name=True)

    message: str


class Hashes(BaseModel):
    """File hash values."""

    model_config = ConfigDict(populate_by_name=True)

    md5: str
    sha1: str
    sha256: str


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
    last_received_at: int = Field(alias="lastReceivedAt")
    """Unix time in milliseconds of the latest other submission of the sample."""


class FileInfo(BaseModel):
    """File metadata for a submission."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    size: int
    extension: str
    mimetype: str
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

    type: str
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


class ReportStatus(BaseModel):
    """Status of an analysis report."""

    model_config = ConfigDict(populate_by_name=True)

    type: ReportType
    status: ReportStatusValue
    level: ThreatLevel | str | None = None
    score: float | None = None
    duration: float | None = None
    format: str | None = None
    operating_system: ReportOperatingSystem | None = Field(default=None, alias="operatingSystem")
    metafields: dict[str, str] | None = None
    """Analysis options of the report, as the web UI shows them.

    The key is the option name and the value is the selected parameter name.
    Only ``get_submission()`` sends it. ``None`` when the report has no options
    and on older servers. This is display text; read ``metafield_values`` in code.
    """
    metafield_values: dict[str, MetafieldValue] | None = Field(
        default=None, alias="metafieldValues"
    )
    """Stored analysis option values with their types, keyed by the metafield key, for
    example ``{"timeout": 120, "internet_connection": True}``. Only ``get_submission()``
    sends it. ``None`` when the report has no options and on older servers."""
    metafield_value_labels: dict[str, str] | None = Field(
        default=None, alias="metafieldValueLabels"
    )
    """Option names of the ``metafield_values`` entries whose value is a database id
    (``trace_profile``, ``region_preset`` and ``device_preset``), keyed by the metafield key,
    for example ``{"trace_profile": "Heavy"}``. Show these names to people; send the id in
    ``metafield_values`` back to submit with the same options. A value that no option names is
    left out. Only ``get_submission()`` sends it. ``None`` when the report has none of these
    options and on older servers."""
    execution_duration_seconds: float | None = Field(default=None, alias="executionDurationSeconds")
    """The ``timeout`` option of a dynamic report in seconds. Only ``get_submission()``
    sends it. ``None`` for other reports and on older servers."""
    decline_reason: DeclineReason | None = Field(default=None, alias="declineReason")
    """Why the dynamic analysis did not start, when the submitter can fix the cause, for
    example an OpenVPN profile without a username and password, or that the run ended without
    recording any behaviour (``ended_without_behaviour``). Set only on a ``dynamic`` report
    with ``status`` ``error``. ``None`` on every other report, on an internal failure, after a
    restart and on older servers."""

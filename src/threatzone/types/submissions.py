"""Submission type definitions."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .ai_report import AiConfidence, AiReportListStatus
from .common import (
    FileInfo,
    Hashes,
    LevelReason,
    ListEnvelopeFields,
    ReportStatus,
    ReportStatusValue,
    Tag,
    ThreatLevel,
)
from .retention import RetentionAvailability
from .verdict import DynamicVerdictBrief

SubmissionLevel = ThreatLevel | str
FamilySource = Literal["config_extractor", "yara"] | str

FAMILIES_DESCRIPTION = (
    "Every malware family found in the submission, one object per family. `families` is a "
    "list because one file can hold more than one family. Example: one Android APK holds two "
    "configurations, one for Coper and one for Octo. The submission then has two families, "
    "`Coper` and `Octo`, both with `source` `config_extractor`. `family` is the first family "
    "that a configuration named, here `Coper`. `source` tells which engine named the family "
    "(`config_extractor` or `yara`); `artifacts` and `rules` are the evidence. `config_count` "
    "counts configurations, not families."
)
SubmissionType = Literal["file", "url"] | str
SubmissionTypeFilter = Literal["file", "url"]
"""Closed ``type`` filter of ``list_submissions()``."""
SubmissionLifecycle = Literal["queued", "running", "finalizing", "done", "failed"] | str
"""Where the submission is: ``queued``, ``running``, ``finalizing`` (every report is done and
the final score is not stamped yet), ``done`` or ``failed``. A newer server can send another
value."""

FINALIZED_DESCRIPTION = (
    "``True`` after the platform stamps the final score. While ``False``, ``score`` and "
    "``level`` can still change, and analysis jobs can still add indicators, IoCs and "
    "artifacts. The platform stamps only submissions updated in the last 24 hours, so an "
    "older submission can keep ``False``: poll with a timeout."
)
FINALIZED_AT_DESCRIPTION = "When the platform stamped the final score. ``None`` until then."
LIFECYCLE_DESCRIPTION = (
    "Where the submission is: ``queued``, ``running``, ``finalizing``, ``done`` or ``failed``. "
    "A newer server can send another value; read ``finalized`` to know if the result is final."
)
SubmissionReportStatus = ReportStatusValue
SubmissionSearchScope = Literal["workspace", "public"]
SubmissionScopeFilter = Literal["workspace", "public", "all"]
"""Rows of ``list_submissions()``: ``workspace`` (the submissions of the workspace),
``public`` (public submissions) or ``all`` (both). The server default is ``all``."""
"""Rows that ``search_by_sha256()`` reads: ``workspace`` (the default) or ``public``."""
DynamicSkippedReason = Literal["no_environment_in_plan"] | str
"""Why the dynamic analysis did not run. A newer server can send another value."""
DynamicSkippedPlatform = Literal["linux", "android", "macos", "windows"] | str
DynamicSkippedArchitecture = Literal["x64", "arm64"] | str


class DynamicSkipped(BaseModel):
    """A sandbox submission that was accepted for static analysis only."""

    model_config = ConfigDict(populate_by_name=True)

    reason: DynamicSkippedReason
    """``no_environment_in_plan``: no sandbox environment of the plan can run the sample."""
    platform: DynamicSkippedPlatform
    """The platform the sample needs a sandbox environment of."""
    architecture: DynamicSkippedArchitecture | None = None
    """The only CPU architecture the sample runs on, for a thin Mach-O binary built for one
    CPU. ``None`` when the sample runs on either architecture."""


class SubmissionCreated(BaseModel):
    """Response from creating a new submission."""

    model_config = ConfigDict(populate_by_name=True)

    uuid: str
    message: str
    sha256: str | None = None
    dynamic_skipped: DynamicSkipped | None = Field(default=None, alias="dynamicSkipped")
    """Set when a sandbox submission was accepted for static analysis only, because no
    environment of the plan can run the sample. ``None`` when the dynamic analysis runs, for
    the other submission kinds and on older servers."""


class UrlDownloadSubmission(SubmissionCreated):
    """Response of ``create_url_download_submission()``: the new submission and the
    fetched file."""

    model_config = ConfigDict(populate_by_name=True)

    sha256: str
    filename: str
    """Filename from ``Content-Disposition``, else the last URL path segment, else the
    first 16 characters of the sha256."""
    detected_type: str | None = Field(default=None, alias="detectedType")
    """Content-detected file extension. ``None`` when detection found none."""
    mime_type: str = Field(alias="mimeType")
    """Content-detected MIME type."""
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Size of the fetched file in bytes."""
    final_url: str = Field(alias="finalUrl")
    """URL after the redirects."""
    tls_error: str | None = Field(default=None, alias="tlsError")
    """Certificate error code of the first TLS hop that failed verification, for example
    ``CERT_HAS_EXPIRED``. ``None`` when every TLS hop verified."""


class SubmissionOverviewJobs(BaseModel):
    """Aggregated analysis job progress."""

    model_config = ConfigDict(populate_by_name=True)

    total: int
    succeeded: int
    failed: int
    skipped: int
    finished: int


class SubmissionOverview(BaseModel):
    """Overall submission analysis status."""

    model_config = ConfigDict(populate_by_name=True)

    status: SubmissionReportStatus
    jobs: SubmissionOverviewJobs | None = None
    duration_seconds: float | None = Field(default=None, alias="durationSeconds")
    """Longest report run time in seconds (the largest ``reports[].duration_seconds``).

    Only ``get_submission()`` sends it. ``None`` when no report has finished.
    """


class SubmissionIndicatorLevels(BaseModel):
    """Indicator counts grouped by severity."""

    model_config = ConfigDict(populate_by_name=True)

    malicious: int
    suspicious: int
    benign: int
    informative: int = 0


class SubmissionIndicatorsRollup(BaseModel):
    """Indicator rollup attached to submission list/detail responses."""

    model_config = ConfigDict(populate_by_name=True)

    levels: SubmissionIndicatorLevels
    artifact_count: int = Field(alias="artifactCount")


class SubmissionFamily(BaseModel):
    """One malware family found in a submission."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    source: FamilySource
    """Engine that named the family: ``config_extractor`` or ``yara``."""
    artifacts: list[str] = Field(default_factory=list)
    """Artifacts that are evidence for the family."""
    rules: list[str] = Field(default_factory=list)
    """Rules that are evidence for the family."""


class SubmissionAiReportBrief(BaseModel):
    """AI report state on a list row."""

    model_config = ConfigDict(populate_by_name=True)

    status: AiReportListStatus
    level: ThreatLevel | str | None = None
    confidence: AiConfidence | None = None


class SubmissionListItem(BaseModel):
    """A submission in a list or SHA-256 search response.

    ``families`` has the same meaning as ``Submission.families``.
    """

    model_config = ConfigDict(populate_by_name=True)

    uuid: str
    filename: str | None = None
    """``None`` for a URL submission and when the server does not store the name."""
    sha256: str | None = None
    """``None`` for a URL submission and when the server does not store the hash."""
    url: str | None = None
    """Submitted URL of a URL submission. For a file submission, the URL that the server
    fetched the file from (without its username and password). ``None`` for an upload."""
    score: float | None = None
    """Threat score (0-100). ``None`` when no score is available."""
    level: SubmissionLevel
    level_reasons: list[LevelReason] = Field(default_factory=list, alias="levelReasons")
    """Codes that explain ``level``. Empty when the server gives no reason."""
    family: str | None = None
    """The first malware family that a configuration named, or ``None``."""
    families: list[SubmissionFamily] = Field(default_factory=list, description=FAMILIES_DESCRIPTION)
    config_extracted: bool = Field(default=False, alias="configExtracted")
    """``True`` when a configuration was extracted from the sample."""
    config_count: int = Field(default=0, alias="configCount")
    """Number of extracted configurations. It counts configurations, not families."""
    type: SubmissionType
    private: bool
    tags: list[Tag]
    reports: list[ReportStatus]
    mime_type: str | None = Field(default=None, alias="mimeType")
    """MIME type of the file. ``None`` for a URL submission."""
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """File size in bytes. ``None`` for a URL submission."""
    hashes: Hashes | None = None
    ai_report: SubmissionAiReportBrief | None = Field(default=None, alias="aiReport")
    """State of the AI report. ``None`` when the submission has no AI report."""
    overview: SubmissionOverview
    indicators: SubmissionIndicatorsRollup
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime | None = Field(default=None, alias="updatedAt")
    lifecycle: SubmissionLifecycle | None = Field(default=None, description=LIFECYCLE_DESCRIPTION)
    finalized: bool = Field(default=False, description=FINALIZED_DESCRIPTION)
    finalized_at: datetime | None = Field(
        default=None, alias="finalizedAt", description=FINALIZED_AT_DESCRIPTION
    )


class SubmissionMetrics(BaseModel):
    """Counts of the submissions that match the filters of ``list_submissions()``."""

    model_config = ConfigDict(populate_by_name=True)

    total: int = 0
    """The number of matching submissions. It equals ``list_submissions().total`` for the same
    filters."""
    levels: dict[str, int] = Field(default_factory=dict)
    """The number of matching submissions for each level, keyed by level."""


class PaginatedSubmissions(ListEnvelopeFields):
    """Paginated list of submissions."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[SubmissionListItem]


class ScoreContributor(BaseModel):
    """One finding with a large effect on the submission score."""

    model_config = ConfigDict(populate_by_name=True)

    source: str
    title: str
    """Finding title. The text can change between releases; show it, do not parse it."""
    score: float
    level: ThreatLevel | str


class ScoreBreakdown(BaseModel):
    """Explanation of the submission score.

    ``contributors[].title`` is display text. The text can change between releases, so do not
    parse or match on it.
    """

    model_config = ConfigDict(populate_by_name=True)

    level: ThreatLevel | str
    """Level that the score rule gives to ``score``. It can differ from ``Submission.level``,
    which also counts analysis results that are not in the score, for example a
    ``dynamic_verdict`` of another level."""
    score: float
    cap: float | None = None
    """Highest finding score in the indicator mean."""
    contributors: list[ScoreContributor] = Field(default_factory=list)
    """Findings with the largest effect on the score, largest effect first (at most ten)."""


class Submission(BaseModel):
    """Full submission details."""

    model_config = ConfigDict(populate_by_name=True)

    uuid: str
    type: SubmissionType
    url: str | None = None
    hashes: Hashes | None = None
    file: FileInfo | None = None
    """File of a file submission. ``file.name`` is the file name. ``None`` for a URL
    submission."""
    level: SubmissionLevel
    score: float | None = None
    """Live threat score (0-100), the same value as the web UI shows.

    A pure URL submission returns ``None`` until the final URL verdict. ``None``
    also when no score is available.
    """
    level_reasons: list[LevelReason] = Field(default_factory=list, alias="levelReasons")
    """Codes that explain ``level``. Empty when the server gives no reason."""
    family: str | None = None
    families: list[SubmissionFamily] = Field(default_factory=list, description=FAMILIES_DESCRIPTION)
    config_extracted: bool = Field(default=False, alias="configExtracted")
    """``True`` when a configuration was extracted from the sample."""
    config_count: int = Field(default=0, alias="configCount")
    """Number of extracted configurations. It counts configurations, not families."""
    private: bool
    tags: list[Tag]
    reports: list[ReportStatus]
    overview: SubmissionOverview
    indicators: SubmissionIndicatorsRollup
    mitre_techniques: list[str] = Field(alias="mitreTechniques")
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")
    score_breakdown: ScoreBreakdown | None = Field(default=None, alias="scoreBreakdown")
    """Explanation of ``score``. Only ``get_submission()`` sends it.

    ``None`` for a pure URL submission, before the overview exists, when the
    stored score does not come from the current score rule, and on older servers.
    """
    lifecycle: SubmissionLifecycle | None = Field(default=None, description=LIFECYCLE_DESCRIPTION)
    finalized: bool = Field(default=False, description=FINALIZED_DESCRIPTION)
    finalized_at: datetime | None = Field(
        default=None, alias="finalizedAt", description=FINALIZED_AT_DESCRIPTION
    )
    dynamic_verdict: DynamicVerdictBrief | None = Field(default=None, alias="dynamicVerdict")
    """The verdict of the behaviour run alone, with its tier reason and run notes. ``level``
    and ``score`` keep their meaning as the submission verdict. Only ``get_submission()``
    sends it. ``None`` for a legacy report, until the run of the current analysis attempt is
    published, and on older servers."""
    dynamic_skipped: DynamicSkipped | None = Field(default=None, alias="dynamicSkipped")
    """Set when the sandbox submission was accepted for static analysis only. Only
    ``get_submission()`` sends it. ``None`` when the dynamic analysis ran or was never
    requested, and on older servers."""
    availability: list[RetentionAvailability] | None = None
    """Retention availability of each data category. Only ``get_submission()`` sends it. ``None``
    means not known: the server cannot read the retention state, or it is an older server. It does
    not mean that the data expired. Retention never removes the verdict or the score."""

    def is_complete(self) -> bool:
        """``True`` when the result is final: ``finalized`` is ``True``, or ``lifecycle`` is
        ``done`` or ``failed``. The report statuses do not count, so a submission with no
        reports, or with every report done and no final score, is not complete."""
        return self.finalized or self.lifecycle in ("done", "failed")

    def has_errors(self) -> bool:
        """Check if any report has an error status."""
        return any(r.status == "error" for r in self.reports)


def requested_analysis_seconds(submission: Submission) -> float | None:
    """The analysis time in seconds that the submitter requested for the ``dynamic`` report
    (its ``timeout`` option). ``None`` when the submission has no dynamic report or the report
    has no ``timeout`` value."""
    for report in submission.reports:
        if report.type != "dynamic":
            continue
        entry = report.metafields.get("timeout")
        if (
            entry is not None
            and isinstance(entry.value, (int, float))
            and not isinstance(entry.value, bool)
        ):
            return float(entry.value)
    return None

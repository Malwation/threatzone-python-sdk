"""Dynamic verdict and run note type definitions.

Mirrors the `verdict.response.dto.ts` and `run.response.dto.ts` DTOs in the Threat.Zone
Public API. The framework writes every text field. The text can change between releases:
show it to people, do not parse it.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .common import ThreatLevel
from .processes import ProcessRef

VerdictStoryCategory = (
    Literal[
        "execution",
        "persistence",
        "network",
        "credential",
        "evasion",
        "injection",
        "file",
        "registry",
        "discovery",
        "other",
    ]
    | str
)
"""Category of a story step. A newer server can send another value."""

VerdictStoryPartType = Literal["text", "process", "path", "api", "constant"] | str
"""Type of a typed text segment. A newer server can send another value."""

RunCutShortBasis = Literal["monitor_stopped", "unfinished_download", "manual_stop"] | str
"""Why the analysis did not see the sample finish. A newer server can send another value."""


class VerdictSequenceEntry(BaseModel):
    """An observed action that led to the verdict."""

    model_config = ConfigDict(populate_by_name=True)

    seq: int | None = None
    """Framework evidence sequence number of the action."""
    t_offset_seconds: float | None = Field(default=None, alias="tOffsetSeconds")
    """Seconds from the sample start."""
    process: ProcessRef | None = None
    """The process of the action. ``name`` is the image name that the framework records;
    ``pid_gen``, ``image`` and ``cwd`` are always ``None``. ``None`` when the action names no
    process."""
    text: str


class VerdictDecisive(BaseModel):
    """An indicator row that decided the tier."""

    model_config = ConfigDict(populate_by_name=True)

    indicator_id: str | None = Field(default=None, alias="indicatorId")
    """``Indicator.id`` of the ``get_indicators()`` row behind this decisive row. ``None`` when no
    single indicator row stands for it, as for the combined weight of several behaviours, and
    on older servers."""
    text: str


class VerdictNarrative(BaseModel):
    """Analyst explanation of a schema 2.1 verdict."""

    model_config = ConfigDict(populate_by_name=True)

    sequence: list[VerdictSequenceEntry]
    """The observed actions that led to the verdict, in order."""
    decisive: list[VerdictDecisive]
    not_observed: list[str] = Field(alias="notObserved")
    """Behaviour the analysis looked for and did not see."""
    would_raise: list[str] = Field(alias="wouldRaise")
    would_lower: list[str] = Field(alias="wouldLower")
    coverage_note: str | None = Field(default=None, alias="coverageNote")
    """A note about what the sensors did not cover. ``None`` when coverage was complete."""


class VerdictStoryPart(BaseModel):
    """A typed segment of a story text."""

    model_config = ConfigDict(populate_by_name=True)

    type: VerdictStoryPartType
    value: str


class VerdictStoryHeadline(BaseModel):
    """The headline of the story."""

    model_config = ConfigDict(populate_by_name=True)

    text: str
    parts: list[VerdictStoryPart]
    """``text`` split into typed segments."""
    detail: str | None = None


class VerdictStoryStep(BaseModel):
    """One step of the story, in order."""

    model_config = ConfigDict(populate_by_name=True)

    t_offset_seconds: float = Field(alias="tOffsetSeconds")
    """Seconds from the sample start."""
    process: ProcessRef
    """The process of the step. ``name`` is the image name that the framework records;
    ``pid_gen``, ``image`` and ``cwd`` are always ``None``."""
    category: VerdictStoryCategory
    text: str
    count: int
    """The number of times the behaviour repeated in this step."""
    evidence_seqs: list[int] = Field(alias="evidenceSeqs")
    """Framework evidence sequence numbers that support the step."""
    key: bool | None = None
    """``True`` when the step is one of the summary lines. ``None`` when the framework did not
    write it."""
    parts: list[VerdictStoryPart] | None = None
    """``text`` split into typed segments. ``None`` when the framework did not write them."""
    command: str | None = None
    """The full command line, not shortened."""
    reason: str | None = None
    caveat: str | None = None


class VerdictStory(BaseModel):
    """The ordered account of what the sample did."""

    model_config = ConfigDict(populate_by_name=True)

    summary: list[str]
    truncated: bool
    """``True`` when the framework shortened the story."""
    steps: list[VerdictStoryStep]
    headline: VerdictStoryHeadline | None = None
    """``None`` on stories from before the typed segments."""


class Verdict(BaseModel):
    """Dynamic verdict of a Windows V2 report with its narrative and story.

    Every field is ``None`` for a legacy report, and for a stored verdict that does not belong
    to the committed analysis attempt.
    """

    model_config = ConfigDict(populate_by_name=True)

    score: float | None = None
    """Dynamic verdict score from 0 to 100."""
    level: ThreatLevel | str | None = None
    """Level of the behaviour run alone. It can differ from ``Submission.level``, which also
    counts static analysis, YARA and extracted configurations. A run that rated nothing is
    ``unknown``."""
    summary: str | None = None
    """Verdict summary. ``None`` on reports older than schema 2.1."""
    narrative: VerdictNarrative | None = None
    """``None`` on reports older than schema 2.1."""
    story: VerdictStory | None = None
    """``None`` on older reports and on runs that were not measured."""


class RunJavaOutput(BaseModel):
    """What a JAR sample wrote to its Java console."""

    model_config = ConfigDict(populate_by_name=True)

    summary: str
    error: str | None = None
    """The uncaught exception, when the program stopped with one."""
    cause: str | None = None
    """The last cause of that exception."""
    text: str
    """The full stored console text. The sandbox worker stores only the start of a long
    output; ``truncated`` tells if it did."""
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """The number of bytes the program wrote."""
    truncated: bool


class RunUnfinishedTransfer(BaseModel):
    """A download that was still running when the analysis ended."""

    model_config = ConfigDict(populate_by_name=True)

    url: str
    """Host and path of the download."""
    received_bytes: int = Field(alias="receivedBytes")
    declared_bytes: int = Field(alias="declaredBytes")


class RunAnalysisCutShort(BaseModel):
    """The framework is certain that the analysis did not see the sample finish."""

    model_config = ConfigDict(populate_by_name=True)

    basis: RunCutShortBasis
    """Show ``text``, not this code."""
    ended_at_seconds: float = Field(alias="endedAtSeconds")
    """Seconds into the run when observation ended."""
    requested_window_seconds: float = Field(alias="requestedWindowSeconds")
    """The requested window in seconds, extensions included."""
    text: str
    transfer: RunUnfinishedTransfer | None = None
    """Set only for the ``unfinished_download`` basis."""


class RunNote(BaseModel):
    """A framework sentence with a stable code."""

    model_config = ConfigDict(populate_by_name=True)

    code: str | None = None
    """A stable snake_case code, for example ``sample_exited_early``. New codes can appear;
    show ``text``, not this code. ``None`` when the server leaves it out."""
    text: str
    at_seconds: float | None = Field(default=None, alias="atSeconds")
    """Seconds into the run when the note starts. ``None`` when the note has no time."""
    until_seconds: float | None = Field(default=None, alias="untilSeconds")
    """Seconds into the run when the note ends. ``None`` when the note has no end time."""


class HumanSimulationIdentity(BaseModel):
    """The fake identity that Human Simulation typed into login pages and login windows."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    email: str | None = None
    password: str | None = None
    """The password that the run typed, in full. The API returns the identity that the run
    typed, including the password."""
    culture: str | None = None
    """Culture of the identity, for example ``en-US``."""


class HumanSimulationAction(BaseModel):
    """One action of Human Simulation. Show ``text``; new codes can appear."""

    model_config = ConfigDict(populate_by_name=True)

    code: str | None = None
    """The action name that Human Simulation recorded, as text from the run."""
    text: str | None = None
    at_seconds: float | None = Field(default=None, alias="atSeconds")
    """Seconds from the sample start. ``None`` when the run could not place the action."""


class HumanSimulation(BaseModel):
    """Human Simulation of a dynamic run. It is context only and never changes the score."""

    model_config = ConfigDict(populate_by_name=True)

    on: bool = False
    """``True`` when Human Simulation ran."""
    identity: HumanSimulationIdentity | None = None
    """The identity that the run typed. ``None`` when the run typed no identity."""
    extension_seconds: float | None = Field(default=None, alias="extensionSeconds")
    """Seconds that Human Simulation added to the run."""
    login_detection: str | None = Field(default=None, alias="loginDetection")
    """Where the run looked for login forms: ``https+local`` or ``local``."""
    pointer_moves: int | None = Field(default=None, alias="pointerMoves")
    """The number of pointer moves that the run counted."""
    actions: list[HumanSimulationAction] = Field(default_factory=list)
    """The actions of Human Simulation in run order."""


class RunNotes(BaseModel):
    """The facts that a Windows V2 analysis states about its run.

    For a legacy report, ``java_output`` and ``analysis_cut_short`` are ``None`` and the lists
    are empty. The API returns every value in full. It does not mask secrets that the sample
    wrote.
    """

    model_config = ConfigDict(populate_by_name=True)

    java_output: RunJavaOutput | None = Field(default=None, alias="javaOutput")
    """``None`` when the run wrote no Java output."""
    analysis_cut_short: RunAnalysisCutShort | None = Field(default=None, alias="analysisCutShort")
    network_notes: list[RunNote] = Field(alias="networkNotes")
    """The framework sentences about the sandbox network. The codes are
    ``outgoing_mail_refused`` and ``internet_connection_failed``, and ``network_note`` for a
    sentence with no known start."""
    submission_hints: list[RunNote] = Field(alias="submissionHints")
    """Advice on what to submit instead when the sample did not run."""
    run_notes: list[RunNote] = Field(alias="runNotes")
    """Notes on how the run went, for example that the sample exited early."""
    dump_collector_enabled: bool = Field(alias="dumpCollectorEnabled")
    """``True`` when the submission turned on the ``dump_collector`` metafield. It applies to
    legacy reports too."""
    human_simulation: HumanSimulation | None = Field(default=None, alias="humanSimulation")
    """Human Simulation of the run. ``None`` when the run did not use it."""


class DynamicVerdictBrief(BaseModel):
    """The verdict of the behaviour run alone, on the submission detail and summary.

    ``Submission.level`` and ``Submission.score`` stay the submission verdict, which also
    counts static analysis, YARA and extracted configurations. The text fields can change
    between releases: show them, do not parse them.
    """

    model_config = ConfigDict(populate_by_name=True)

    level: ThreatLevel | str
    """Level of the behaviour run alone, the same value as ``get_verdict().level``. It can
    differ from ``Submission.level``, which also counts static analysis, YARA and extracted
    configurations."""
    score: float
    """The same value as ``get_verdict().score`` (0-100)."""
    summary: str | None = None
    """``get_verdict().summary``. ``None`` for reports older than schema 2.1."""
    run_notes: list[RunNote] = Field(default_factory=list, alias="runNotes")
    """The same items as ``get_run().run_notes``. Empty for most runs."""

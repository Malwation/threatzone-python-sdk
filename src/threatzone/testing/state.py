"""Submission state machine for the in-process fake Threat.Zone API.

Holds the per-submission state that the fake API mutates as the SDK polls it.
The fake builds Pydantic responses on demand from this state, so the wire
contract automatically tracks the SDK types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from threatzone.types import RetentionAvailability

SubmissionKind = Literal["file", "url"]
ThreatLevelStr = Literal["unknown", "benign", "suspicious", "malicious"]
StatusStr = Literal["accepted", "in_progress", "completed"]
TERMINAL_REPORT_STATUSES = ("completed", "error")
WAITING_REPORT_STATUSES = ("not_started", "accepted")


@dataclass
class IndicatorSeed:
    """Seed data for a single behavioural indicator."""

    attack_code: str
    level: Literal["malicious", "suspicious", "benign"]
    pids: list[int]


@dataclass
class NetworkThreatSeed:
    """Seed data for a single Suricata network alert."""

    signature: str
    severity: Literal["high", "medium", "low", "info"]
    app_proto: Literal["http", "tls", "dns"]


@dataclass
class YaraRuleSeed:
    """Seed data for a single matched YARA rule."""

    rule: str
    level: Literal["malicious", "suspicious", "benign"]


@dataclass
class IocSeed:
    """Seed data for a single IoC."""

    type: str
    value: str


@dataclass
class FamilySeed:
    """Seed data for one malware family of a submission."""

    name: str
    source: Literal["config_extractor", "yara"] = "config_extractor"
    artifacts: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)


@dataclass
class SubmissionState:
    """Mutable per-submission state owned by the fake."""

    uuid: str
    sha256: str
    type: SubmissionKind
    filename: str
    level: ThreatLevelStr
    polls_seen: int = 0
    advance_after_polls: int = 2
    finalize_after_polls: int = 1
    lifecycle_override: str | None = None
    private: bool = False
    user_tags: list[str] = field(default_factory=list)
    owning_workspace: str = "test-workspace"
    indicators: list[IndicatorSeed] = field(default_factory=list)
    network_threats: list[NetworkThreatSeed] = field(default_factory=list)
    yara_rules: list[YaraRuleSeed] = field(default_factory=list)
    iocs: list[IocSeed] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    has_static_report: bool = False
    has_cdr_report: bool = False
    has_dynamic_report: bool = True
    has_url_analysis_report: bool = False
    report_status_overrides: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    final_url: str | None = None
    screenshot_available: bool = True
    threat_analysis_summary: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    artifact_ids: list[str] = field(default_factory=list)
    media_ids: list[str] = field(default_factory=list)
    metafields: dict[str, Any] = field(default_factory=dict)
    session_started: bool = False
    session_restarts: int = 0
    session_stop_requested_at: datetime | None = None
    session_ended: bool = False
    report_restarts: int = 0
    session_device_preset_id: str | None = None
    session_device_preset_name: str | None = None
    session_network_config_id: str | None = None
    session_duration_seconds: int | None = None
    session_extensions_used: int = 0
    dynamic_extensions_used: int = 0
    dynamic_session_stopped_at: datetime | None = None
    pdf_report_ready: bool = False
    score_breakdown: dict[str, Any] | None = None
    filename_history: list[str] = field(default_factory=list)
    report_metafields: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    ai_report_reason: str = "finalized"
    ai_report_queued: bool = False
    behaviour_index_ready: bool = True
    download_report_allowed: bool = True
    https_pcap_available: bool = True
    stix_report_allowed: bool = True
    dropped_files: list[tuple[str, str | None]] = field(
        default_factory=lambda: [("C:\\Users\\test\\dropped.exe", f"{0:064x}")]
    )
    family: str | None = None
    families: list[FamilySeed] = field(default_factory=list)
    config_count: int = 0
    level_reasons: list[str] = field(default_factory=list)
    artifact_yara_rules_started: set[str] = field(default_factory=set)
    availability: list[RetentionAvailability] | None = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def current_status(self) -> StatusStr:
        """Derive the overall status from poll count + advance_after_polls."""
        if self.polls_seen == 0:
            return "accepted"
        if self.polls_seen >= self.advance_after_polls:
            return "completed"
        return "in_progress"

    def settle(self) -> None:
        """Move the submission to the poll count where its final score is stamped."""
        self.polls_seen = self.advance_after_polls + self.finalize_after_polls

    def report_statuses(self) -> list[str]:
        """Return the status of every report, in ``report_types()`` order."""
        return [self.report_status_for(report_type) for report_type in self.report_types()]

    def finalized(self) -> bool:
        """True when the final score is stamped: every report is terminal and
        ``finalize_after_polls`` more polls have passed. A pure URL submission is final as
        soon as every report is terminal."""
        statuses = self.report_statuses()
        if not statuses or any(s not in TERMINAL_REPORT_STATUSES for s in statuses):
            return False
        if self.type == "url":
            return True
        return self.polls_seen >= self.advance_after_polls + self.finalize_after_polls

    def lifecycle(self) -> str:
        """Derive the submission lifecycle from the report statuses and the score stamp."""
        if self.lifecycle_override is not None:
            return self.lifecycle_override
        statuses = self.report_statuses()
        if self.finalized():
            return "failed" if all(s == "error" for s in statuses) else "done"
        if statuses and all(s in TERMINAL_REPORT_STATUSES for s in statuses):
            return "finalizing"
        if any(s not in WAITING_REPORT_STATUSES for s in statuses):
            return "running"
        return "queued"

    def bump_poll(self) -> None:
        """Advance the poll counter and refresh the updated-at timestamp."""
        self.polls_seen += 1
        self.updated_at = datetime.now(timezone.utc)

    def report_types(self) -> list[str]:
        """Return the list of report types this submission supports."""
        types: list[str] = []
        if self.type == "url":
            if self.has_url_analysis_report:
                types.append("url_analysis")
        else:
            if self.has_dynamic_report:
                types.append("dynamic")
            if self.has_static_report:
                types.append("static")
            if self.has_cdr_report:
                types.append("cdr")
        return types

    def available_reports(self) -> list[str]:
        """Return the report types currently in a completed state.

        Mirrors the `details.availableReports` field on report-unavailable
        409 errors emitted by the real public API.
        """
        status = self.current_status()
        if status != "completed":
            return []
        return self.report_types()

    def report_status_for(self, report_type: str) -> str:
        """Return the per-report status for the given report type."""
        if report_type in self.report_status_overrides:
            return self.report_status_overrides[report_type]
        return self.current_status()

    def session_active(self) -> bool:
        """True when the interactive browser session started."""
        return self.session_started

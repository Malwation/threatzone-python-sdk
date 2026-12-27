"""Tests for the Pydantic type models exposed by the SDK.

Every top-level type from `src/threatzone/types/` gets:
- canonical-payload happy path parsing
- field-aliasing assertion (camelCase JSON -> snake_case Python)
- a missing-required-field rejection where applicable
- nested-type assertions where the model has nested children
- a model_dump round-trip where the model has aliased fields

Recursive `ProcessTreeNode.children` and the new error envelope are also covered.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from types import UnionType
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

import httpx
import pytest
from pydantic import BaseModel, ValidationError

from tests._models import _dropped_keys
from threatzone import AsyncThreatZone, ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios
from threatzone.types import (
    AiReport,
    AiReportPending,
    AiReportRegenerateResult,
    ApiVersion,
    Artifact,
    ArtifactHashes,
    ArtifactJob,
    ArtifactsResponse,
    AsyncUrlDownloadFile,
    BehaviourEvent,
    BehaviourFacets,
    BehavioursResponse,
    BehaviourSummary,
    CdrResponse,
    CdrSanitizedFileInfoDetail,
    CompactIndicator,
    Connection,
    ConnectionPackets,
    DeclineReason,
    DevicePresetOption,
    DnsQuery,
    DynamicSession,
    DynamicVerdictBrief,
    EmlAnalysis,
    EmlAnalysisAttachment,
    EmlAnalysisHeaders,
    EmlAnalysisQrResult,
    EnvironmentOption,
    ExtractedConfig,
    ExtractedConfigsResponse,
    FileEntrypoint,
    FileInfo,
    Hashes,
    HttpRequest,
    Indicator,
    IndicatorActor,
    IndicatorLevels,
    IndicatorRelated,
    IndicatorsResponse,
    IndicatorTarget,
    IoC,
    IoCsResponse,
    Killchain,
    KillchainDroppedFile,
    KillchainDumpFile,
    KillchainProcess,
    LimitsCount,
    ListEnvelope,
    MediaFile,
    MediaSource,
    Message,
    MetafieldOption,
    Metafields,
    MitreResponse,
    MitreTechniqueUsage,
    ModuleInfo,
    NetworkAttribution,
    NetworkAttributionFilter,
    NetworkAvailability,
    NetworkConfigListItem,
    NetworkConfigListResponse,
    NetworkEndpoints,
    NetworkExfilRequest,
    NetworkFlowPackets,
    NetworkHostFlows,
    NetworkHttpPacketResponse,
    NetworkHttpPackets,
    NetworkPacketData,
    NetworkSummary,
    NetworkThreat,
    NetworkThreatTls,
    OverviewSummary,
    PaginatedSubmissions,
    PdfReportStatus,
    PlanInfo,
    PlanPermissions,
    Process,
    ProcessesResponse,
    ProcessEventItem,
    ProcessTreeNode,
    ProcessTreeResponse,
    ReportStatus,
    ReportType,
    RunJavaOutput,
    RunNote,
    RunNotes,
    ScoreBreakdown,
    SignatureCheckResponse,
    SignatureCheckResult,
    SortOrder,
    StaticScanApk,
    StaticScanElf,
    StaticScanOffice,
    StaticScanOneNoteEmbeddedFile,
    StaticScanPdf,
    StaticScanPe,
    StaticScanResponse,
    StringFact,
    StringFacts,
    StringItem,
    StringObservable,
    StringsPage,
    Submission,
    SubmissionCreated,
    SubmissionListItem,
    SubmissionOverview,
    SubmissionOverviewJobs,
    SubmissionSort,
    SubmissionTypeFilter,
    SyscallSearchResult,
    SyscallsResponse,
    Tag,
    ThreatLevel,
    UrlAnalysisBrowserSection,
    UrlAnalysisBrowserSnapshot,
    UrlAnalysisDownloadedFile,
    UrlAnalysisIndicatorEvidence,
    UrlAnalysisIndicators,
    UrlAnalysisResponse,
    UrlAnalysisSession,
    UrlAnalysisSessionStop,
    UrlAnalysisUrlResult,
    UrlDownloadFile,
    UrlDownloadSubmission,
    UrlScoreEvidenceFact,
    UrlScoreIndicator,
    UserInfo,
    UserInfoDetails,
    Verdict,
    VerdictDecisive,
    VerdictNarrative,
    VerdictStory,
    VerdictStoryStep,
    WorkspaceBasicInfo,
    YaraRule,
    YaraRulesResponse,
)
from threatzone.types.errors import ApiError

# ---------------------------------------------------------------------------
# Common types
# ---------------------------------------------------------------------------


class TestCommonTypes:
    def test_hashes_model(self) -> None:
        h = Hashes.model_validate({"md5": "a", "sha1": "b", "sha256": "c"})
        assert h.md5 == "a"
        assert h.sha1 == "b"
        assert h.sha256 == "c"

    def test_hashes_missing_hash_is_none(self) -> None:
        assert Hashes.model_validate({"md5": "a", "sha1": "b"}).sha256 is None

    def test_tag_model(self) -> None:
        t = Tag.model_validate({"type": "malware", "value": "trojan"})
        assert t.type == "malware"
        assert t.value == "trojan"
        assert t.author is None

    def test_tag_author(self) -> None:
        system_tag = Tag.model_validate({"type": "family", "value": "x", "author": "system"})
        user_tag = Tag.model_validate({"type": "note", "value": "y", "author": "user"})
        assert system_tag.author == "system"
        assert user_tag.author == "user"

    def test_tag_keeps_an_unknown_author(self) -> None:
        tag = Tag.model_validate({"type": "family", "value": "x", "author": "integration"})
        assert tag.author == "integration"

    def test_file_info_model_aliases_camelcase(self) -> None:
        info = FileInfo.model_validate(
            {
                "name": "x.exe",
                "sizeBytes": 1024,
                "mimeType": "application/octet-stream",
                "isMimetypeChecked": True,
                "entrypoint": None,
                "source": {"type": "upload", "url": None},
            }
        )
        assert info.is_mimetype_checked is True
        assert info.source.type == "upload"

    def test_file_info_round_trip(self) -> None:
        payload: dict[str, Any] = {
            "name": "x.exe",
            "sizeBytes": 1024,
            "mimeType": "application/octet-stream",
            "isMimetypeChecked": False,
            "entrypoint": {"filename": "main.exe"},
            "source": {"type": "url", "url": "https://example.com/x.exe"},
        }
        first = FileInfo.model_validate(payload)
        dumped = first.model_dump(by_alias=True)
        second = FileInfo.model_validate(dumped)
        assert second.entrypoint is not None
        assert second.entrypoint.filename == "main.exe"
        assert second.source.url == "https://example.com/x.exe"

    def test_report_status_with_operating_system(self) -> None:
        status = ReportStatus.model_validate(
            {
                "type": "dynamic",
                "status": "completed",
                "level": "malicious",
                "score": 95,
                "format": "v2",
                "operatingSystem": {
                    "name": "Windows 10",
                    "platform": "windows",
                },
            }
        )
        assert status.type == "dynamic"
        assert status.operating_system is not None
        assert status.operating_system.platform == "windows"

    def test_report_status_accepts_a_fractional_score(self) -> None:
        status = ReportStatus.model_validate(
            {"type": "dynamic", "status": "completed", "level": "malicious", "score": 87.5}
        )
        assert status.score == 87.5

    def test_report_status_keeps_an_integer_score(self) -> None:
        status = ReportStatus.model_validate({"type": "static", "status": "completed", "score": 42})
        assert status.score == 42

    def test_report_status_accepts_an_empty_platform(self) -> None:
        status = ReportStatus.model_validate(
            {
                "type": "dynamic",
                "status": "completed",
                "operatingSystem": {"name": "Unknown", "platform": ""},
            }
        )
        assert status.operating_system is not None
        assert status.operating_system.platform == ""

    def test_report_status_accepts_an_unknown_platform(self) -> None:
        status = ReportStatus.model_validate(
            {
                "type": "dynamic",
                "status": "completed",
                "operatingSystem": {"name": "FreeBSD 14", "platform": "freebsd"},
            }
        )
        assert status.operating_system is not None
        assert status.operating_system.platform == "freebsd"

    def test_report_status_optional_fields_nullable(self) -> None:
        status = ReportStatus.model_validate({"type": "static", "status": "in_progress"})
        assert status.level is None
        assert status.score is None
        assert status.operating_system is None
        assert status.metafields == {}
        assert status.region is None

    def test_report_status_metafields(self) -> None:
        status = ReportStatus.model_validate(
            {
                "type": "dynamic",
                "status": "completed",
                "metafields": {
                    "work_path": {"value": "desktop", "label": "Desktop"},
                    "timeout": {"value": 120, "label": "120 Seconds"},
                },
            }
        )
        assert status.metafields["work_path"].label == "Desktop"
        assert status.metafields["timeout"].value == 120

    def test_file_info_without_history(self) -> None:
        info = FileInfo.model_validate(
            {
                "name": "x.exe",
                "sizeBytes": 1024,
                "mimeType": "application/octet-stream",
                "isMimetypeChecked": True,
                "source": {"type": "upload", "url": None},
            }
        )
        assert info.history is None

    def test_file_info_history(self) -> None:
        info = FileInfo.model_validate(
            {
                "name": "x.exe",
                "sizeBytes": 1024,
                "mimeType": "application/octet-stream",
                "isMimetypeChecked": True,
                "source": {"type": "upload", "url": None},
                "history": {
                    "filenames": ["x.exe", "y.exe"],
                    "lastReceivedAt": "2024-06-15T10:30:00.000Z",
                },
            }
        )
        assert info.history is not None
        assert info.history.filenames == ["x.exe", "y.exe"]
        assert info.history.last_received_at == datetime(2024, 6, 15, 10, 30, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Submissions types
# ---------------------------------------------------------------------------


class TestSubmissionTypes:
    def test_submission_created(self, sample_submission_created: dict[str, Any]) -> None:
        sc = SubmissionCreated.model_validate(sample_submission_created)
        assert sc.uuid == sample_submission_created["uuid"]
        assert sc.message == sample_submission_created["message"]

    def test_submission_overview_jobs(self) -> None:
        jobs = SubmissionOverviewJobs.model_validate(
            {"total": 3, "succeeded": 2, "failed": 0, "skipped": 1, "finished": 3}
        )
        assert jobs.finished == jobs.total
        assert jobs.succeeded == 2
        assert jobs.skipped == 1

    def test_submission_score_family_duration(self, sample_submission: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission)
        assert sub.score == 78.5
        assert sub.family == "Sheetrat"
        assert sub.reports[0].duration_seconds == 0.2

    def test_submission_overview(self, sample_submission_overview: dict[str, Any]) -> None:
        ov = SubmissionOverview.model_validate(sample_submission_overview)
        assert ov.status == "completed"
        assert ov.jobs is not None
        assert ov.jobs.total == 3

    def test_submission_list_item(self, sample_submission_list_item: dict[str, Any]) -> None:
        item = SubmissionListItem.model_validate(sample_submission_list_item)
        assert item.uuid == "sub-789"
        assert item.indicators.artifact_count == 7
        assert item.indicators.levels.malicious == 5

    def test_submission_list_item_missing_indicators_raises(
        self, sample_submission_list_item: dict[str, Any]
    ) -> None:
        bad = {**sample_submission_list_item}
        bad.pop("indicators")
        with pytest.raises(ValidationError):
            SubmissionListItem.model_validate(bad)

    def test_paginated_submissions(self, sample_paginated_submissions: dict[str, Any]) -> None:
        page = PaginatedSubmissions.model_validate(sample_paginated_submissions)
        assert page.total == 1
        assert (page.page, page.page_size, page.next) == (1, 20, None)
        assert len(page.items) == 1

    def test_submission_full_detail(self, sample_submission: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission)
        assert sub.uuid == "sub-789"
        assert sub.hashes is not None
        assert sub.hashes.sha256.startswith("e3b0c4")
        assert sub.mitre_techniques == ["T1547.001", "T1071.001"]
        assert sub.indicators.artifact_count == 7

    def test_submission_is_complete(self, sample_submission: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission)
        assert sub.is_complete() is True
        assert sub.has_errors() is False

    def test_submission_not_complete(self, sample_submission: dict[str, Any]) -> None:
        sample_submission["reports"][0]["status"] = "in_progress"
        sample_submission.update(lifecycle="running", finalized=False, finalizedAt=None)
        sub = Submission.model_validate(sample_submission)
        assert sub.is_complete() is False

    def test_submission_has_errors(self, sample_submission: dict[str, Any]) -> None:
        sample_submission["reports"][0]["status"] = "error"
        sub = Submission.model_validate(sample_submission)
        assert sub.is_complete() is True
        assert sub.has_errors() is True

    def test_submission_from_an_older_server(self, sample_submission: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission)
        assert sub.score_breakdown is None
        assert sub.overview.duration_seconds is None
        assert sub.file is not None
        assert sub.file.history is None
        assert all(report.metafields == {} for report in sub.reports)
        assert all(tag.author is None for tag in sub.tags)

    def test_submission_detail_fields(self, sample_submission_detail: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission_detail)
        assert sub.overview.duration_seconds == 42.7
        assert sub.file is not None
        assert sub.file.history is not None
        assert sub.file.history.filenames == ["test.exe", "invoice.exe"]
        assert sub.file.history.last_received_at == datetime(
            2024, 6, 15, 10, 30, tzinfo=timezone.utc
        )
        assert sub.reports[0].metafields["work_path"].value == "desktop"
        assert sub.reports[0].metafields["dump_collector"].label == "Enabled"
        assert sub.reports[1].metafields == {}
        assert [tag.author for tag in sub.tags] == ["system", "user"]

    def test_submission_score_breakdown(self, sample_submission_detail: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission_detail)
        breakdown = sub.score_breakdown
        assert breakdown is not None
        assert breakdown.level == "malicious"
        assert breakdown.score == sub.score
        assert breakdown.cap == 95
        assert [c.score for c in breakdown.contributors] == [95, 62.5]
        assert breakdown.contributors[1].level == "suspicious"

    def test_score_breakdown_keeps_unknown_level(
        self, sample_score_breakdown: dict[str, Any]
    ) -> None:
        payload = {**sample_score_breakdown, "level": "ml_model", "cap": None}
        payload["contributors"] = [{**payload["contributors"][0], "level": "informative"}]
        breakdown = ScoreBreakdown.model_validate(payload)
        assert breakdown.level == "ml_model"
        assert breakdown.cap is None
        assert breakdown.contributors[0].level == "informative"

    def test_pure_url_submission_has_no_score(self, sample_submission: dict[str, Any]) -> None:
        payload = {
            **sample_submission,
            "type": "url",
            "filename": None,
            "url": "https://example.com",
            "hashes": None,
            "file": None,
            "level": "unknown",
            "score": None,
            "scoreBreakdown": None,
        }
        sub = Submission.model_validate(payload)
        assert sub.score is None
        assert sub.score_breakdown is None

    def test_submission_detail_round_trip(self, sample_submission_detail: dict[str, Any]) -> None:
        first = Submission.model_validate(sample_submission_detail)
        second = Submission.model_validate(first.model_dump(by_alias=True, mode="json"))
        assert second == first

    def test_submission_round_trip(self, sample_submission: dict[str, Any]) -> None:
        first = Submission.model_validate(sample_submission)
        dumped = first.model_dump(by_alias=True, mode="json")
        second = Submission.model_validate(dumped)
        assert second.mitre_techniques == first.mitre_techniques
        assert second.indicators.artifact_count == first.indicators.artifact_count


# ---------------------------------------------------------------------------
# Indicators surface
# ---------------------------------------------------------------------------


class TestIndicatorsSurfaceTypes:
    def test_indicator_levels(self) -> None:
        levels = IndicatorLevels.model_validate({"malicious": 1, "suspicious": 2, "benign": 3})
        assert levels.malicious == 1
        assert levels.benign == 3

    def test_indicator(self, sample_indicator: dict[str, Any]) -> None:
        ind = Indicator.model_validate(sample_indicator)
        assert ind.id == "ind-1"
        assert ind.attack_codes == ["T1547.001"]
        assert ind.event_ids == [42, 43]
        assert ind.syscall_line_numbers == [12, 100]

    def test_indicator_keeps_one_description(self, sample_indicator: dict[str, Any]) -> None:
        ind = Indicator.model_validate({**sample_indicator, "scoreMaximum": 100})
        assert ind.description == sample_indicator["description"]

    def test_indicator_accepts_a_fractional_score(self, sample_indicator: dict[str, Any]) -> None:
        indicator = Indicator.model_validate({**sample_indicator, "score": 7.5})
        assert indicator.score == 7.5

    def test_indicator_keeps_an_integer_score(self, sample_indicator: dict[str, Any]) -> None:
        indicator = Indicator.model_validate({**sample_indicator, "score": 8})
        assert indicator.score == 8

    def test_indicator_category_is_list(self, sample_indicator: dict[str, Any]) -> None:
        ind = Indicator.model_validate(sample_indicator)
        assert ind.category == ["evasion", "persistence"]

    def test_indicator_missing_field_raises(self, sample_indicator: dict[str, Any]) -> None:
        bad = {**sample_indicator}
        bad.pop("attackCodes")
        with pytest.raises(ValidationError):
            Indicator.model_validate(bad)

    def test_indicator_round_trip(self, sample_indicator: dict[str, Any]) -> None:
        first = Indicator.model_validate(sample_indicator)
        dumped = first.model_dump(by_alias=True)
        second = Indicator.model_validate(dumped)
        assert second.attack_codes == first.attack_codes

    def test_indicator_without_v2_fields(self, sample_indicator: dict[str, Any]) -> None:
        ind = Indicator.model_validate(sample_indicator)
        assert ind.pid_gens is None
        assert ind.why_this_level is None
        assert ind.not_observed is None
        assert ind.outcome is None
        assert ind.score_note is None
        assert ind.related is None
        assert ind.actor is None
        assert ind.target is None
        assert ind.t_offset_seconds is None
        assert ind.span_seconds is None
        assert ind.occurrences is None
        assert ind.artifacts is None
        assert ind.dynamic_indicator_id is None

    def test_indicator_v2_fields(self, sample_indicator_v2: dict[str, Any]) -> None:
        ind = Indicator.model_validate(sample_indicator_v2)
        assert ind.pid_gens == [1, 2]
        assert ind.why_this_level is not None
        assert ind.not_observed == ["No network connection from svchost.exe"]
        assert ind.outcome == "svchost.exe ran the injected code."
        assert ind.score_note == "Score: base 90 x confidence 1.05 = 95 (cap 95)."
        assert ind.t_offset_seconds == 4.2
        assert ind.span_seconds == 1.5
        assert ind.occurrences == 3
        assert ind.actor == IndicatorActor(
            image="word.exe", pid=3448, pid_gen=1, lineage="explorer.exe > word.exe"
        )
        assert ind.target == IndicatorTarget(kind="process", value="svchost.exe")
        assert ind.related is not None
        first, second = ind.related
        assert isinstance(first, IndicatorRelated)
        assert first.event_id == 1024
        assert second.event_id is None

    def test_indicator_score_note_without_known_form(
        self, sample_indicator_v2: dict[str, Any]
    ) -> None:
        ind = Indicator.model_validate(
            {
                **sample_indicator_v2,
                "scoreNote": None,
            }
        )
        assert ind.score_note is None

    def test_indicator_actor_with_null_process_fields(
        self, sample_indicator_v2: dict[str, Any]
    ) -> None:
        ind = Indicator.model_validate(
            {
                **sample_indicator_v2,
                "actor": {"image": "word.exe", "pid": None, "pidGen": None, "lineage": None},
                "target": {"kind": None, "value": None},
            }
        )
        assert ind.actor == IndicatorActor(image="word.exe")
        assert ind.target == IndicatorTarget()

    def test_indicator_overview_row_fields(self, sample_overview_indicator: dict[str, Any]) -> None:
        ind = Indicator.model_validate(sample_overview_indicator)
        assert ind.id == ""
        assert ind.category == ["dynamic_scan"]
        assert ind.artifacts == ["507f1f77bcf86cd799439015"]
        assert ind.dynamic_indicator_id == "507f1f77bcf86cd799439011"

    def test_indicator_v2_round_trip(self, sample_indicator_v2: dict[str, Any]) -> None:
        first = Indicator.model_validate(sample_indicator_v2)
        second = Indicator.model_validate(first.model_dump(by_alias=True))
        assert second == first

    def test_indicators_response(self, sample_indicators_response: dict[str, Any]) -> None:
        resp = IndicatorsResponse.model_validate(sample_indicators_response)
        assert resp.total == 1
        assert resp.levels.malicious == 5
        assert isinstance(resp.items[0], Indicator)

    def test_ioc(self, sample_ioc: dict[str, Any]) -> None:
        ioc = IoC.model_validate(sample_ioc)
        assert ioc.type == "domain"

    def test_iocs_response(self, sample_iocs_response: dict[str, Any]) -> None:
        resp = IoCsResponse.model_validate(sample_iocs_response)
        assert resp.total == 1
        assert isinstance(resp.items[0], IoC)

    def test_yara_rule(self, sample_yara_rule: dict[str, Any]) -> None:
        rule = YaraRule.model_validate(sample_yara_rule)
        assert rule.rule == "Trojan_Generic"
        assert (rule.level, rule.tag, rule.family) == ("malicious", "malicious", None)

    def test_yara_rules_response(self, sample_yara_rules_response: dict[str, Any]) -> None:
        resp = YaraRulesResponse.model_validate(sample_yara_rules_response)
        assert isinstance(resp.items[0], YaraRule)

    def test_paginated_indicator_surfaces_expose_the_full_envelope(
        self,
        sample_iocs_response: dict[str, Any],
        sample_indicators_response: dict[str, Any],
        sample_yara_rules_response: dict[str, Any],
    ) -> None:
        for resp in (
            IoCsResponse.model_validate(sample_iocs_response),
            IndicatorsResponse.model_validate(sample_indicators_response),
            YaraRulesResponse.model_validate(sample_yara_rules_response),
        ):
            assert (resp.page, resp.page_size, resp.next) == (1, 20, None)

    def test_extracted_config(self, sample_extracted_config: dict[str, Any]) -> None:
        cfg = ExtractedConfig.model_validate(sample_extracted_config)
        assert cfg.family == "AgentTesla"
        assert cfg.c2s == ["http://evil.com"]
        assert cfg.c2_details[0].raw == "http://evil.com"
        assert (cfg.c2_details[0].host, cfg.c2_details[0].port, cfg.c2_details[0].url) == (
            "evil.com",
            None,
            "http://evil.com",
        )
        assert cfg.config_hash is not None
        assert cfg.config["version"] == "1.0"

    def test_extracted_configs_response(
        self, sample_extracted_configs_response: dict[str, Any]
    ) -> None:
        resp = ExtractedConfigsResponse.model_validate(sample_extracted_configs_response)
        assert isinstance(resp.items[0], ExtractedConfig)

    def test_artifact_hashes(self) -> None:
        h = ArtifactHashes.model_validate({"md5": "a", "sha1": "b", "sha256": "c"})
        assert h.sha256 == "c"

    @pytest.mark.parametrize(
        "artifact_type",
        [
            "sample",
            "compressed_file_entry",
            "malware_config",
            "memory_dump",
            "file_dump",
            "pcap",
            "deobfuscated_code",
            "process_dump",
            "unpacked_file",
            "yara_rule",
            "email_file",
            "email_attachment",
            "embedded_file",
            "unknown",
            "downloaded_file",
            "page_source",
        ],
    )
    def test_artifact_accepts_all_known_types(
        self, sample_artifact: dict[str, Any], artifact_type: str
    ) -> None:
        artifact = Artifact.model_validate({**sample_artifact, "type": artifact_type})
        assert artifact.type == artifact_type
        assert isinstance(artifact.hashes, ArtifactHashes)

    def test_artifact_keeps_an_unknown_type(self, sample_artifact: dict[str, Any]) -> None:
        artifact = Artifact.model_validate({**sample_artifact, "type": "future_artifact_type"})
        assert artifact.type == "future_artifact_type"

    def test_artifact_without_analysis_fields(self, sample_artifact: dict[str, Any]) -> None:
        artifact = Artifact.model_validate(sample_artifact)
        assert artifact.analysis_status is None
        assert artifact.analysis_trigger is None
        assert artifact.analysis_reason is None
        assert artifact.download_link is None

    def test_artifact_analysis_fields(self, sample_artifact_v2: dict[str, Any]) -> None:
        artifact = Artifact.model_validate(sample_artifact_v2)
        assert artifact.source == "dynamic_report"
        assert artifact.analysis_status == "skipped"
        assert artifact.analysis_trigger == "auto"
        assert artifact.analysis_reason == (
            "Artifact exceeds the maximum file size supported for engine analysis."
        )
        assert artifact.download_link == (
            "/public-api/submissions/a1b2c3d4-e5f6-7890-abcd-ef1234567890"
            "/download/artifact/507f1f77bcf86cd799439015"
        )

    def test_artifact_not_analyzed(self, sample_artifact_v2: dict[str, Any]) -> None:
        artifact = Artifact.model_validate(
            {
                **sample_artifact_v2,
                "analysisStatus": "not_analyzed",
                "analysisTrigger": None,
                "analysisReason": None,
            }
        )
        assert artifact.analysis_status == "not_analyzed"
        assert artifact.analysis_trigger is None
        assert artifact.analysis_reason is None

    def test_artifact_keeps_unknown_analysis_values(
        self, sample_artifact_v2: dict[str, Any]
    ) -> None:
        artifact = Artifact.model_validate(
            {
                **sample_artifact_v2,
                "source": "future_source",
                "analysisStatus": "future_status",
                "analysisTrigger": "future_trigger",
            }
        )
        assert artifact.source == "future_source"
        assert artifact.analysis_status == "future_status"
        assert artifact.analysis_trigger == "future_trigger"

    def test_artifact_job(self, sample_artifact_jobs_response: dict[str, Any]) -> None:
        jobs = [ArtifactJob.model_validate(item) for item in sample_artifact_jobs_response["items"]]
        assert [job.engine_type for job in jobs] == [
            "static_scan",
            "ioc_extractor",
            "config_extractor",
        ]
        assert [job.status for job in jobs] == ["success", "failed", "skipped"]
        assert [job.error_code for job in jobs] == [None, "JOB_DEAD_LETTERED", "JOB_SKIPPED"]

    def test_artifact_job_keeps_unknown_values(self) -> None:
        job = ArtifactJob.model_validate(
            {"engineType": "future_engine", "status": "future_status", "errorCode": "JOB_NEW"}
        )
        assert job.engine_type == "future_engine"
        assert job.status == "future_status"
        assert job.error_code == "JOB_NEW"

    def test_artifact_job_without_error_code(self) -> None:
        job = ArtifactJob.model_validate({"engineType": "static_scan", "status": "running"})
        assert job.error_code is None

    def test_artifacts_response(self, sample_artifacts_response: dict[str, Any]) -> None:
        resp = ArtifactsResponse.model_validate(sample_artifacts_response)
        assert isinstance(resp.items[0], Artifact)
        assert resp.items[0].hashes.sha256.startswith("e3b0c4")

    def test_overview_summary(self, sample_overview_summary: dict[str, Any]) -> None:
        summary = OverviewSummary.model_validate(sample_overview_summary)
        assert summary.indicators.total == 10
        assert summary.indicators.levels.malicious == 5
        assert summary.behavior_event_count == 200
        assert summary.syscall_count == 1500
        assert summary.network is not None
        assert summary.network.dns_count == 15

    def test_overview_summary_score_family(self, sample_overview_summary: dict[str, Any]) -> None:
        s = OverviewSummary.model_validate(sample_overview_summary)
        assert s.score == 84.0
        assert s.family == "Sheetrat"

    def test_overview_summary_without_network(
        self, sample_overview_summary: dict[str, Any]
    ) -> None:
        sample_overview_summary["network"] = None
        summary = OverviewSummary.model_validate(sample_overview_summary)
        assert summary.network is None

    def test_overview_summary_network_v2_unavailable(
        self, sample_overview_summary: dict[str, Any]
    ) -> None:
        sample_overview_summary["network"] = {
            "dnsCount": 0,
            "httpCount": 0,
            "tcpCount": 0,
            "udpCount": 0,
            "threatCount": 0,
            "countsAvailable": False,
            "availability": {
                "state": "unavailable",
                "reason": "capture_unavailable",
                "coverage": "none",
            },
            "sourceScope": "none",
            "expiredCategories": ["network_dns_queries"],
        }
        network = OverviewSummary.model_validate(sample_overview_summary).network
        assert network is not None
        assert network.dns_count == 0
        assert network.counts_available is False
        assert network.availability == NetworkAvailability(
            state="unavailable", reason="capture_unavailable", coverage="none"
        )
        assert network.source_scope == "none"
        assert network.expired_categories == ["network_dns_queries"]

    def test_overview_summary_network_legacy_has_no_availability(
        self, sample_overview_summary: dict[str, Any]
    ) -> None:
        network = OverviewSummary.model_validate(sample_overview_summary).network
        assert network is not None
        assert network.dns_count == 15
        assert network.counts_available is None
        assert network.expired_categories is None
        assert network.availability is None
        assert network.source_scope is None

    def test_overview_summary_network_explicit_null_and_unknown_values(
        self, sample_overview_summary: dict[str, Any]
    ) -> None:
        sample_overview_summary["network"].update(
            {"countsAvailable": None, "availability": None, "sourceScope": None}
        )
        network = OverviewSummary.model_validate(sample_overview_summary).network
        assert network is not None
        assert network.counts_available is None
        assert network.availability is None
        assert network.source_scope is None

        sample_overview_summary["network"].update(
            {
                "availability": {"state": "future_state", "reason": None, "coverage": "future_cov"},
                "sourceScope": "future_scope",
            }
        )
        network = OverviewSummary.model_validate(sample_overview_summary).network
        assert network is not None
        assert network.availability is not None
        assert network.availability.state == "future_state"
        assert network.source_scope == "future_scope"

    def test_overview_summary_round_trip(self, sample_overview_summary: dict[str, Any]) -> None:
        first = OverviewSummary.model_validate(sample_overview_summary)
        dumped = first.model_dump(by_alias=True)
        assert "behaviorEventCount" in dumped
        second = OverviewSummary.model_validate(dumped)
        assert second.behavior_event_count == first.behavior_event_count


# ---------------------------------------------------------------------------
# Network types
# ---------------------------------------------------------------------------


class TestNetworkTypes:
    def test_network_summary(self, sample_network_summary: dict[str, Any]) -> None:
        s = NetworkSummary.model_validate(sample_network_summary)
        assert s.dns_count == 15
        assert s.pcap_available is True

    def test_network_summary_v2_unavailable(self, sample_network_summary: dict[str, Any]) -> None:
        payload = {
            **sample_network_summary,
            "pcapAvailable": False,
            "countsAvailable": False,
            "availability": {
                "state": "unavailable",
                "reason": "capture_unavailable",
                "coverage": "none",
            },
            "sourceScope": "none",
            "expiredCategories": ["network_dns_queries"],
        }
        s = NetworkSummary.model_validate(payload)
        assert s.counts_available is False
        assert s.availability == NetworkAvailability(
            state="unavailable", reason="capture_unavailable", coverage="none"
        )
        assert s.source_scope == "none"
        assert s.expired_categories == ["network_dns_queries"]
        assert s.pcap_available is False

    def test_network_summary_legacy_has_no_availability(
        self, sample_network_summary: dict[str, Any]
    ) -> None:
        s = NetworkSummary.model_validate(sample_network_summary)
        assert s.counts_available is None
        assert s.expired_categories is None
        assert s.availability is None
        assert s.source_scope is None
        assert s.dns_count == 15
        assert s.pcap_available is True

    def test_network_summary_legacy_explicit_nulls(
        self, sample_network_summary: dict[str, Any]
    ) -> None:
        payload = {
            **sample_network_summary,
            "countsAvailable": True,
            "availability": None,
            "sourceScope": None,
        }
        s = NetworkSummary.model_validate(payload)
        assert s.counts_available is True
        assert s.availability is None

    def test_unknown_enum_values_parse(
        self,
        sample_network_summary: dict[str, Any],
        sample_dns_query: dict[str, Any],
    ) -> None:
        s = NetworkSummary.model_validate(
            {
                **sample_network_summary,
                "availability": {"state": "future_state", "reason": None, "coverage": "future_cov"},
                "sourceScope": "future_scope",
            }
        )
        assert s.availability is not None
        assert s.availability.state == "future_state"
        assert s.availability.coverage == "future_cov"
        assert s.source_scope == "future_scope"
        assert DnsQuery.model_validate({**sample_dns_query, "sourceScope": "x"}).source_scope == "x"

    def test_network_availability_null_reason(self) -> None:
        a = NetworkAvailability.model_validate(
            {"state": "observed", "reason": None, "coverage": "complete"}
        )
        assert a.reason is None

    def test_list_rows_source_scope(
        self,
        sample_dns_query: dict[str, Any],
        sample_http_request: dict[str, Any],
        sample_network_threat: dict[str, Any],
    ) -> None:
        assert DnsQuery.model_validate(sample_dns_query).source_scope is None
        dns = DnsQuery.model_validate({**sample_dns_query, "sourceScope": "sample_attributed"})
        assert dns.source_scope == "sample_attributed"
        http = HttpRequest.model_validate(
            {**sample_http_request, "sourceScope": "submission_ip_scoped"}
        )
        assert http.source_scope == "submission_ip_scoped"
        threat = NetworkThreat.model_validate({**sample_network_threat, "sourceScope": "none"})
        assert threat.source_scope == "none"

    def test_network_summary_round_trip(self, sample_network_summary: dict[str, Any]) -> None:
        first = NetworkSummary.model_validate(sample_network_summary)
        dumped = first.model_dump(by_alias=True)
        assert "pcapAvailable" in dumped
        second = NetworkSummary.model_validate(dumped)
        assert second.pcap_available is True

    def test_dns_query(self, sample_dns_query: dict[str, Any]) -> None:
        q = DnsQuery.model_validate(sample_dns_query)
        assert q.host == "malware.example.com"
        assert q.type == "A"
        assert q.rcode == "NOERROR"

    @pytest.mark.parametrize("record_type", ["HTTPS", "SVCB"])
    def test_dns_query_accepts_any_record_type(
        self, sample_dns_query: dict[str, Any], record_type: str
    ) -> None:
        q = DnsQuery.model_validate({**sample_dns_query, "type": record_type, "rcode": "TIMEOUT"})
        assert q.type == record_type

    def test_dns_query_type_may_be_null_or_absent(self, sample_dns_query: dict[str, Any]) -> None:
        assert DnsQuery.model_validate({**sample_dns_query, "type": None}).type is None
        without_type = {k: v for k, v in sample_dns_query.items() if k != "type"}
        assert DnsQuery.model_validate(without_type).type is None

    def test_http_request(self, sample_http_request: dict[str, Any]) -> None:
        h = HttpRequest.model_validate(sample_http_request)
        assert h.host == "malware.example.com"
        assert h.ip == "192.168.1.100"
        assert h.port == 80
        assert h.country == "US"

    def test_http_request_country_optional(self, sample_http_request: dict[str, Any]) -> None:
        no_country = {**sample_http_request}
        no_country.pop("country")
        h = HttpRequest.model_validate(no_country)
        assert h.country is None

    def test_http_request_attempt_fields_default_to_empty(
        self, sample_http_request: dict[str, Any]
    ) -> None:
        h = HttpRequest.model_validate(sample_http_request)
        assert (h.method, h.path, h.apis, h.requests_sent) == (None, None, [], None)
        assert not hasattr(h, "url")

    def test_connection_packets(self) -> None:
        p = ConnectionPackets.model_validate({"sent": 1, "received": 2, "empty": False})
        assert p.sent == 1
        assert p.empty is False

    def test_connection_tcp(self, sample_tcp_connection: dict[str, Any]) -> None:
        c = Connection.model_validate(sample_tcp_connection)
        assert c.protocol == "tcp"
        assert c.destination_ip == "8.8.8.8"
        assert c.destination_port == 443
        assert c.packets.sent == 10

    def test_connection_udp(self, sample_udp_connection: dict[str, Any]) -> None:
        c = Connection.model_validate(sample_udp_connection)
        assert c.protocol == "udp"
        assert c.destination_port == 53

    def test_connection_round_trip(self, sample_tcp_connection: dict[str, Any]) -> None:
        first = Connection.model_validate(sample_tcp_connection)
        dumped = first.model_dump(by_alias=True)
        assert "destinationIp" in dumped
        second = Connection.model_validate(dumped)
        assert second.destination_ip == first.destination_ip

    def test_network_threat(self, sample_network_threat: dict[str, Any]) -> None:
        t = NetworkThreat.model_validate(sample_network_threat)
        assert t.signature == "ET MALWARE Trojan Communication"
        assert (t.protocol, t.app_proto) == ("tcp", "TLS")
        assert t.destination_port == 443
        assert t.tls is not None
        assert t.tls.ja3_hash == "abc123"

    @pytest.mark.parametrize("severity", ["high", "medium", "low", "info"])
    def test_network_threat_accepts_every_known_severity(
        self, sample_network_threat: dict[str, Any], severity: str
    ) -> None:
        t = NetworkThreat.model_validate({**sample_network_threat, "severity": severity})
        assert t.severity == severity

    def test_network_threat_keeps_an_unknown_severity(
        self, sample_network_threat: dict[str, Any]
    ) -> None:
        t = NetworkThreat.model_validate({**sample_network_threat, "severity": "critical"})
        assert t.severity == "critical"

    def test_network_threat_without_tls(self, sample_network_threat: dict[str, Any]) -> None:
        sample_network_threat["tls"] = None
        t = NetworkThreat.model_validate(sample_network_threat)
        assert t.tls is None

    def test_network_threat_tls_round_trip(self, sample_network_threat: dict[str, Any]) -> None:
        tls_payload = sample_network_threat["tls"]
        tls = NetworkThreatTls.model_validate(tls_payload)
        dumped = tls.model_dump(by_alias=True)
        assert "ja3Hash" in dumped
        again = NetworkThreatTls.model_validate(dumped)
        assert again.sni == "evil.com"


# ---------------------------------------------------------------------------
# Process / behaviour / syscall types
# ---------------------------------------------------------------------------


class TestNetworkRowSourceTypes:
    def test_older_server_rows_keep_every_field_and_default_the_source(
        self,
        sample_dns_query: dict[str, Any],
        sample_http_request: dict[str, Any],
        sample_tcp_connection: dict[str, Any],
        sample_network_threat: dict[str, Any],
    ) -> None:
        rows = [
            DnsQuery.model_validate(sample_dns_query),
            HttpRequest.model_validate(sample_http_request),
            Connection.model_validate(sample_tcp_connection),
            NetworkThreat.model_validate(sample_network_threat),
        ]
        for row in rows:
            assert row.attribution is None
            assert row.attribution_reason is None
            assert row.process is None
        assert rows[2].ip_version is None and rows[3].ip_version is None
        assert rows[0].rcode == "NOERROR"
        assert rows[2].destination_port == 443

    def test_rows_with_sources(self, sample_dns_query: dict[str, Any]) -> None:
        q = DnsQuery.model_validate(
            {
                **sample_dns_query,
                "rcode": "TIMEOUT",
                "attribution": "sample_child",
                "attributionReason": "pid 2001 child",
                "process": {"pid": 2001, "image": "C:\\Windows\\System32\\cmd.exe"},
            }
        )
        assert q.attribution == "sample_child"
        assert q.attribution_reason == "pid 2001 child"
        assert q.process is not None and q.process.pid == 2001
        assert q.process.image == "C:\\Windows\\System32\\cmd.exe"
        assert q.rcode == "TIMEOUT"

    def test_unknown_source_value_does_not_fail(self, sample_http_request: dict[str, Any]) -> None:
        r = HttpRequest.model_validate({**sample_http_request, "attribution": "future_source"})
        assert r.attribution == "future_source"

    def test_summary_windows_background_count(self, sample_network_summary: dict[str, Any]) -> None:
        assert (
            NetworkSummary.model_validate(sample_network_summary).windows_background_count is None
        )
        s = NetworkSummary.model_validate({**sample_network_summary, "windowsBackgroundCount": 7})
        assert s.windows_background_count == 7


class TestProcessTypes:
    def test_process(self, sample_process: dict[str, Any]) -> None:
        p = Process.model_validate(sample_process)
        assert p.pid == 1234
        assert p.network.count == 1
        assert p.events.items[0].type == "file"

    def test_processes_response(self, sample_processes_response: dict[str, Any]) -> None:
        resp = ProcessesResponse.model_validate(sample_processes_response)
        assert resp.total == 1
        assert isinstance(resp.items[0], Process)

    def test_process_tree_recursive(self, sample_process_tree_response: dict[str, Any]) -> None:
        resp = ProcessTreeResponse.model_validate(sample_process_tree_response)
        assert len(resp.nodes) == 1
        root = resp.nodes[0]
        assert root.pid == 1234
        assert len(root.children) == 1
        child = root.children[0]
        assert isinstance(child, ProcessTreeNode)
        assert child.pid == 5678
        assert child.children == []

    def test_process_tree_round_trip(self, sample_process_tree_response: dict[str, Any]) -> None:
        first = ProcessTreeResponse.model_validate(sample_process_tree_response)
        dumped = first.model_dump(by_alias=True)
        second = ProcessTreeResponse.model_validate(dumped)
        assert second.nodes[0].children[0].pid == 5678


class TestKillchainTypes:
    def test_killchain(self, sample_killchain: dict[str, Any]) -> None:
        kc = Killchain.model_validate(sample_killchain)
        assert kc.dump_collector_enabled is True
        coverage = kc.artifact_inventory_coverage
        assert coverage is not None
        assert coverage.source_status == "available"
        assert coverage.unretained_rows_omitted == 0
        process = kc.created_processes[0]
        assert isinstance(process, KillchainProcess)
        assert (process.pid, process.pid_gen) == (1508, 4)
        assert process.name == "payload.exe"
        assert process.cwd == "C:\\Users\\Public"
        assert process.exited_at == datetime(2026, 9, 25, 22, 44, 44, 100000, tzinfo=timezone.utc)
        assert process.events.count == 87
        assert process.network.items[0].port == 443
        group = kc.dropped_files[0]
        assert group.process.image == "C:\\Users\\analyst\\Desktop\\payload.exe"
        dropped = group.files[0]
        assert isinstance(dropped, KillchainDroppedFile)
        assert dropped.artifact_id == "65f0aa000000000000000001"
        assert dropped.analysis_status == "analyzed"
        assert dropped.retention == "retained"
        assert dropped.event_seq == 1182
        region = kc.mem_dumps[0].regions[0]
        assert (region.offset_start, region.offset_end) == ("0x400000", "0x401000")
        dump = region.dumps[0]
        assert isinstance(dump, KillchainDumpFile)
        assert dump.file_name == "C:\\dumps\\2244_0x400000.dmp"
        assert dump.size_bytes == 4096
        assert dump.analysis_status == "not_analyzed"

    def test_v1_killchain_has_null_v2_fields(self, sample_killchain_v1: dict[str, Any]) -> None:
        kc = Killchain.model_validate(sample_killchain_v1)
        assert kc.artifact_inventory_coverage is None
        assert kc.mem_dumps == []
        process = kc.created_processes[0]
        assert process.pid_gen is None
        assert process.origin is None
        assert process.started_at is None
        assert process.cwd is None
        group = kc.dropped_files[0]
        assert group.process.pid_gen is None
        dropped = group.files[0]
        assert dropped.artifact_id is None
        assert dropped.analysis_status == "not_applicable"
        assert dropped.retention is None
        assert dropped.event_seq is None

    def test_killchain_keeps_unknown_enum_values(self, sample_killchain: dict[str, Any]) -> None:
        payload = sample_killchain
        payload["createdProcesses"][0]["origin"] = "scheduler"
        dropped = payload["droppedFiles"][0]["files"][0]
        dropped["retention"] = "future_retention"
        dropped["analysisStatus"] = "future_status"
        payload["artifactInventoryCoverage"]["sourceStatus"] = "unavailable"
        payload["artifactInventoryCoverage"]["sourceError"] = "future_error"
        kc = Killchain.model_validate(payload)
        assert kc.created_processes[0].origin == "scheduler"
        file = kc.dropped_files[0].files[0]
        assert file.retention == "future_retention"
        assert file.analysis_status == "future_status"
        assert kc.artifact_inventory_coverage is not None
        assert kc.artifact_inventory_coverage.source_error == "future_error"

    def test_killchain_inventory_source_error_is_a_sentence(
        self, sample_killchain: dict[str, Any]
    ) -> None:
        sentence = "Not available because the file capture folder was missing"
        payload = sample_killchain
        payload["artifactInventoryCoverage"]["sourceStatus"] = "unavailable"
        payload["artifactInventoryCoverage"]["sourceError"] = sentence
        kc = Killchain.model_validate(payload)
        assert kc.artifact_inventory_coverage is not None
        assert kc.artifact_inventory_coverage.source_error == sentence

    def test_killchain_round_trip(self, sample_killchain: dict[str, Any]) -> None:
        first = Killchain.model_validate(sample_killchain)
        dumped = first.model_dump(by_alias=True)
        assert dumped["droppedFiles"][0]["files"][0]["artifactId"] == "65f0aa000000000000000001"
        assert dumped["createdProcesses"][0]["cwd"] == "C:\\Users\\Public"
        assert Killchain.model_validate(dumped) == first

    def test_killchain_requires_the_process_lists(self, sample_killchain: dict[str, Any]) -> None:
        del sample_killchain["createdProcesses"]
        with pytest.raises(ValidationError):
            Killchain.model_validate(sample_killchain)


class TestBehaviourTypes:
    def test_behaviour_event(self, sample_behaviour_event: dict[str, Any]) -> None:
        e = BehaviourEvent.model_validate(sample_behaviour_event)
        assert e.process.name == "evil.exe"
        assert e.event_id == 42
        assert e.event_count == 1
        assert e.syscall_line_number == 100
        assert e.details["path"] == "C:\\evil.dll"

    def test_behaviours_response(self, sample_behaviours_response: dict[str, Any]) -> None:
        resp = BehavioursResponse.model_validate(sample_behaviours_response)
        assert resp.total == 1
        assert resp.page == 1
        assert resp.page_size == 100
        assert resp.next is None
        assert isinstance(resp.items[0], BehaviourEvent)

    def test_behaviour_event_round_trip(self, sample_behaviour_event: dict[str, Any]) -> None:
        first = BehaviourEvent.model_validate(sample_behaviour_event)
        dumped = first.model_dump(by_alias=True)
        assert dumped["process"]["name"] == "evil.exe"
        assert "eventId" in dumped
        second = BehaviourEvent.model_validate(dumped)
        assert second.event_id == 42

    def test_behaviour_event_accepts_a_fractional_timestamp(
        self, sample_behaviour_event: dict[str, Any]
    ) -> None:
        e = BehaviourEvent.model_validate({**sample_behaviour_event, "timestamp": 1790376279.35})
        assert e.timestamp == 1790376279.35

    def test_behaviour_event_accepts_a_zero_timestamp(
        self, sample_behaviour_event: dict[str, Any]
    ) -> None:
        e = BehaviourEvent.model_validate({**sample_behaviour_event, "timestamp": 0})
        assert e.timestamp == 0

    def test_behaviour_event_keeps_an_integer_timestamp(
        self, sample_behaviour_event: dict[str, Any]
    ) -> None:
        e = BehaviourEvent.model_validate(sample_behaviour_event)
        assert e.timestamp == 1700000000

    def test_behaviour_event_without_timestamp(
        self, sample_behaviour_event: dict[str, Any]
    ) -> None:
        payload = {k: v for k, v in sample_behaviour_event.items() if k != "timestamp"}
        e = BehaviourEvent.model_validate(payload)
        assert e.timestamp is None


class TestSyscallTypes:
    def test_syscalls_response(self, sample_syscalls_response: dict[str, Any]) -> None:
        resp = SyscallsResponse.model_validate(sample_syscalls_response)
        assert resp.total == 2
        assert resp.items[0].startswith("00:00:01")


# ---------------------------------------------------------------------------
# CDR / static-scan / signature-check
# ---------------------------------------------------------------------------


class TestCdrTypes:
    def test_cdr_singleton(self, sample_cdr_response: dict[str, Any]) -> None:
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.submission == "uuid-1"
        assert resp.sanitized == ["doc.pdf"]
        assert resp.removed == ["macro1"]
        assert resp.sanitized_file_info is not None
        assert resp.sanitized_file_info.file_type == "PDF"
        assert resp.sanitized_file_info.size_bytes == 1024
        assert resp.sanitized_file_info.details[0].action == "removed"
        assert resp.elapsed_seconds == 43.0
        assert "metafields" not in type(resp).model_fields

    def test_cdr_detail_data_as_a_string_list(self, sample_cdr_response: dict[str, Any]) -> None:
        sample_cdr_response["sanitizedFileInfo"]["details"] = [
            {"name": "macro", "action": "removed", "data": ["AutoOpen", "Document_Open"]}
        ]
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.sanitized_file_info is not None
        assert resp.sanitized_file_info.details[0].data == ["AutoOpen", "Document_Open"]

    def test_cdr_detail_data_as_an_object(self, sample_cdr_response: dict[str, Any]) -> None:
        sample_cdr_response["sanitizedFileInfo"]["details"] = [
            {"name": "macro", "action": "removed", "data": {"count": 2}}
        ]
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.sanitized_file_info is not None
        assert resp.sanitized_file_info.details[0].data == {"count": 2}

    def test_cdr_detail_data_as_a_string(self, sample_cdr_response: dict[str, Any]) -> None:
        sample_cdr_response["sanitizedFileInfo"]["details"] = [
            {"name": "macro", "action": "removed", "data": "AutoOpen"}
        ]
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.sanitized_file_info is not None
        assert resp.sanitized_file_info.details[0].data == "AutoOpen"

    def test_cdr_detail_from_an_older_server(self, sample_cdr_response: dict[str, Any]) -> None:
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.sanitized_file_info is not None
        detail = resp.sanitized_file_info.details[0]
        assert detail.count is None
        assert detail.sha256 is None
        assert detail.description is None
        assert detail.file_name is None
        assert detail.details == []

    def test_cdr_nested_details(self, sample_cdr_nested_response: dict[str, Any]) -> None:
        resp = CdrResponse.model_validate(sample_cdr_nested_response)
        assert resp.sanitized_file_info is not None
        [member] = resp.sanitized_file_info.details
        assert member.count == 2
        assert member.sha256 == ["cd" * 32]
        assert member.description == "Inner document"
        assert member.file_name == "invoice.docx"
        [nested] = member.details
        assert isinstance(nested, CdrSanitizedFileInfoDetail)
        assert nested.name == "Macros"
        assert nested.action == "removed"
        assert nested.data == ["AutoOpen"]
        assert nested.details == []

    def test_cdr_detail_keeps_an_unknown_action(self, sample_cdr_response: dict[str, Any]) -> None:
        sample_cdr_response["sanitizedFileInfo"]["details"] = [
            {"name": "macro", "action": "quarantined", "data": None}
        ]
        resp = CdrResponse.model_validate(sample_cdr_response)
        assert resp.sanitized_file_info is not None
        assert resp.sanitized_file_info.details[0].action == "quarantined"


class TestStaticScanTypes:
    def test_static_scan_singleton_and_extra(
        self, sample_static_scan_response: dict[str, Any]
    ) -> None:
        resp = StaticScanResponse.model_validate(sample_static_scan_response)
        assert resp.submission == "uuid-1"
        assert resp.format == "exe"
        assert resp.level == "malicious"
        assert resp.score == 92.0
        assert resp.file_info is not None
        assert resp.file_info.sha256 == "c" * 64
        assert resp.strings is not None
        assert resp.strings.total_count == 1234
        assert resp.die_results[0].name == "PE"
        assert resp.analysis_time_seconds == 2.0
        assert "metafields" not in type(resp).model_fields
        assert resp.model_extra is not None
        assert resp.model_extra["peExeSections"][0]["name"] == ".text"
        assert resp.model_extra["imports"]["entries"][0]["name"] == "VirtualAlloc"
        assert resp.pe is not None and resp.pe.imports is not None
        assert resp.pe.imports.entries[0].blacklist is True

    def test_static_scan_from_an_older_server(
        self, sample_static_scan_response: dict[str, Any]
    ) -> None:
        resp = StaticScanResponse.model_validate(sample_static_scan_response)
        assert resp.file_info is not None
        assert resp.file_info.real_filename is None
        assert resp.file_info.real_sha256 is None
        assert resp.one_note_embedded_files is None

    def test_static_scan_nsrl_file_info(
        self, sample_static_scan_onenote_response: dict[str, Any]
    ) -> None:
        resp = StaticScanResponse.model_validate(sample_static_scan_onenote_response)
        assert resp.file_info is not None
        assert resp.file_info.real_filename == "notepad.exe"
        assert resp.file_info.real_sha256 == "d" * 64

    def test_static_scan_onenote_embedded_files(
        self, sample_static_scan_onenote_response: dict[str, Any]
    ) -> None:
        resp = StaticScanResponse.model_validate(sample_static_scan_onenote_response)
        files = resp.one_note_embedded_files
        assert files is not None
        [embedded] = files
        assert isinstance(embedded, StaticScanOneNoteEmbeddedFile)
        assert embedded.artifact_id == "art-9"
        assert embedded.download_link == "/public-api/submissions/uuid-1/download/artifact/art-9"
        assert embedded.display_name == "click_me.exe"
        assert embedded.mime_type == "application/x-dosexec"
        assert embedded.extension == ".exe"
        assert embedded.identity == "{3F5A2B10-6C1D-4E7A-9B8C-0D1E2F3A4B5C}"
        assert embedded.size_bytes == 204800
        assert embedded.entropy == 7.42
        assert embedded.last_modified_time == "2024-01-01T00:00:00Z"
        assert embedded.embedded_file_name == "click_me.exe"
        assert embedded.source_filepath == "C:\\Users\\analyst\\Desktop\\click_me.exe"
        assert resp.model_extra is not None
        assert resp.model_extra["oneNoteEmbeddedFiles"][0]["artifactId"] == "art-9"

    def test_static_scan_onenote_embedded_file_without_engine_fields(
        self, sample_static_scan_onenote_response: dict[str, Any]
    ) -> None:
        sample_static_scan_onenote_response["oneNoteEmbeddedFiles"] = [
            {
                "name": "a.exe",
                "sizeBytes": 1,
                "type": "PE32",
                "md5": "1" * 32,
                "sha1": "2" * 40,
                "sha256": "3" * 64,
                "artifactId": "",
                "downloadLink": "",
                "displayName": "a.exe",
                "mimeType": "application/x-dosexec",
            }
        ]
        resp = StaticScanResponse.model_validate(sample_static_scan_onenote_response)
        files = resp.one_note_embedded_files
        assert files is not None
        assert files[0].extension is None
        assert files[0].entropy is None
        assert files[0].source_filepath is None


_FIXTURES = Path(__file__).parent / "fixtures"
_FORMATS_OF: dict[type[BaseModel], tuple[str, ...]] = {
    StaticScanPe: ("exe", "dotnet"),
    StaticScanElf: ("elf",),
    StaticScanOffice: ("office",),
    StaticScanPdf: ("pdf",),
    StaticScanApk: ("apk",),
}
_FORMAT_PROPERTIES = ("pe", "elf", "office", "pdf", "apk")


def _recorded(run: str, route: str) -> dict[str, Any]:
    path = _FIXTURES / "recorded" / run / f"{route}.json"
    body: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return body


def _hand_built(name: str) -> dict[str, Any]:
    path = _FIXTURES / "static_scan" / f"{name}.json"
    body: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return body


def _recorded_static_scans_for(model: type[BaseModel]) -> list[dict[str, Any]]:
    """Format keys of every recorded and hand-built static scan of the model's formats."""
    paths = sorted(
        [
            *(_FIXTURES / "recorded").glob("*/static-scan.json"),
            *(_FIXTURES / "static_scan").glob("*.json"),
        ]
    )
    bodies = []
    for path in paths:
        body = json.loads(path.read_text(encoding="utf-8"))
        if body["format"] in _FORMATS_OF[model]:
            bodies.append(StaticScanResponse.model_validate(body).model_extra or {})
    return bodies


def _typed_formats(resp: StaticScanResponse) -> list[str]:
    return [name for name in _FORMAT_PROPERTIES if getattr(resp, name) is not None]


class TestStaticScanFormats:
    @pytest.mark.parametrize("run", ["windows-wannacry", "windows-cryptbot"])
    def test_pe_sections_are_typed(self, run: str) -> None:
        resp = StaticScanResponse.model_validate(_recorded(run, "static-scan"))
        assert resp.pe is not None and resp.apk is None
        dumped = resp.pe.model_dump(by_alias=True, exclude_none=True)
        assert dumped
        assert dumped.keys() <= set(resp.model_extra or {})

    def test_apk_is_typed(self) -> None:
        resp = StaticScanResponse.model_validate(_recorded("android-apk", "static-scan"))
        assert resp.apk is not None and resp.pe is None
        assert resp.apk.model_dump(by_alias=True, exclude_none=True)

    @pytest.mark.parametrize(
        "model", [StaticScanPe, StaticScanElf, StaticScanOffice, StaticScanPdf, StaticScanApk]
    )
    def test_format_model_keeps_every_recorded_key(self, model: type[BaseModel]) -> None:
        bodies = _recorded_static_scans_for(model)
        assert bodies
        fields = {field.alias or name for name, field in model.model_fields.items()}
        for body in bodies:
            assert body
            foreign = {key: value for key, value in body.items() if key not in fields}
            assert [key for key, value in foreign.items() if value not in (None, [])] == []
            own = {key: value for key, value in body.items() if key in fields}
            dumped = model.model_validate(own).model_dump(by_alias=True)
            assert _dropped_keys(own, dumped) == []

    @pytest.mark.parametrize(
        ("name", "prop"), [("elf", "elf"), ("office", "office"), ("pdf", "pdf")]
    )
    def test_hand_built_format_is_typed(self, name: str, prop: str) -> None:
        resp = StaticScanResponse.model_validate(_hand_built(name))
        assert _typed_formats(resp) == [prop]
        model = getattr(resp, prop)
        assert model.model_dump(by_alias=True, exclude_none=True).keys() == set(
            resp.model_extra or {}
        )

    @pytest.mark.parametrize("fmt", ["regular", "lnk", "html", "rtf", "eml", "onenote"])
    def test_format_without_a_model_stays_in_model_extra(self, fmt: str) -> None:
        body = {**_recorded("windows-cryptbot", "static-scan"), "format": fmt}
        resp = StaticScanResponse.model_validate(body)
        assert _typed_formats(resp) == []
        assert resp.model_extra is not None
        assert "peExeSections" in resp.model_extra

    def test_pe_values(self) -> None:
        resp = StaticScanResponse.model_validate(_recorded("windows-cryptbot", "static-scan"))
        pe = resp.pe
        assert pe is not None
        assert pe.pe_exe_info is not None and pe.pe_exe_info.packed is False
        assert pe.pe_exe_headers is not None and pe.pe_exe_headers.rich is not None
        assert pe.pe_exe_headers.rich.comp_information[0].comp_id == 17067265
        assert pe.pe_exe_headers.file is not None
        assert pe.pe_exe_headers.file.compiler_flags is not None
        assert pe.pe_exe_headers.file.compiler_flags.is_gs is True
        assert pe.characteristics is not None and pe.characteristics.dll is not None
        assert pe.imports is not None and pe.imports.entries[0].name == "GdipAlloc"
        assert pe.pe_exe_sections and pe.pe_exe_sections[0].entropy == 6.63
        assert pe.pe_exe_resources and pe.pe_exe_resources[0].rtype == "RT_MANIFEST"
        assert pe.pe_exe_debug_info and pe.pe_exe_debug_info[0].size == 768
        assert pe.assembly_info is None

    def test_packed_pe_without_debug_info(self) -> None:
        pe = StaticScanResponse.model_validate(_recorded("windows-wannacry", "static-scan")).pe
        assert pe is not None
        assert pe.pe_exe_info is not None and pe.pe_exe_info.packed is True
        assert pe.pe_exe_debug_info == []

    def test_pe_without_a_rich_header(self) -> None:
        pe = StaticScanResponse.model_validate(_hand_built("dotnet")).pe
        assert pe is not None and pe.pe_exe_headers is not None
        assert pe.pe_exe_headers.rich is None

    def test_dotnet_values(self) -> None:
        body = _hand_built("dotnet")
        body["deobfuscationResult"] = {
            "decrypted_sizeof": 1,
            "decrypted_constant": 2,
            "decrypted_calli": 3,
            "decrypted_proxy": 4,
            "decrypted_math": 5,
        }
        resp = StaticScanResponse.model_validate(body)
        assert resp.format == "dotnet"
        pe = resp.pe
        assert pe is not None
        assert pe.assembly_info is not None and pe.assembly_info.function_count == 570
        assert pe.anti_methods is not None and pe.anti_methods.anti_debug is False
        assert pe.emulation_results and pe.emulation_results[0].position == 39
        assert pe.deobfuscation_result is not None
        assert pe.deobfuscation_result.decrypted_math == 5

    def test_apk_values(self) -> None:
        apk = StaticScanResponse.model_validate(_recorded("android-apk", "static-scan")).apk
        assert apk is not None
        assert apk.apk_info is not None and apk.apk_info.min_sdk_version == "21"
        assert apk.apk_report_info is not None and apk.apk_report_info.firebase_db == []
        assert apk.signer_certificate is not None
        assert apk.signer_certificate.certificates[0].bit_size == 2048
        assert apk.permissions and apk.permissions[0].protection_level == "dangerous"
        assert apk.entrypoints is not None and apk.entrypoints.providers == []
        assert apk.trackers is not None and apk.trackers.total_trackers == 428
        assert apk.api_calls and apk.ids and apk.ids[0].matches[0].category == "compiler"
        assert apk.files and apk.manifest_file_content == "redacted"

    def test_elf_values(self) -> None:
        elf = StaticScanResponse.model_validate(_hand_built("elf")).elf
        assert elf is not None
        assert elf.elf_header is not None and elf.elf_header.machine_type == "x86_64"
        assert elf.elf_sections and elf.elf_sections[0].size == 8192
        assert elf.dynamic_entries and elf.dynamic_entries[0].info == "libc.so.6"
        assert elf.symbols is not None and elf.symbols.dynamic[0].i_e == "import"
        assert elf.segments and elf.segments[0].sections == [".text"]

    def test_office_values(self) -> None:
        office = StaticScanResponse.model_validate(_hand_built("office")).office
        assert office is not None
        assert office.xlm_macro == '=EXEC("calc.exe")'
        assert office.office_info is not None
        assert office.office_info.external_relationships[0].relationship == "oleObject"
        assert office.office_exports and office.office_exports[0].name == "DllRegisterServer"
        assert office.office_resources and office.office_resources[0].size == "0x2f4"
        assert office.ole_streams and office.ole_streams[0].vba_filename == "ThisDocument.cls"
        [embedded] = office.office_embedded_files or []
        assert embedded.size_bytes == 12345
        assert embedded.artifact_id == "507f1f77bcf86cd799439011"
        assert office.office_macro_analysis is not None
        assert office.office_macro_analysis.auto_exec[0].keyword == "AutoOpen"

    def test_pdf_values(self) -> None:
        pdf = StaticScanResponse.model_validate(_hand_built("pdf")).pdf
        assert pdf is not None
        assert pdf.pdf_info is not None and pdf.pdf_info.page_count == 2
        assert pdf.document_metadata is not None and pdf.document_metadata.trapped is False
        assert pdf.keywords and pdf.keywords[0].risky is True
        assert pdf.javascript_codes == ["app.alert('hello');"]
        [embedded] = pdf.pdf_embedded_files or []
        assert embedded.size_bytes == 12345
        assert pdf.pdf_report_info is not None and pdf.pdf_report_info.xfa_resource is None
        assert pdf.actions is not None
        first, second = pdf.actions.page
        assert first.type == "page_action" and first.page_index == 0
        assert first.open is not None and first.open.launched_file == "cmd.exe"
        assert first.close is not None and first.close.uri == "http://example.org/landing"
        assert second.open is not None and second.open.javascript == "app.alert('page 2');"
        assert pdf.actions.open_action == [{"type": "open_action", "javascript": "this.print();"}]

    def test_absent_sections_are_none(self) -> None:
        common = {"submission", "status", "format", "level", "score", "fileInfo", "strings"}
        body = {
            k: v for k, v in _recorded("windows-cryptbot", "static-scan").items() if k in common
        }
        pe = StaticScanResponse.model_validate(body).pe
        assert pe is not None
        assert pe.model_dump(exclude_none=True) == {}

    def test_fake_static_scan_is_typed(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        created = sync_client.create_static_submission(b"PE")
        resp = sync_client.get_static_scan_results(created.uuid)
        assert resp.pe is not None
        assert resp.pe.model_dump(by_alias=True, exclude_none=True)
        assert resp.pe.pe_exe_sections and resp.pe.pe_exe_sections[0].name == ".text"

    async def test_fake_static_scan_is_typed_async(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        created = await async_client.create_static_submission(b"PE")
        resp = await async_client.get_static_scan_results(created.uuid)
        assert resp.pe is not None
        assert resp.pe.imports is not None and resp.pe.imports.files


class TestStringFactsTypes:
    def test_string_facts_keep_secret_values_in_full(
        self, sample_string_facts: dict[str, Any]
    ) -> None:
        facts = StringFacts.model_validate(sample_string_facts)
        token, ip = facts.observables
        assert isinstance(token, StringObservable)
        raw = sample_string_facts["observables"][0]
        assert token.kind == "bot-token"
        assert token.secret is True
        assert token.value == raw["value"]
        assert token.source == raw["source"]
        assert "AAFabcdefghijklmnopqrstuvwxyz012345" in token.value
        assert token.host == "api.telegram.org"
        assert token.detail == "Telegram"
        assert ip.secret is False
        assert ip.detail is None
        [fact] = facts.facts
        assert isinstance(fact, StringFact)
        assert fact.code == "anti-debug"
        assert fact.capability == "anti-analysis"
        assert fact.matches == ["return kernel32.IsDebuggerPresent() != 0"]
        assert fact.names == []
        assert facts.total == 1423
        assert facts.truncated is False

    def test_string_observable_keeps_an_unknown_kind(
        self, sample_string_facts: dict[str, Any]
    ) -> None:
        sample_string_facts["observables"][0]["kind"] = "mutex"
        facts = StringFacts.model_validate(sample_string_facts)
        assert facts.observables[0].kind == "mutex"

    def test_string_facts_empty(self) -> None:
        facts = StringFacts.model_validate(
            {"observables": [], "facts": [], "total": 0, "truncated": False}
        )
        assert facts.observables == []
        assert facts.facts == []

    def test_strings_page(self, sample_strings_page: dict[str, Any]) -> None:
        page = StringsPage.model_validate(sample_strings_page)
        first, second = page.items
        assert isinstance(first, StringItem)
        assert first.value == "IsDebuggerPresent"
        assert first.from_source == "ascii"
        assert first.blacklist is True
        assert first.hint == "anti-debug"
        assert second.hint is None
        assert page.total == 1423
        assert page.start == 0
        assert page.end == 2
        assert page.download_link == "/public-api/submissions/uuid-1/static-scan/strings"

    def test_strings_page_requires_the_window(self) -> None:
        with pytest.raises(ValidationError):
            StringsPage.model_validate({"items": []})


class TestSignatureCheckTypes:
    def test_signature_check_result(self, sample_signature_check_response: dict[str, Any]) -> None:
        result = SignatureCheckResult.model_validate(sample_signature_check_response["items"][0])
        assert result.artifact_id == "art-1"
        assert (result.data.signed, result.data.verified) == (True, True)
        assert result.data.publisher == "Microsoft Corporation"

    def test_signature_check_response(
        self, sample_signature_check_response: dict[str, Any]
    ) -> None:
        resp = SignatureCheckResponse.model_validate(sample_signature_check_response)
        assert isinstance(resp.items[0], SignatureCheckResult)


# ---------------------------------------------------------------------------
# EML / MITRE / URL analysis
# ---------------------------------------------------------------------------


class TestEmlTypes:
    def test_eml_headers(self, sample_eml_analysis: dict[str, Any]) -> None:
        headers = EmlAnalysisHeaders.model_validate(sample_eml_analysis["headers"])
        assert headers.from_email == "alice@example.com"
        assert headers.to_emails == ["bob@example.com"]

    def test_eml_attachment(self, sample_eml_analysis: dict[str, Any]) -> None:
        att = EmlAnalysisAttachment.model_validate(sample_eml_analysis["attachments"][0])
        assert att.mime_type == "application/pdf"
        assert att.hash["md5"] == "abcd"

    def test_eml_qr_result(self, sample_eml_analysis: dict[str, Any]) -> None:
        qr = EmlAnalysisQrResult.model_validate(sample_eml_analysis["qrResults"][0])
        assert qr.data.startswith("https://")

    def test_eml_analysis(self, sample_eml_analysis: dict[str, Any]) -> None:
        eml = EmlAnalysis.model_validate(sample_eml_analysis)
        assert eml.headers.subject == "Hello"
        assert len(eml.attachments) == 1
        assert eml.artifact == "art-1"


class TestMitreTypes:
    def test_mitre_response(self, sample_mitre_response: dict[str, Any]) -> None:
        m = MitreResponse.model_validate(sample_mitre_response)
        assert m.total == 2
        assert [item.technique_id for item in m.items] == ["T1547.001", "T1071.001"]

    def test_mitre_response_items(self, sample_mitre_response_with_items: dict[str, Any]) -> None:
        m = MitreResponse.model_validate(sample_mitre_response_with_items)
        assert m.items is not None
        assert len(m.items) == 2
        first = m.items[0]
        assert isinstance(first, MitreTechniqueUsage)
        assert first.technique_id == "T1055"
        assert first.name == "Process Injection"
        assert first.tactic_ids == ["TA0004", "TA0005"]
        assert first.score == 85
        assert first.in_verdict_chain is True
        assert first.indicator_ids == ["665f1c2e9b1d4a0012ab34cd", "665f1c2e9b1d4a0012ab34ce"]
        assert m.items[1].score == 40.5
        assert m.items[1].in_verdict_chain is False

    def test_mitre_response_empty_items(self) -> None:
        m = MitreResponse.model_validate(
            {"techniques": [], "items": [], "total": 0, "page": 1, "pageSize": 100, "next": None}
        )
        assert m.items == []

    def test_mitre_item_populates_by_name(self) -> None:
        item = MitreTechniqueUsage(
            technique_id="T1055",
            name="Process Injection",
            tactic_ids=["TA0005"],
            score=70,
            score_maximum=100,
            in_verdict_chain=False,
            indicator_ids=[],
        )
        assert item.model_dump(by_alias=True)["techniqueId"] == "T1055"


class TestUrlAnalysisTypes:
    def test_url_analysis_response(self, sample_url_analysis_response: dict[str, Any]) -> None:
        resp = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert resp.level == "malicious"
        assert resp.general_info.domain == "evil.com"
        assert resp.ip_info is not None
        assert resp.ip_info.isp == "EvilNet"
        assert resp.whois is not None
        assert resp.whois.name_servers == ["ns1.evil.com"]
        assert resp.ssl_certificate is not None
        assert resp.ssl_certificate.valid_to == datetime(
            2030, 3, 17, 17, 46, 40, tzinfo=timezone.utc
        )
        assert resp.threat_analysis is not None
        assert resp.threat_analysis.url_results[0].blacklist is True

    def test_url_analysis_optional_fields_nullable(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        sample_url_analysis_response["ipInfo"] = None
        sample_url_analysis_response["whois"] = None
        sample_url_analysis_response["sslCertificate"] = None
        sample_url_analysis_response["threatAnalysis"] = None
        resp = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert resp.ip_info is None
        assert resp.whois is None
        assert resp.ssl_certificate is None

    def test_url_analysis_round_trip(self, sample_url_analysis_response: dict[str, Any]) -> None:
        first = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        dumped = first.model_dump(by_alias=True)
        assert "generalInfo" in dumped
        assert "dnsRecords" in dumped
        second = UrlAnalysisResponse.model_validate(dumped)
        assert second.general_info.url == first.general_info.url

    def test_url_analysis_response_keeps_the_scoring_fields(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        report = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert report.threat_score == 72
        assert report.risk_band == "high"
        assert report.privacy_score == 35
        assert report.privacy_risk_band == "medium"
        assert report.privacy_breakdown is not None
        assert report.privacy_breakdown[0].factor == "trackers"
        assert report.privacy_breakdown[0].delta == 20
        assert report.impersonation_target is not None
        assert report.impersonation_target.brand_name == "PayPal"
        assert report.impersonation_target.canonical_domain == "paypal.com"
        assert report.completeness is not None
        assert report.completeness.measured_sources == ["dns", "tls", "intel"]
        assert report.completeness.browser_collection == "partial"
        assert report.intel_detections[0].source == "urlhaus"
        assert report.intel_detections[0].detection_type == "malware_url"
        assert report.intel_detections[0].level == "malicious"
        assert report.metafields["timeout"].value == 240
        assert report.metafields["record_session"].value is True
        assert report.scored_at is not None

    def test_url_analysis_response_accepts_fractional_scores(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        sample_url_analysis_response["threatScore"] = 72.5
        sample_url_analysis_response["privacyScore"] = 35.25
        sample_url_analysis_response["privacyBreakdown"][0]["delta"] = 12.5
        report = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert report.threat_score == 72.5
        assert report.privacy_score == 35.25
        assert report.privacy_breakdown is not None
        assert report.privacy_breakdown[0].delta == 12.5

    def test_url_analysis_response_tolerates_an_unscored_report(self) -> None:
        report = UrlAnalysisResponse.model_validate(
            {
                "level": "unknown",
                "status": "completed",
                "generalInfo": {"url": "https://x", "domain": "x", "websiteTitle": None},
                "screenshot": {"available": False},
                "dnsRecords": [],
            }
        )
        assert report.threat_score is None
        assert report.risk_band is None
        assert report.sitemap_urls == []
        assert report.impersonation_target is None
        assert report.completeness is None
        assert report.intel_detections == []
        assert report.metafields == {}
        assert report.scored_at is None

    def test_url_analysis_scoring_round_trip(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        first = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        dumped = first.model_dump(by_alias=True)
        assert "threatScore" in dumped
        assert dumped["riskBand"] == "high"
        assert dumped["metafields"]["timeout"] == {
            "value": 240,
            "label": "240 Seconds",
            "source": None,
        }
        assert "intelDetections" in dumped
        second = UrlAnalysisResponse.model_validate(dumped)
        assert second.threat_score == first.threat_score


class TestUrlAnalysisSessionTypes:
    def test_url_analysis_session(self, url_analysis_session_payload: dict[str, Any]) -> None:
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.state == "running"
        assert session.collection_status == "collecting"
        assert session.recording_status == "recording"
        assert session.queue_position is None
        assert session.vnc_available is True
        assert session.report_available is False
        assert session.started_at == datetime(2025, 8, 27, 10, 0, tzinfo=timezone.utc)
        assert session.ready_at == datetime(2025, 8, 27, 10, 0, 5, tzinfo=timezone.utc)
        assert session.expires_at == datetime(2025, 8, 27, 10, 2, tzinfo=timezone.utc)
        assert session.finished_at is None
        assert session.failure_code is None
        assert session.extensions_used == 0
        assert session.extensions_max == 3
        assert session.link == "wss://gateway.example/?token=abc"
        assert session.expired is False
        assert session.metafields["timeout"].value == 240
        assert session.metafields["device_preset"].value == "68b0000000000000000000a1"
        assert session.metafields["device_preset"].label == "iPhone 15 Pro"
        assert "network_config" not in session.metafields

    def test_url_analysis_session_from_an_older_server(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.queue_reason is None
        assert session.stop_requested_at is None

    def test_url_analysis_session_queue_reason_and_stop_time(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        url_analysis_session_payload.update(
            {
                "state": "queued",
                "queuePosition": 2,
                "queueReason": "workspace_queue",
                "stopRequestedAt": "2025-08-27T10:01:00.000Z",
            }
        )
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.queue_reason == "workspace_queue"
        assert session.queue_position == 2
        assert session.stop_requested_at == datetime(2025, 8, 27, 10, 1, tzinfo=timezone.utc)
        dumped = session.model_dump(by_alias=True)
        assert dumped["queueReason"] == "workspace_queue"
        assert dumped["stopRequestedAt"] == datetime(2025, 8, 27, 10, 1, tzinfo=timezone.utc)

    def test_url_analysis_session_accepts_a_new_queue_reason(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        url_analysis_session_payload["queueReason"] = "maintenance"
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.queue_reason == "maintenance"

    def test_url_analysis_session_stop(self) -> None:
        stop = UrlAnalysisSessionStop.model_validate(
            {
                "message": "Interactive browser session stop requested",
                "expiresAt": "2025-08-27T10:01:00.000Z",
                "alreadyEnding": False,
            }
        )
        assert stop.expires_at == datetime(2025, 8, 27, 10, 1, tzinfo=timezone.utc)
        assert stop.already_ending is False
        assert stop.model_dump(by_alias=True)["alreadyEnding"] is False

    def test_url_analysis_session_without_metafields(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        del url_analysis_session_payload["metafields"]
        url_analysis_session_payload["link"] = None
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.metafields == {}
        assert session.link is None

    def test_url_analysis_session_round_trip(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        first = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        dumped = first.model_dump(by_alias=True)
        assert "vncAvailable" in dumped
        assert "metafields" in dumped
        second = UrlAnalysisSession.model_validate(dumped)
        assert second.state == first.state


# ---------------------------------------------------------------------------
# Config / downloads / me
# ---------------------------------------------------------------------------


class TestUrlAnalysisParityFields:
    def test_a_removed_verdict_key_is_ignored(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        sample_url_analysis_response["verdictState"] = "final"
        report = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert "verdictState" not in report.model_dump(by_alias=True)

    def test_session_metafields_network_config(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        url_analysis_session_payload["metafields"]["network_config"] = {
            "value": "tor",
            "label": "Tor exit",
            "source": "admin_default",
        }
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        entry = session.metafields["network_config"]
        assert (entry.value, entry.label, entry.source) == ("tor", "Tor exit", "admin_default")

    def test_session_metafields_keep_an_unknown_source(
        self, url_analysis_session_payload: dict[str, Any]
    ) -> None:
        url_analysis_session_payload["metafields"]["network_config"] = {
            "value": "tor",
            "label": None,
            "source": "workspace_default",
        }
        session = UrlAnalysisSession.model_validate(url_analysis_session_payload)
        assert session.metafields["network_config"].source == "workspace_default"


class TestUrlAnalysisIndicatorsTypes:
    def test_available_explanation(self, url_analysis_indicators_payload: dict[str, Any]) -> None:
        result = UrlAnalysisIndicators.model_validate(url_analysis_indicators_payload)
        assert result.state == "available"
        snapshot = result.snapshot
        assert snapshot is not None
        assert snapshot.revision == "5399f1191fe095d5a431c9606018bb3d"
        assert snapshot.scored_at == datetime(2026, 10, 1, 9, 30, tzinfo=timezone.utc)
        assert snapshot.browser_snapshot is not None
        assert snapshot.browser_snapshot.manifest_hash.startswith("9f2c")
        indicator = snapshot.indicators[0]
        assert indicator.source == "whois"
        assert indicator.disposition == "contributing"
        assert indicator.evidence_refs[0].kind == "report"
        assert snapshot.aggregation.high_score == 20
        assert snapshot.aggregation.reputation_credits[0].eligible is False
        assert snapshot.aggregation.reputation_credits[0].nominal_score == 10
        assert snapshot.aggregation.credit_scope == "heuristic"
        assert snapshot.verdict_adjustments[0].from_ == "malicious"
        assert snapshot.verdict_adjustments[0].to == "suspicious"

    def test_unavailable_explanation(self) -> None:
        result = UrlAnalysisIndicators.model_validate(
            {"state": "unavailable", "unavailableReason": "legacy", "snapshot": None}
        )
        assert result.unavailable_reason == "legacy"
        assert result.snapshot is None

    def test_pending_explanation_without_optional_keys(self) -> None:
        result = UrlAnalysisIndicators.model_validate({"state": "pending"})
        assert result.unavailable_reason is None
        assert result.snapshot is None

    def test_unknown_enum_values_are_kept(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        url_analysis_indicators_payload["state"] = "rescoring"
        snapshot = url_analysis_indicators_payload["snapshot"]
        snapshot["verdict"] = "phishing"
        snapshot["aggregation"]["creditScope"] = "none"
        indicator = snapshot["indicators"][0]
        indicator["availability"] = "partial"
        indicator["confidence"] = "low"
        indicator["disposition"] = "capped"
        indicator["evidenceRefs"][0]["kind"] = "screenshot"
        result = UrlAnalysisIndicators.model_validate(url_analysis_indicators_payload)
        assert result.state == "rescoring"
        assert result.snapshot is not None
        assert result.snapshot.verdict == "phishing"
        assert result.snapshot.aggregation.credit_scope == "none"
        parsed = result.snapshot.indicators[0]
        assert (parsed.availability, parsed.confidence, parsed.disposition) == (
            "partial",
            "low",
            "capped",
        )
        assert parsed.evidence_refs[0].kind == "screenshot"

    def test_round_trip_keeps_the_aliases(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        dumped = UrlAnalysisIndicators.model_validate(url_analysis_indicators_payload).model_dump(
            by_alias=True, exclude_unset=True
        )
        assert dumped["snapshot"]["revision"] == "5399f1191fe095d5a431c9606018bb3d"
        assert dumped["snapshot"]["verdictAdjustments"][0]["from"] == "malicious"
        snapshot = url_analysis_indicators_payload["snapshot"]
        assert dumped == {
            **url_analysis_indicators_payload,
            "snapshot": {**snapshot, "scoredAt": datetime(2026, 10, 1, 9, 30, tzinfo=timezone.utc)},
        }

    def test_evidence(self, url_analysis_evidence_payload: dict[str, Any]) -> None:
        evidence = UrlAnalysisIndicatorEvidence.model_validate(url_analysis_evidence_payload)
        assert evidence.state == "available"
        assert evidence.text is not None
        assert evidence.truncated is False

    def test_unavailable_evidence(self) -> None:
        evidence = UrlAnalysisIndicatorEvidence.model_validate(
            {"state": "unavailable", "text": None, "truncated": False}
        )
        assert evidence.text is None

    def test_browser_section(self, url_analysis_browser_section_payload: dict[str, Any]) -> None:
        section = UrlAnalysisBrowserSection.model_validate(url_analysis_browser_section_payload)
        assert section.section == "tls"
        assert section.manifest_hash.startswith("9f2c")
        assert section.updated_at == datetime(2025, 10, 9, 8, 53, 20, tzinfo=timezone.utc)
        assert section.data["tls"]["protocol"] == "TLS 1.3"

    def test_browser_section_keeps_an_unknown_section_name(
        self, url_analysis_browser_section_payload: dict[str, Any]
    ) -> None:
        url_analysis_browser_section_payload["section"] = "screenshots"
        url_analysis_browser_section_payload["updatedAt"] = None
        section = UrlAnalysisBrowserSection.model_validate(url_analysis_browser_section_payload)
        assert section.section == "screenshots"
        assert section.updated_at is None


class TestMessageType:
    def test_message(self) -> None:
        msg = Message.model_validate({"message": "URL report restart initiated successfully"})
        assert msg.message == "URL report restart initiated successfully"

    def test_message_missing_field_raises(self) -> None:
        with pytest.raises(ValidationError):
            Message.model_validate({})


class TestConfigTypes:
    def test_device_preset_option(self, device_presets_payload: list[dict[str, Any]]) -> None:
        preset = DevicePresetOption.model_validate(device_presets_payload[1])
        assert preset.value == "68b0000000000000000000a1"
        assert preset.accessible is True
        assert preset.name == "iPhone 15 Pro"
        assert preset.category == "mobile"
        assert preset.base_key == "iphone-15-pro"
        assert preset.default is False

    def test_device_preset_option_round_trip(
        self, device_presets_payload: list[dict[str, Any]]
    ) -> None:
        first = DevicePresetOption.model_validate(device_presets_payload[0])
        dumped = first.model_dump(by_alias=True)
        assert "baseKey" in dumped
        second = DevicePresetOption.model_validate(dumped)
        assert second.base_key == first.base_key

    def test_metafield_option(self, sample_metafields: dict[str, list[dict[str, Any]]]) -> None:
        opt = MetafieldOption.model_validate(sample_metafields["sandbox"][0])
        assert opt.key == "timeout"
        assert opt.type == "select"

    def test_metafields(self, sample_metafields: dict[str, list[dict[str, Any]]]) -> None:
        m = Metafields.model_validate(sample_metafields)
        assert len(m.sandbox) == 1
        assert len(m.open_in_browser) == 1
        assert m.url_analysis == []

    def test_environment_option(self, sample_environments: list[dict[str, Any]]) -> None:
        env = EnvironmentOption.model_validate(sample_environments[0])
        assert env.key == "w10_x64"
        assert env.platform == "windows"
        assert env.default is True

    def test_metafield_active_accessible(
        self, sample_metafields: dict[str, list[dict[str, Any]]]
    ) -> None:
        mf = Metafields.model_validate(sample_metafields)
        opt = mf.sandbox[0]
        assert opt.active is True and opt.accessible is True
        assert opt.options is not None
        assert opt.options[0].accessible is True
        assert opt.options[2].accessible is False

    def test_environment_active_accessible(self, sample_environments: list[dict[str, Any]]) -> None:
        env = EnvironmentOption.model_validate(sample_environments[0])
        assert env.active is True and env.accessible is True


class TestDownloadTypes:
    def test_media_file(self, sample_media_files: list[dict[str, Any]]) -> None:
        media = MediaFile.model_validate(sample_media_files[0])
        assert media.id == "media-1"
        assert media.size_bytes is not None

    def test_media_file_round_trip(self, sample_media_files: list[dict[str, Any]]) -> None:
        first = MediaFile.model_validate(sample_media_files[0])
        dumped = first.model_dump(by_alias=True)
        assert "sizeBytes" in dumped
        assert MediaFile.model_validate(dumped) == first

    def test_media_file_kind(self, sample_media_files: list[dict[str, Any]]) -> None:
        screenshot = MediaFile.model_validate(sample_media_files[0])
        video = MediaFile.model_validate(sample_media_files[1])
        assert screenshot.kind == "screenshot"
        assert video.kind == "video"

    def test_media_file_kind_defaults_to_none(self) -> None:
        media = MediaFile.model_validate({"id": "report.txt", "name": "report.txt"})
        assert media.kind is None


class TestMeTypes:
    def test_workspace_basic_info(self, sample_user_info: dict[str, Any]) -> None:
        ws = WorkspaceBasicInfo.model_validate(sample_user_info["userInfo"]["workspace"])
        assert ws.name == "Harkonnens"
        assert ws.type == "personal"

    def test_limits_count(self, sample_user_info: dict[str, Any]) -> None:
        lc = LimitsCount.model_validate(sample_user_info["userInfo"]["limitsCount"])
        assert lc.api_request_count == 50
        assert lc.daily_submission_count == 10

    def test_user_info_details(self, sample_user_info: dict[str, Any]) -> None:
        details = UserInfoDetails.model_validate(sample_user_info["userInfo"])
        assert details.email == "feyd@harkonnen.com"
        assert details.full_name == "Feyd Rautha"

    def test_plan_info(self, sample_user_info: dict[str, Any]) -> None:
        plan = PlanInfo.model_validate(sample_user_info["plan"])
        assert plan.plan_name == "Professional"
        assert plan.file_limits.file_size_bytes == 104857600
        assert plan.submission_limits.api_limit == 1000

    def test_module_info(self, sample_user_info: dict[str, Any]) -> None:
        m = ModuleInfo.model_validate(sample_user_info["modules"][0])
        assert m.module_name == "cdr"
        assert m.ends_at is None

    def test_user_info(self, sample_user_info: dict[str, Any]) -> None:
        user = UserInfo.model_validate(sample_user_info)
        assert user.email == "feyd@harkonnen.com"
        assert user.workspace_name == "Harkonnens"
        assert user.workspace_alias == "spice-maniacs"

    def test_user_info_reads_the_ai_quota_and_plan_permissions(
        self, sample_user_info: dict[str, Any]
    ) -> None:
        user = UserInfo.model_validate(sample_user_info)
        limits = user.user_info.limits_count
        assert limits.ai_report_count == 3
        assert limits.ai_report_resets_at is not None
        assert limits.ai_report_resets_at.isoformat() == "2026-10-15T00:00:00+00:00"
        assert user.ai_report_resets_at == limits.ai_report_resets_at
        assert user.plan.submission_limits.ai_report_limit == 20
        permissions = user.plan_permissions
        assert isinstance(permissions, PlanPermissions)
        assert permissions.download_sample is True
        assert permissions.html_report is True
        assert permissions.stix_report is False
        assert permissions.pdf_report is True
        assert permissions.download_report is False
        assert permissions.ai_report is True

    def test_user_info_accepts_an_old_server_payload(
        self, sample_user_info: dict[str, Any]
    ) -> None:
        limits_payload = sample_user_info["userInfo"]["limitsCount"]
        del limits_payload["aiReportCount"]
        del limits_payload["aiReportResetsAt"]
        del sample_user_info["plan"]["submissionLimits"]["aiReportLimit"]
        del sample_user_info["plan"]["permissions"]
        user = UserInfo.model_validate(sample_user_info)
        assert user.user_info.limits_count.ai_report_count is None
        assert user.ai_report_resets_at is None
        assert user.plan.submission_limits.ai_report_limit is None
        assert user.plan_permissions is None

    def test_plan_permissions_accept_a_partial_payload(self) -> None:
        permissions = PlanPermissions.model_validate({"aiReport": False})
        assert permissions.ai_report is False
        assert permissions.download_sample is None

    def test_user_info_round_trip(self, sample_user_info: dict[str, Any]) -> None:
        first = UserInfo.model_validate(sample_user_info)
        dumped = first.model_dump(by_alias=True)
        assert "userInfo" in dumped
        assert "fullName" in dumped["userInfo"]
        second = UserInfo.model_validate(dumped)
        assert second.full_name == first.full_name


# ---------------------------------------------------------------------------
# API error envelope
# ---------------------------------------------------------------------------


class TestNetworkConfigs:
    def test_network_config_item(self, sample_network_config: dict[str, Any]) -> None:
        item = NetworkConfigListItem.model_validate(sample_network_config)
        assert item.id == "cfg1"
        assert item.type == "proxy"
        assert item.port == 1080
        assert item.has_config_file is False
        assert item.created_at == datetime(2026, 6, 1, tzinfo=timezone.utc)
        assert item.updated_at == datetime(2026, 6, 1, tzinfo=timezone.utc)

    def test_network_config_list_response(self, sample_network_config: dict[str, Any]) -> None:
        response = NetworkConfigListResponse.model_validate(
            {"items": [sample_network_config], "total": 1, "page": 1, "pageSize": 1, "next": None}
        )
        assert len(response.items) == 1
        assert response.items[0].name == "Corp Proxy"

    def test_network_config_optional_fields_default_none(self) -> None:
        item = NetworkConfigListItem.model_validate(
            {
                "id": "cfg2",
                "name": "Corp VPN",
                "type": "openvpn",
                "hasConfigFile": True,
                "createdAt": "2026-06-02T00:00:00.000Z",
                "updatedAt": "2026-06-02T00:00:00.000Z",
            }
        )
        assert item.protocol is None
        assert item.host is None
        assert item.port is None
        assert item.username is None
        assert item.has_config_file is True


class TestApiErrorEnvelope:
    def test_api_error_canonical_payload(self, report_unavailable_409_body: dict[str, Any]) -> None:
        body = report_unavailable_409_body
        err = ApiError.model_validate(
            {
                "status_code": body["statusCode"],
                "error": body["error"],
                "message": body["message"],
                "code": body["code"],
                "details": body["details"],
            }
        )
        assert err.status_code == 409
        assert err.code == "DYNAMIC_REPORT_UNAVAILABLE"
        assert err.details is not None
        assert err.details["requiredReport"] == "dynamic"

    def test_api_error_accepts_a_code_that_a_newer_server_adds(self) -> None:
        err = ApiError.model_validate(
            {
                "status_code": 500,
                "error": "Internal",
                "message": "boom",
                "code": "NOT_A_REAL_CODE",
            }
        )
        assert err.code == "NOT_A_REAL_CODE"

    def test_api_error_parses_a_500_body_without_error_field(self) -> None:
        err = ApiError.model_validate(
            {
                "statusCode": 500,
                "message": "An internal error occurred.",
                "code": "INTERNAL_ERROR",
                "details": {"requestId": "req-1"},
            }
        )
        assert err.status_code == 500
        assert err.error is None
        assert err.message == "An internal error occurred."
        assert err.details == {"requestId": "req-1"}

    def test_api_error_parses_the_camel_case_status_code(
        self, report_unavailable_409_body: dict[str, Any]
    ) -> None:
        err = ApiError.model_validate(report_unavailable_409_body)
        assert err.status_code == 409
        assert err.error == report_unavailable_409_body["error"]

    @pytest.mark.parametrize(
        "code",
        ["LICENSE_INVALID", "CONFLICT", "QUOTA_UNAVAILABLE", "SAMPLE_INDEX_ERROR"],
    )
    def test_api_error_accepts_the_codes_of_the_api(self, code: str) -> None:
        err = ApiError.model_validate(
            {"status_code": 409, "error": "Conflict", "message": "no", "code": code}
        )
        assert err.code == code


# ---------------------------------------------------------------------------
# Fields that the API returns (old server payloads omit them)
# ---------------------------------------------------------------------------


class TestSubmissionFileAndTagFields:
    def test_old_file_info_has_no_extension_facts(self, sample_submission: dict[str, Any]) -> None:
        sub = Submission.model_validate(sample_submission)
        assert sub.file is not None
        assert sub.file.declared_extension is None
        assert sub.file.real_extension is None
        assert sub.file.is_mimetype_mismatched is None

    def test_file_info_reads_the_extension_facts(self, sample_submission: dict[str, Any]) -> None:
        sample_submission["file"] = {
            **sample_submission["file"],
            "declaredExtension": "pdf",
            "realExtension": "exe",
            "isMimetypeMismatched": True,
        }
        sub = Submission.model_validate(sample_submission)
        assert sub.file is not None
        assert sub.file.declared_extension == "pdf"
        assert sub.file.real_extension == "exe"
        assert sub.file.is_mimetype_mismatched is True
        dumped = sub.file.model_dump(by_alias=True)
        assert dumped["declaredExtension"] == "pdf"
        assert dumped["isMimetypeMismatched"] is True

    def test_old_tag_has_no_origins(self) -> None:
        tag = Tag.model_validate({"type": "malware", "value": "trojan"})
        assert tag.origins == []

    def test_tag_reads_the_origins(self) -> None:
        tag = Tag.model_validate(
            {"type": "malware", "value": "trojan", "origins": ["dynamic", "yara"]}
        )
        assert tag.origins == ["dynamic", "yara"]

    def test_tag_keeps_an_unknown_origin(self) -> None:
        tag = Tag.model_validate(
            {"type": "malware", "value": "trojan", "origins": ["future_engine"]}
        )
        assert tag.origins == ["future_engine"]


class TestIndicatorVerdictFields:
    def test_old_indicator_has_no_verdict_fields(self, sample_indicator: dict[str, Any]) -> None:
        indicator = Indicator.model_validate(sample_indicator)
        assert indicator.why_this_level is None
        assert indicator.in_verdict_chain is None

    def test_indicator_reads_the_verdict_fields(self, sample_indicator: dict[str, Any]) -> None:
        indicator = Indicator.model_validate(
            {
                **sample_indicator,
                "whyThisLevel": "The sample opened lsass.exe with PROCESS_VM_READ access.",
                "inVerdictChain": True,
            }
        )
        assert (
            indicator.why_this_level == "The sample opened lsass.exe with PROCESS_VM_READ access."
        )
        assert indicator.in_verdict_chain is True
        dumped = indicator.model_dump(by_alias=True)
        assert dumped["whyThisLevel"].startswith("The sample opened")
        assert dumped["inVerdictChain"] is True


class TestArtifactProcessAttribution:
    def test_artifact_has_no_process_attribution(self, sample_artifact: dict[str, Any]) -> None:
        artifact = Artifact.model_validate({**sample_artifact, "processAttribution": "unknown"})
        assert "process_attribution" not in Artifact.model_fields
        assert not hasattr(artifact, "process_attribution")


class TestSyscallPagination:
    def test_syscalls_response_requires_the_envelope(
        self, sample_syscalls_response: dict[str, Any]
    ) -> None:
        with pytest.raises(ValidationError):
            SyscallsResponse.model_validate({"items": sample_syscalls_response["items"]})

    def test_syscalls_response_reads_the_page_fields(
        self, sample_syscalls_response: dict[str, Any]
    ) -> None:
        next_link = "/public-api/submissions/sub-789/syscalls?pageSize=500&page=3"
        resp = SyscallsResponse.model_validate(
            {**sample_syscalls_response, "total": 15500, "page": 2, "next": next_link}
        )
        assert (resp.total, resp.page, resp.page_size) == (15500, 2, 500)
        assert resp.next == next_link


class TestNetworkExfilFields:
    def test_old_network_summary_has_no_exfil_count(
        self, sample_network_summary: dict[str, Any]
    ) -> None:
        summary = NetworkSummary.model_validate(sample_network_summary)
        assert summary.exfil_request_count is None

    def test_network_summary_reads_the_exfil_count(
        self, sample_network_summary: dict[str, Any]
    ) -> None:
        summary = NetworkSummary.model_validate({**sample_network_summary, "exfilRequestCount": 2})
        assert summary.exfil_request_count == 2

    def test_old_network_threat_has_no_capture(self, sample_network_threat: dict[str, Any]) -> None:
        threat = NetworkThreat.model_validate(sample_network_threat)
        assert threat.capture is None

    @pytest.mark.parametrize("capture", ["decrypted_https", "offline_scan"])
    def test_network_threat_reads_every_known_capture(
        self, sample_network_threat: dict[str, Any], capture: str
    ) -> None:
        threat = NetworkThreat.model_validate({**sample_network_threat, "capture": capture})
        assert threat.capture == capture

    def test_network_threat_keeps_an_unknown_capture(
        self, sample_network_threat: dict[str, Any]
    ) -> None:
        threat = NetworkThreat.model_validate({**sample_network_threat, "capture": "live_tap"})
        assert threat.capture == "live_tap"

    def test_exfil_request_reads_every_field(
        self, sample_network_exfil_request: dict[str, Any]
    ) -> None:
        entry = NetworkExfilRequest.model_validate(sample_network_exfil_request)
        assert entry.api == "telegram_bot"
        assert entry.kind == "send_file"
        assert entry.api_method == "sendDocument"
        assert entry.target_id == "123456789"
        assert entry.target == "/bot123456789:FAKE-TOKEN-FOR-TESTS/sendDocument"
        assert entry.request_bytes == 1051
        assert entry.reply_status is None
        assert entry.request_count == 1
        assert entry.capture == "decrypted_https"
        assert entry.first_seen_at is not None
        assert entry.first_seen_at.year == 2026
        assert entry.score == 80
        assert entry.level == "malicious"
        assert entry.process is not None and entry.process.pid == 1508
        assert entry.process.image is not None
        assert entry.text is not None

    def test_exfil_request_keeps_unknown_enum_values(
        self, sample_network_exfil_request: dict[str, Any]
    ) -> None:
        entry = NetworkExfilRequest.model_validate(
            {
                **sample_network_exfil_request,
                "api": "matrix_bot",
                "kind": "edit_message",
                "capture": "offline_scan",
            }
        )
        assert entry.api == "matrix_bot"
        assert entry.kind == "edit_message"
        assert entry.capture == "offline_scan"

    def test_exfil_request_accepts_a_sparse_payload(self) -> None:
        entry = NetworkExfilRequest.model_validate({"api": "discord_webhook"})
        assert entry.api == "discord_webhook"
        assert entry.target is None
        assert entry.first_seen_at is None
        assert entry.level is None and entry.process is None


class TestPdfReportStatusTypes:
    def test_queued_status_reads_the_retry_hint(
        self, sample_pdf_report_status_queued: dict[str, Any]
    ) -> None:
        status = PdfReportStatus.model_validate(sample_pdf_report_status_queued)
        assert status.status == "queued"
        assert status.retry_after_seconds == 3
        assert status.message is None

    def test_analysis_in_progress_status_reads_the_message(self) -> None:
        status = PdfReportStatus.model_validate(
            {"status": "analysis_in_progress", "message": "V2 report is not committed."}
        )
        assert status.message == "V2 report is not committed."
        assert status.retry_after_seconds is None

    def test_status_keeps_an_unknown_value(self) -> None:
        status = PdfReportStatus.model_validate({"status": "rendering_pages"})
        assert status.status == "rendering_pages"


class TestAiReportTypes:
    def test_completed_report_reads_the_content(self, sample_ai_report: dict[str, Any]) -> None:
        report = AiReport.model_validate(sample_ai_report)
        assert report.status == "completed"
        assert report.level == "malicious"
        assert report.family_status == "confirmed"
        assert report.updated_at is not None
        content = report.report
        assert content is not None
        assert content.summary is not None
        assert content.summary.engine_verdict == "malicious"
        assert content.classification is not None
        assert content.classification.family is not None
        assert content.classification.family.name == "AgentTesla"
        assert content.techniques is not None
        assert content.techniques[0].origin == "engine"
        assert content.attack_flow is not None
        assert content.attack_flow.edges is not None
        assert content.attack_flow.edges[0].from_ == "n1"
        assert content.screenshots is not None
        assert content.screenshots[0].threat_relevant is True
        assert content.ioc_review is not None
        assert content.ioc_review.summary is not None
        assert content.ioc_review.summary.reviewed_by_model == 0
        assert content.ioc_review.candidates is not None
        assert content.ioc_review.candidates[0].decided_by == "rule"

    def test_edge_dumps_the_from_key(self, sample_ai_report: dict[str, Any]) -> None:
        report = AiReport.model_validate(sample_ai_report)
        dumped = report.model_dump(by_alias=True)
        assert dumped["report"]["attackFlow"]["edges"][0]["from"] == "n1"

    def test_failed_report_has_no_content(self) -> None:
        report = AiReport.model_validate(
            {
                "jobId": None,
                "status": "failed",
                "level": None,
                "confidence": None,
                "agreesWithEngine": None,
                "family": None,
                "familyStatus": None,
                "report": None,
                "updatedAt": "2026-09-28T10:00:00.000Z",
            }
        )
        assert report.status == "failed"
        assert report.report is None

    def test_report_without_ioc_review(self, sample_ai_report: dict[str, Any]) -> None:
        sample_ai_report["report"]["iocReview"] = None
        report = AiReport.model_validate(sample_ai_report)
        assert report.report is not None
        assert report.report.ioc_review is None

    def test_report_keeps_unknown_enum_values(self, sample_ai_report: dict[str, Any]) -> None:
        sample_ai_report["status"] = "archived"
        sample_ai_report["level"] = "likely_malicious"
        sample_ai_report["report"]["narrative"][0]["phase"] = "lateral_movement"
        sample_ai_report["report"]["iocs"][0]["evidence"][0]["source"] = "future_engine"
        report = AiReport.model_validate(sample_ai_report)
        assert report.status == "archived"
        assert report.level == "likely_malicious"
        assert report.report is not None
        assert report.report.narrative is not None
        assert report.report.narrative[0].phase == "lateral_movement"

    def test_report_accepts_a_sparse_content(self) -> None:
        report = AiReport.model_validate(
            {"status": "stale", "report": {"summary": {"level": "benign"}}}
        )
        assert report.report is not None
        assert report.report.iocs is None
        assert report.updated_at is None

    def test_in_progress_body_reads_the_stage(
        self, sample_ai_report_in_progress: dict[str, Any]
    ) -> None:
        pending = AiReportPending.model_validate(sample_ai_report_in_progress)
        assert pending.status == "in_progress"
        assert pending.stage == "writing"

    @pytest.mark.parametrize("status", ["waiting_for_analysis", "queued"])
    def test_pending_body_has_no_stage(self, status: str) -> None:
        pending = AiReportPending.model_validate({"status": status})
        assert pending.status == status
        assert pending.stage is None

    def test_completed_report_reads_the_run_fields(self, sample_ai_report: dict[str, Any]) -> None:
        report = AiReport.model_validate(sample_ai_report)
        assert report.reason == "finalized"
        assert report.error is None
        assert report.analysis_finalized is True

    def test_failed_report_has_only_the_error_code(
        self, sample_ai_report_failed: dict[str, Any]
    ) -> None:
        report = AiReport.model_validate(sample_ai_report_failed)
        assert report.status == "failed"
        assert report.report is None
        assert report.reason == "regenerate"
        assert report.error is not None
        assert report.error.code == "PIPELINE_TIMEOUT"
        assert "message" not in report.error.model_dump(by_alias=True)

    def test_report_from_an_old_server_has_no_run_fields(
        self, sample_ai_report: dict[str, Any]
    ) -> None:
        for key in ("reason", "error", "analysisFinalized"):
            del sample_ai_report[key]
        report = AiReport.model_validate(sample_ai_report)
        assert report.reason is None
        assert report.error is None
        assert report.analysis_finalized is None

    def test_report_keeps_unknown_run_values(self, sample_ai_report_failed: dict[str, Any]) -> None:
        sample_ai_report_failed["reason"] = "scheduled_refresh"
        sample_ai_report_failed["error"] = {"code": "FUTURE_FAILURE"}
        report = AiReport.model_validate(sample_ai_report_failed)
        assert report.reason == "scheduled_refresh"
        assert report.error is not None
        assert report.error.code == "FUTURE_FAILURE"

    def test_ioc_review_without_a_recorded_model_count(
        self, sample_ai_report: dict[str, Any]
    ) -> None:
        sample_ai_report["report"]["iocReview"]["summary"]["reviewedByModel"] = None
        report = AiReport.model_validate(sample_ai_report)
        assert report.report is not None
        assert report.report.ioc_review is not None
        assert report.report.ioc_review.summary is not None
        assert report.report.ioc_review.summary.reviewed_by_model is None

    def test_regenerate_result_is_queued(self, sample_ai_report_regenerate: dict[str, Any]) -> None:
        result = AiReportRegenerateResult.model_validate(sample_ai_report_regenerate)
        assert not isinstance(result, AiReportPending)
        assert result.status == "queued"
        assert result.message == "AI report regeneration queued"

    def test_regenerate_result_keeps_unknown_status(self) -> None:
        result = AiReportRegenerateResult.model_validate({"status": "deduplicated"})
        assert result.status == "deduplicated"
        assert result.message is None

    def test_pending_body_keeps_unknown_values(self) -> None:
        pending = AiReportPending.model_validate({"status": "throttled", "stage": "reviewing"})
        assert pending.status == "throttled"
        assert pending.stage == "reviewing"


class TestProcessIdentityFields:
    def test_old_process_has_no_identity_fields(self, sample_process: dict[str, Any]) -> None:
        p = Process.model_validate(sample_process)
        assert p.pid_gen is None
        assert p.origin is None
        assert p.image is None
        assert p.method is None
        assert p.started_at is None
        assert p.exited_at is None

    def test_process_reads_the_identity_fields(
        self, sample_windows_v2_process: dict[str, Any]
    ) -> None:
        p = Process.model_validate(sample_windows_v2_process)
        assert p.pid_gen == 4
        assert p.origin == "sample"
        assert p.image == "C:\\Users\\victim\\evil.exe"
        assert p.method == "NtCreateUserProcess"
        assert p.started_at == datetime(2026, 9, 25, 22, 44, 39, 550000, tzinfo=timezone.utc)
        assert p.exited_at == datetime(2026, 9, 25, 22, 44, 44, 100000, tzinfo=timezone.utc)
        dumped = p.model_dump(by_alias=True)
        assert dumped["pidGen"] == 4
        assert dumped["exitedAt"] == p.exited_at

    def test_process_accepts_null_identity_fields(
        self, sample_windows_v2_process: dict[str, Any]
    ) -> None:
        p = Process.model_validate(
            {**sample_windows_v2_process, "pidGen": None, "origin": None, "exitedAt": None}
        )
        assert p.pid_gen is None
        assert p.origin is None
        assert p.exited_at is None

    def test_process_keeps_an_unknown_origin(
        self, sample_windows_v2_process: dict[str, Any]
    ) -> None:
        p = Process.model_validate({**sample_windows_v2_process, "origin": "scheduler"})
        assert p.origin == "scheduler"

    def test_old_tree_node_has_no_identity_fields(
        self, sample_process_tree_response: dict[str, Any]
    ) -> None:
        root = ProcessTreeResponse.model_validate(sample_process_tree_response).nodes[0]
        assert root.pid_gen is None
        assert root.origin is None
        assert root.cwd is None

    def test_tree_node_reads_the_identity_fields(self) -> None:
        node = ProcessTreeNode.model_validate(
            {
                "pid": 1508,
                "ppid": 800,
                "pidGen": 2,
                "origin": "shell",
                "tid": 0,
                "name": "cmd.exe",
                "cmd": "cmd.exe",
                "cwd": "C:\\Users\\analyst",
                "children": [],
            }
        )
        assert node.pid_gen == 2
        assert node.origin == "shell"
        assert node.cwd == "C:\\Users\\analyst"


class TestBehaviourIndexTypes:
    def test_old_behaviour_event_has_no_pid_gen_or_subject(
        self, sample_behaviour_event: dict[str, Any]
    ) -> None:
        e = BehaviourEvent.model_validate(sample_behaviour_event)
        assert e.process.pid_gen is None
        assert e.subject is None

    def test_old_behaviours_response_has_no_index_fields(
        self, sample_behaviours_response: dict[str, Any]
    ) -> None:
        resp = BehavioursResponse.model_validate(sample_behaviours_response)
        assert resp.sorted_by is None
        assert resp.many_processes_match is None

    def test_indexed_behaviours_response(
        self, sample_indexed_behaviours_response: dict[str, Any]
    ) -> None:
        resp = BehavioursResponse.model_validate(sample_indexed_behaviours_response)
        assert resp.sorted_by == "time"
        assert resp.many_processes_match is False
        event = resp.items[0]
        assert event.process.pid_gen == 0
        assert event.subject == "C:\\evil.dll"

    def test_behaviours_response_keeps_an_unknown_page_order(
        self, sample_indexed_behaviours_response: dict[str, Any]
    ) -> None:
        resp = BehavioursResponse.model_validate(
            {**sample_indexed_behaviours_response, "sortedBy": "processName"}
        )
        assert resp.sorted_by == "processName"

    def test_behaviour_summary(self, sample_behaviour_summary_response: dict[str, Any]) -> None:
        summary = BehaviourSummary.model_validate(sample_behaviour_summary_response)
        assert summary.total == 1337
        assert summary.first_timestamp == 1712345678.901
        assert summary.by_type[0].value == "registry"
        assert summary.by_operation[0].count == 42
        process = summary.by_process[0]
        assert process.process.pid == 1508
        assert process.process.name == "payload.exe"
        assert process.last_timestamp is None
        assert summary.exits[0].event_id == 2048
        assert summary.exits[0].status is None

    def test_empty_behaviour_summary(self) -> None:
        summary = BehaviourSummary.model_validate(
            {
                "total": 0,
                "firstTimestamp": None,
                "lastTimestamp": None,
                "byType": [],
                "byOperation": [],
                "byProcess": [],
                "exits": [],
            }
        )
        assert summary.total == 0
        assert summary.first_timestamp is None

    def test_behaviour_summary_requires_the_counts(self) -> None:
        with pytest.raises(ValidationError):
            BehaviourSummary.model_validate({"total": 1})

    def test_behaviour_facets(self, sample_behaviour_facets_response: dict[str, Any]) -> None:
        facets = BehaviourFacets.model_validate(sample_behaviour_facets_response)
        assert [item.value for item in facets.items] == ["RegSetValue", "WriteFile"]
        assert facets.complete is False
        assert facets.scanned_rows == 250000


class TestSyscallSearchTypes:
    def test_old_syscalls_response_has_no_first_line(
        self, sample_syscalls_response: dict[str, Any]
    ) -> None:
        assert SyscallsResponse.model_validate(sample_syscalls_response).first_line is None

    def test_syscalls_response_reads_the_first_line(
        self, sample_syscalls_response: dict[str, Any]
    ) -> None:
        resp = SyscallsResponse.model_validate({**sample_syscalls_response, "firstLine": 501})
        assert resp.first_line == 501

    def test_syscall_search_result(self, sample_syscall_search_response: dict[str, Any]) -> None:
        result = SyscallSearchResult.model_validate(sample_syscall_search_response)
        assert result.items[0].line == 3000
        assert result.items[0].raw.startswith("ntdll!NtCreateFile")
        assert (result.total, result.page, result.page_size) == (None, 1, 200)
        assert result.next is not None and "afterLine=3000" in result.next
        assert result.scanned_to == 3000
        assert result.total_count == 1500000
        assert result.done is False
        assert result.truncated is False
        assert result.busy is False

    def test_busy_syscall_search_result(self) -> None:
        result = SyscallSearchResult.model_validate(
            {
                "scannedTo": 0,
                "totalCount": None,
                "done": False,
                "truncated": True,
                "busy": True,
                "retryAfterSeconds": 5,
                "items": [],
                "total": None,
                "page": 1,
                "pageSize": 200,
                "next": "/public-api/submissions/sub-789/syscalls/search?search=x&afterLine=0&page=1&pageSize=200",
            }
        )
        assert result.busy is True
        assert result.total_count is None


class TestNetworkSensorFields:
    def test_older_server_connection_has_no_sensor_fields(
        self, sample_tcp_connection: dict[str, Any]
    ) -> None:
        c = Connection.model_validate(sample_tcp_connection)
        assert c.source_ip is None
        assert c.source_port is None
        assert c.ptr_domain is None
        assert c.app_proto is None
        assert c.hostname is None
        assert c.pkts_to_server is None
        assert c.pkts_to_client is None
        assert c.bytes_to_server is None
        assert c.bytes_to_client is None
        assert c.packets_total is None
        assert c.packets_omitted is None

    def test_connection_reads_the_sensor_fields(
        self, sample_tcp_connection_full: dict[str, Any]
    ) -> None:
        c = Connection.model_validate(sample_tcp_connection_full)
        assert (c.source_ip, c.source_port) == ("192.0.2.86", 49712)
        assert c.domain == "dns.google"
        assert c.ptr_domain == "server-10.hosting.example.net"
        assert c.app_proto == "tls"
        assert c.hostname == "dns.google"
        assert (c.pkts_to_server, c.pkts_to_client) == (14, 11)
        assert (c.bytes_to_server, c.bytes_to_client) == (1832, 6120)
        assert (c.packets_total, c.packets_omitted) == (25, 0)

    def test_threat_without_source_or_priority(self, sample_network_threat: dict[str, Any]) -> None:
        t = NetworkThreat.model_validate(sample_network_threat)
        assert t.source_ip is None
        assert t.source_port is None
        assert t.priority is None

    def test_threat_reads_the_source_and_priority(
        self, sample_network_threat_full: dict[str, Any]
    ) -> None:
        t = NetworkThreat.model_validate(sample_network_threat_full)
        assert (t.priority, t.severity) == (1, "high")
        assert (t.source_ip, t.source_port) == ("192.0.2.86", 49712)

    def test_threat_keeps_an_unknown_priority(self, sample_network_threat: dict[str, Any]) -> None:
        t = NetworkThreat.model_validate({**sample_network_threat, "priority": 5})
        assert t.priority == 5

    def test_older_server_summary_has_no_new_fields(
        self, sample_network_summary: dict[str, Any]
    ) -> None:
        s = NetworkSummary.model_validate(sample_network_summary)
        assert s.https_pcap_available is None
        assert s.has_https_inspection is None
        assert s.unattributed_pcap_available is None
        assert s.attribution_counts is None
        assert s.unattributed_counts is None
        assert s.submission_only_alerts is None

    def test_summary_reads_the_new_fields(
        self, sample_network_summary_full: dict[str, Any]
    ) -> None:
        s = NetworkSummary.model_validate(sample_network_summary_full)
        assert s.https_pcap_available is True
        assert s.has_https_inspection is True
        assert s.unattributed_pcap_available is False
        assert s.attribution_counts is not None
        assert s.attribution_counts.tcp.sample == 30
        assert s.attribution_counts.dns.sample_child == 1
        assert s.attribution_counts.threats.windows_background == 2
        assert s.attribution_counts.udp.sensor_only == 0
        assert s.unattributed_counts is not None
        assert s.unattributed_counts.tcp == 3
        alerts = s.submission_only_alerts
        assert alerts is not None
        assert (alerts.scope, alerts.source, alerts.total, alerts.omitted) == (
            "These alerts are not linked to a process of the run.",
            "A scan of the full network capture made these alerts after the run ended.",
            3,
            2,
        )
        [row] = alerts.rows
        assert row.line_number == 812
        assert row.sid == 2034567
        assert row.severity == 1
        assert row.protocol == "tcp"
        assert (row.source_ip, row.destination_ip) == ("192.0.2.86", "192.0.2.10")

    @pytest.mark.parametrize("omit", [False, True])
    def test_submission_only_alerts_accept_null_sentences(
        self, sample_network_summary_full: dict[str, Any], omit: bool
    ) -> None:
        alerts = dict(sample_network_summary_full["submissionOnlyAlerts"])
        if omit:
            del alerts["scope"], alerts["source"]
        else:
            alerts.update(scope=None, source=None)
        s = NetworkSummary.model_validate(
            {**sample_network_summary_full, "submissionOnlyAlerts": alerts}
        )
        assert s.submission_only_alerts is not None
        assert s.submission_only_alerts.scope is None
        assert s.submission_only_alerts.source is None
        assert s.submission_only_alerts.total == 3


class TestNetworkPacketTypes:
    def test_packet_data_decodes_base64(self) -> None:
        data = NetworkPacketData.model_validate({"trimmed": False, "data": "dGVzdA=="})
        assert data.data == b"test"
        assert data.sha256 is None
        assert data.model_dump(mode="json", by_alias=True)["data"] == "dGVzdA=="

    def test_empty_payload_is_empty_bytes(self) -> None:
        assert NetworkPacketData.model_validate({"trimmed": False, "data": ""}).data == b""

    def test_packet_data_rejects_text_that_is_not_base64(self) -> None:
        with pytest.raises(ValidationError):
            NetworkPacketData.model_validate({"trimmed": False, "data": "not base64!"})

    def test_http_request_packets(self, sample_http_request_packets: dict[str, Any]) -> None:
        packets = NetworkHttpPackets.model_validate(sample_http_request_packets)
        [pair] = packets.items
        assert pair.method == "POST"
        assert pair.port_known is True
        assert pair.headers == {"Host": "malware-c2.example.com"}
        assert pair.body is not None
        assert pair.body.data == b"test"
        assert pair.body.sha256 is not None
        assert pair.response is not None
        assert pair.response.status_code == 200
        assert pair.response.body is None
        assert packets.truncated is False
        assert packets.source_scope is None

    def test_sensor_summary_record_has_no_headers_or_bodies(self) -> None:
        packets = NetworkHttpPackets.model_validate(
            {
                "items": [
                    {
                        "timeshiftSeconds": 1.0,
                        "url": "/",
                        "method": "PROPFIND",
                        "destinationIp": "192.0.2.10",
                        "destinationPort": 0,
                        "portKnown": False,
                        "headers": None,
                        "body": None,
                        "response": None,
                    }
                ],
                "total": 1,
                "page": 1,
                "pageSize": 1,
                "next": None,
                "truncated": False,
                "sourceScope": None,
            }
        )
        [pair] = packets.items
        assert pair.method == "PROPFIND"
        assert pair.port_known is False
        assert pair.headers is None
        assert pair.response is None

    def test_connection_packets(self, sample_tcp_connection_packets: dict[str, Any]) -> None:
        packets = NetworkFlowPackets.model_validate(sample_tcp_connection_packets)
        assert packets.protocol == "tcp"
        assert (packets.source_ip, packets.source_port) == ("192.0.2.86", 49712)
        sent, received = packets.items
        assert sent.type == "send"
        assert sent.data is not None
        assert sent.data.data == b"\x16\x03\x01\x00\x01"
        assert sent.data.trimmed is True
        assert received.type == "receive"
        assert received.data is None
        assert packets.truncated is True
        assert packets.source_scope == "sample_attributed"

    def test_connection_packets_keep_an_unknown_direction(
        self, sample_tcp_connection_packets: dict[str, Any]
    ) -> None:
        payload = {
            **sample_tcp_connection_packets,
            "items": [{"type": "both", "data": None}],
        }
        assert NetworkFlowPackets.model_validate(payload).items[0].type == "both"


class TestNetworkEndpointTypes:
    def test_endpoints(self, sample_network_endpoints: dict[str, Any]) -> None:
        endpoints = NetworkEndpoints.model_validate(sample_network_endpoints)
        assert endpoints.total == 42
        assert endpoints.truncated is False
        [endpoint] = endpoints.items
        assert endpoint.key == "malware-c2.example.com"
        assert endpoint.ips == ["192.0.2.10"]
        assert endpoint.ports == [443]
        assert endpoint.source == "sample"
        assert endpoint.request_count == 14
        assert endpoint.alert_count == 1
        assert endpoint.process_ids == [1924]
        assert endpoint.attribution_note is None

    def test_endpoint_keyed_by_address(self, sample_network_endpoints: dict[str, Any]) -> None:
        [row] = sample_network_endpoints["items"]
        payload = {
            **sample_network_endpoints,
            "items": [
                {
                    **row,
                    "key": "192.0.2.10",
                    "host": None,
                    "source": "future_source",
                    "firstTimeshiftMs": None,
                    "lastTimeshiftMs": None,
                    "maxAlertSeverity": None,
                    "attributionNote": "Several names resolved to this address",
                }
            ],
        }
        [endpoint] = NetworkEndpoints.model_validate(payload).items
        assert endpoint.host is None
        assert endpoint.source == "future_source"
        assert endpoint.first_timeshift_ms is None
        assert endpoint.attribution_note == "Several names resolved to this address"

    def test_host_flows(self, sample_network_host_flows: dict[str, Any]) -> None:
        page = NetworkHostFlows.model_validate(sample_network_host_flows)
        assert (page.total, page.page, page.page_size) == (None, 1, 1)
        [flow] = page.items
        assert flow.protocol == "http"
        assert (flow.first_timeshift_ms, flow.last_timeshift_ms) == (3.21, 9.5)
        assert flow.remote_ip == "192.0.2.10"
        assert flow.local_port is None
        assert flow.bytes_sent is None
        assert flow.methods[0].method == "POST"
        assert flow.methods[0].count == 3
        assert flow.sample_paths == ["http://malware-c2.example.com/gate.php"]
        assert page.totals.http_requests == 3
        assert page.totals.udp_flows == 0
        [alert] = page.alerts
        assert alert.signature == "ET MALWARE Test beacon"
        assert alert.severity == 1
        assert alert.count == 3
        assert alert.first_timeshift_ms == 2.5
        assert page.next == (
            "/public-api/submissions/sub-789/network/endpoints/malware-c2.example.com/flows"
            "?first=1&after=aGYxOjI"
        )
        assert page.truncated is False

    def test_older_server_host_flows_have_no_alerts(
        self, sample_network_host_flows: dict[str, Any]
    ) -> None:
        payload = {k: v for k, v in sample_network_host_flows.items() if k != "alerts"}
        assert NetworkHostFlows.model_validate(payload).alerts == []

    def test_host_flows_keep_an_unknown_protocol_and_null_severity(
        self, sample_network_host_flows: dict[str, Any]
    ) -> None:
        [flow] = sample_network_host_flows["items"]
        [alert] = sample_network_host_flows["alerts"]
        payload = {
            **sample_network_host_flows,
            "items": [{**flow, "protocol": "QUIC"}],
            "alerts": [{**alert, "severity": None, "firstTimeshiftMs": None}],
            "next": None,
        }
        page = NetworkHostFlows.model_validate(payload)
        assert page.items[0].protocol == "QUIC"
        assert page.alerts[0].severity is None
        assert page.next is None


class TestListEnvelope:
    def test_reads_rows_and_page_fields(self, sample_dns_queries: list[dict[str, Any]]) -> None:
        page = ListEnvelope[DnsQuery].model_validate(
            {"items": sample_dns_queries, "total": 128, "page": 1, "pageSize": 1, "next": None}
        )
        assert all(isinstance(row, DnsQuery) for row in page.items)
        assert (page.total, page.page, page.page_size, page.next) == (128, 1, 1, None)

    def test_requires_every_page_field(self, sample_dns_queries: list[dict[str, Any]]) -> None:
        with pytest.raises(ValidationError):
            ListEnvelope[DnsQuery].model_validate({"items": sample_dns_queries, "total": 1})


class TestVerdictTypes:
    def test_verdict(self, sample_verdict: dict[str, Any]) -> None:
        verdict = Verdict.model_validate(sample_verdict)
        assert verdict.score == 45
        assert verdict.level == "suspicious"
        narrative = verdict.narrative
        assert isinstance(narrative, VerdictNarrative)
        assert narrative.sequence[0].t_offset_seconds == 1.2
        assert narrative.would_raise == ["an upload of the clipboard data"]
        assert narrative.coverage_note is None
        story = verdict.story
        assert isinstance(story, VerdictStory)
        assert story.truncated is False
        assert story.headline is not None
        assert story.headline.parts[0].type == "process"
        step = story.steps[0]
        assert isinstance(step, VerdictStoryStep)
        assert (step.process.name, step.process.pid, step.process.image) == (
            "invoice.exe",
            1924,
            None,
        )
        assert step.category == "network"
        assert step.evidence_seqs == [12, 13]
        assert step.key is True
        assert step.reason is None

    def test_legacy_verdict_is_all_none(self, sample_verdict_legacy: dict[str, Any]) -> None:
        verdict = Verdict.model_validate(sample_verdict_legacy)
        assert verdict.model_dump() == {
            "score": None,
            "level": None,
            "summary": None,
            "narrative": None,
            "story": None,
        }

    def test_older_server_without_fields(self) -> None:
        verdict = Verdict.model_validate({})
        assert verdict.level is None

    def test_step_without_optional_fields(self, sample_verdict: dict[str, Any]) -> None:
        step = dict(sample_verdict["story"]["steps"][0])
        for key in ("key", "parts", "command"):
            del step[key]
        parsed = VerdictStoryStep.model_validate(step)
        assert parsed.key is None
        assert parsed.parts is None
        assert parsed.command is None

    def test_unknown_enum_values_are_kept(self, sample_verdict: dict[str, Any]) -> None:
        payload = dict(sample_verdict)
        payload["level"] = "critical"
        story = dict(payload["story"])
        step = dict(story["steps"][0])
        step["category"] = "exfiltration"
        step["parts"] = [{"type": "registry_key", "value": "HKCU\\Run"}]
        story["steps"] = [step]
        payload["story"] = story
        verdict = Verdict.model_validate(payload)
        assert verdict.level == "critical"
        assert verdict.story is not None
        assert verdict.story.steps[0].category == "exfiltration"
        parts = verdict.story.steps[0].parts
        assert parts is not None
        assert parts[0].type == "registry_key"


class TestRunNotesTypes:
    def test_run_note_code_may_be_absent(self) -> None:
        assert RunNote.model_validate({"text": "The sample exited early."}).code is None

    def test_run_notes(self, sample_run_notes: dict[str, Any]) -> None:
        notes = RunNotes.model_validate(sample_run_notes)
        java = notes.java_output
        assert isinstance(java, RunJavaOutput)
        assert "123456:AAH-secret-value" in java.text
        assert java.size_bytes == 120
        assert java.truncated is False
        cut_short = notes.analysis_cut_short
        assert cut_short is not None
        assert cut_short.basis == "unfinished_download"
        assert cut_short.ended_at_seconds == 540
        assert cut_short.transfer is not None
        assert cut_short.transfer.declared_bytes == 4194304
        assert notes.network_notes == [
            RunNote(
                code="outgoing_mail_refused",
                text="The sandbox network refused 3 outgoing mail connections.",
            )
        ]
        assert notes.submission_hints == []
        assert isinstance(notes.run_notes[0], RunNote)
        assert notes.run_notes[0].code == "sample_exited_early"
        assert notes.dump_collector_enabled is True

    def test_legacy_run_notes(self, sample_run_notes_legacy: dict[str, Any]) -> None:
        notes = RunNotes.model_validate(sample_run_notes_legacy)
        assert notes.java_output is None
        assert notes.analysis_cut_short is None
        assert notes.run_notes == []
        assert notes.dump_collector_enabled is False

    def test_unknown_basis_is_kept(self, sample_run_notes: dict[str, Any]) -> None:
        payload = dict(sample_run_notes)
        payload["analysisCutShort"] = {
            **payload["analysisCutShort"],
            "basis": "vm_crashed",
            "transfer": None,
        }
        notes = RunNotes.model_validate(payload)
        assert notes.analysis_cut_short is not None
        assert notes.analysis_cut_short.basis == "vm_crashed"
        assert notes.analysis_cut_short.transfer is None


_DOWNLOADED_FILE: dict[str, Any] = {
    "id": "8b1d6f0e-3c2a-4f5e-9a7b-1c2d3e4f5a6b",
    "artifactId": "66f0a1b2c3d4e5f6a7b8c9d0",
    "filename": "invoice.exe",
    "detectedType": "exe",
    "mimeType": "application/vnd.microsoft.portable-executable",
    "sizeBytes": 123456,
    "receivedBytes": None,
    "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "sourceUrl": "https://phish.example.com/download/invoice.exe",
    "initiator": "navigation",
    "state": "completed",
    "limitReason": None,
    "capturedAt": "2026-11-11T10:00:00.000Z",
}


class TestUrlAnalysisDownloadedFiles:
    def test_completed_file(self) -> None:
        item = UrlAnalysisDownloadedFile.model_validate(_DOWNLOADED_FILE)
        assert item.artifact_id == "66f0a1b2c3d4e5f6a7b8c9d0"
        assert item.detected_type == "exe"
        assert item.mime_type == "application/vnd.microsoft.portable-executable"
        assert item.source_url == "https://phish.example.com/download/invoice.exe"
        assert item.captured_at == datetime(2026, 11, 11, 10, 0, tzinfo=timezone.utc)
        assert item.model_dump(by_alias=True, mode="json")["capturedAt"].startswith("2026-11-11")

    def test_incomplete_file_has_no_artifact(self) -> None:
        payload = {
            **_DOWNLOADED_FILE,
            "artifactId": None,
            "detectedType": None,
            "mimeType": None,
            "sizeBytes": None,
            "sha256": None,
            "receivedBytes": 4096,
            "state": "incomplete",
        }
        item = UrlAnalysisDownloadedFile.model_validate(payload)
        assert (item.artifact_id, item.size_bytes, item.sha256) == (None, None, None)
        assert item.received_bytes == 4096

    def test_too_large_file_has_a_limit_reason(self) -> None:
        payload = {**_DOWNLOADED_FILE, "state": "too_large", "limitReason": "run_bytes_exceeded"}
        item = UrlAnalysisDownloadedFile.model_validate(payload)
        assert item.limit_reason == "run_bytes_exceeded"

    def test_unknown_future_values_are_kept(self) -> None:
        payload = {
            **_DOWNLOADED_FILE,
            "state": "quarantined",
            "initiator": "service_worker",
            "limitReason": "time_exceeded",
        }
        item = UrlAnalysisDownloadedFile.model_validate(payload)
        assert (item.state, item.initiator, item.limit_reason) == (
            "quarantined",
            "service_worker",
            "time_exceeded",
        )

    def test_required_fields(self) -> None:
        payload = dict(_DOWNLOADED_FILE)
        del payload["sourceUrl"]
        with pytest.raises(ValidationError):
            UrlAnalysisDownloadedFile.model_validate(payload)


class TestUrlAnalysisReportFields:
    def test_old_server_payload_defaults(
        self, sample_url_analysis_response: dict[str, Any]
    ) -> None:
        report = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert report.downloaded_files == []
        assert report.score_state is None
        assert report.browser_snapshot is None
        assert report.threat_analysis is not None
        assert [node.via for node in report.threat_analysis.url_results] == ["submitted"]

    def test_new_fields(self, sample_url_analysis_response: dict[str, Any]) -> None:
        sample_url_analysis_response["downloadedFiles"] = [_DOWNLOADED_FILE]
        sample_url_analysis_response["scoreState"] = "failed"
        sample_url_analysis_response["browserSnapshot"] = {
            "sections": ["overview", "tls", "future-section"],
        }
        sample_url_analysis_response["completeness"] = {
            "measuredSources": [],
            "skippedSources": ["browser"],
            "unavailableSources": [],
            "browserCollection": "not_requested",
            "browserCollectionNote": "The browser step did not run.",
        }
        report = UrlAnalysisResponse.model_validate(sample_url_analysis_response)
        assert report.downloaded_files[0].filename == "invoice.exe"
        assert report.score_state == "failed"
        assert isinstance(report.browser_snapshot, UrlAnalysisBrowserSnapshot)
        assert report.browser_snapshot.sections[-1] == "future-section"
        assert report.completeness is not None
        assert report.completeness.browser_collection_note == "The browser step did not run."
        dumped = report.model_dump(by_alias=True)
        assert dumped["downloadedFiles"][0]["artifactId"] == "66f0a1b2c3d4e5f6a7b8c9d0"
        assert dumped["scoreState"] == "failed"
        assert dumped["browserSnapshot"] == {"sections": ["overview", "tls", "future-section"]}

    def test_url_result_tree(self) -> None:
        node = UrlAnalysisUrlResult.model_validate(
            {
                "id": "b7e40c19a2d65f83",
                "parentId": "3f1a9c0d5e7b2a64",
                "hop": 1,
                "via": "http_redirect",
                "redirectStatus": 302,
                "url": "https://phish.example.com/step2",
                "overview": [],
                "blacklist": False,
                "threatDetails": [],
                "navigationContext": {
                    "url": "https://phish.example.com/step2",
                    "dnsRecords": [{"type": "A", "records": ["203.0.113.42"]}],
                    "whoisCreationDate": None,
                    "sslCertificate": {
                        "subject": "CN=phish.example.com",
                        "issuer": "CN=Example CA",
                        "validTo": "2027-01-15T08:00:00.000Z",
                        "validFrom": None,
                        "fingerprint": None,
                    },
                },
            }
        )
        assert (node.parent_id, node.hop, node.redirect_status) == ("3f1a9c0d5e7b2a64", 1, 302)
        assert node.navigation_context is not None
        assert node.navigation_context.dns_records[0].records == ["203.0.113.42"]
        assert node.navigation_context.ssl_certificate is not None
        assert node.navigation_context.ssl_certificate.valid_to == datetime(
            2027, 1, 15, 8, tzinfo=timezone.utc
        )

    def test_score_indicator_checked_url(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        indicator = url_analysis_indicators_payload["snapshot"]["indicators"][0]
        assert UrlScoreIndicator.model_validate(indicator).checked_url is None
        indicator["checkedUrl"] = "https://phish.example.com/login"
        parsed = UrlScoreIndicator.model_validate(indicator)
        assert parsed.checked_url == "https://phish.example.com/login"
        assert parsed.model_dump(by_alias=True)["checkedUrl"] == "https://phish.example.com/login"


class TestUrlDownloadTypes:
    def test_plan_permission_url_download(self, sample_user_info: dict[str, Any]) -> None:
        assert PlanPermissions.model_validate({}).url_download is False
        user = UserInfo.model_validate(sample_user_info)
        assert user.plan_permissions is not None
        assert user.plan_permissions.url_download is False
        assert PlanPermissions.model_validate({"urlDownload": True}).url_download is True

    def test_url_download_submission(self) -> None:
        created = UrlDownloadSubmission.model_validate(
            {
                "uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "message": "Submission created successfully",
                "filename": "setup.exe",
                "detectedType": "exe",
                "mimeType": "application/vnd.microsoft.portable-executable",
                "sizeBytes": 123456,
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "finalUrl": "https://cdn.example.com/setup.exe",
                "tlsError": "CERT_HAS_EXPIRED",
            }
        )
        assert isinstance(created, SubmissionCreated)
        assert created.detected_type == "exe"
        assert created.final_url == "https://cdn.example.com/setup.exe"
        assert created.tls_error == "CERT_HAS_EXPIRED"
        assert created.model_dump(by_alias=True)["finalUrl"] == "https://cdn.example.com/setup.exe"

    def test_url_download_submission_requires_the_file_facts(self) -> None:
        with pytest.raises(ValidationError):
            UrlDownloadSubmission.model_validate({"uuid": "u", "message": "m"})


def _zip_response(headers: dict[str, str]) -> httpx.Response:
    return httpx.Response(
        200,
        content=b"PK-ZIP",
        headers={"content-type": "application/zip", "content-length": "6", **headers},
    )


_URL_DOWNLOAD_HEADERS = {
    "content-disposition": (
        "attachment; filename=\"r_sum_.exe.zip\"; filename*=UTF-8''r%C3%A9sum%C3%A9.exe.zip"
    ),
    "x-file-name": "r%C3%A9sum%C3%A9.exe",
    "x-file-detected-type": "exe",
    "x-file-mimetype": "application/vnd.microsoft.portable-executable",
    "x-file-size": "123456",
    "x-file-sha256": "ab" * 32,
    "x-final-url": "https://cdn.example.com/r%C3%A9sum%C3%A9.exe",
    "x-tls-error": "CERT_HAS_EXPIRED",
}


class TestUrlDownloadFile:
    def test_reads_the_file_facts_from_the_headers(self) -> None:
        download = UrlDownloadFile(_zip_response(_URL_DOWNLOAD_HEADERS))
        assert download.file_name == "résumé.exe"
        assert download.filename == "résumé.exe.zip"
        assert download.detected_type == "exe"
        assert download.mime_type == "application/vnd.microsoft.portable-executable"
        assert download.size_bytes == 123456
        assert download.size == 6
        assert download.sha256 == "ab" * 32
        assert download.final_url == "https://cdn.example.com/r%C3%A9sum%C3%A9.exe"
        assert download.tls_error == "CERT_HAS_EXPIRED"
        assert download.content_type == "application/zip"
        assert download.read() == b"PK-ZIP"

    def test_absent_optional_headers_are_none(self) -> None:
        headers = {
            key: value
            for key, value in _URL_DOWNLOAD_HEADERS.items()
            if key not in ("x-file-detected-type", "x-tls-error")
        }
        download = UrlDownloadFile(_zip_response(headers))
        assert download.detected_type is None
        assert download.tls_error is None

    def test_bad_size_header_is_none(self) -> None:
        download = UrlDownloadFile(_zip_response({**_URL_DOWNLOAD_HEADERS, "x-file-size": "n/a"}))
        assert download.size_bytes is None

    def test_without_a_file_name_header_the_filename_comes_from_content_disposition(
        self,
    ) -> None:
        download = UrlDownloadFile(
            _zip_response({"content-disposition": 'attachment; filename="setup.exe.zip"'})
        )
        assert download.file_name is None
        assert download.filename == "setup.exe.zip"

    async def test_async_version_reads_the_same_facts(self) -> None:
        download = AsyncUrlDownloadFile(_zip_response(_URL_DOWNLOAD_HEADERS))
        assert download.file_name == "résumé.exe"
        assert download.filename == "résumé.exe.zip"
        assert download.size_bytes == 123456
        assert await download.read() == b"PK-ZIP"


class TestUrlDetectionBreadthFields:
    def test_indicator_without_evidence_facts_from_an_older_server(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        indicator = UrlScoreIndicator.model_validate(
            url_analysis_indicators_payload["snapshot"]["indicators"][0]
        )
        assert indicator.evidence is None
        assert indicator.evidence_total is None
        assert indicator.evidence_refs[0].label is None

    def test_indicator_evidence_facts(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        snapshot = url_analysis_indicators_payload["snapshot"]
        indicator = snapshot["indicators"][0]
        whois_ref = {"kind": "report", "id": "whois", "available": True, "label": "WHOIS record"}
        indicator["evidenceRefs"] = [whois_ref]
        indicator["evidence"] = [
            {"kind": "observed", "label": "Domain age", "value": "3 days", "ref": whois_ref},
            {
                "kind": "would_confirm",
                "label": "Registrar abuse",
                "value": "Not checked",
                "ref": None,
            },
        ]
        indicator["evidenceTotal"] = 11
        result = UrlAnalysisIndicators.model_validate(url_analysis_indicators_payload)
        assert result.snapshot is not None
        parsed = result.snapshot.indicators[0]
        assert parsed.evidence_refs[0].label == "WHOIS record"
        assert parsed.evidence is not None
        assert all(isinstance(fact, UrlScoreEvidenceFact) for fact in parsed.evidence)
        observed, would_confirm = parsed.evidence
        assert (observed.kind, observed.label, observed.value) == (
            "observed",
            "Domain age",
            "3 days",
        )
        assert observed.ref is not None
        assert observed.ref.id == "whois"
        assert observed.ref.label == "WHOIS record"
        assert would_confirm.kind == "would_confirm"
        assert would_confirm.ref is None
        assert parsed.evidence_total == 11
        dumped = parsed.model_dump(by_alias=True, exclude_unset=True)
        assert dumped["evidenceTotal"] == 11
        assert dumped["evidence"][0]["ref"]["label"] == "WHOIS record"

    def test_indicator_keeps_an_unknown_fact_kind(self) -> None:
        fact = UrlScoreEvidenceFact.model_validate(
            {"kind": "inferred", "label": "Kit marker", "value": "evilginx"}
        )
        assert fact.kind == "inferred"
        assert fact.ref is None

    def test_indicator_with_an_empty_fact_list(
        self, url_analysis_indicators_payload: dict[str, Any]
    ) -> None:
        indicator = url_analysis_indicators_payload["snapshot"]["indicators"][0]
        indicator["evidence"] = []
        indicator["evidenceTotal"] = 0
        parsed = UrlScoreIndicator.model_validate(indicator)
        assert parsed.evidence == []
        assert parsed.evidence_total == 0

    def test_submission_list_item_has_no_source_url(
        self, sample_submission_list_item: dict[str, Any]
    ) -> None:
        item = SubmissionListItem.model_validate(sample_submission_list_item)
        assert not hasattr(item, "source_url")
        fetched = SubmissionListItem.model_validate(
            {**sample_submission_list_item, "url": "https://files.example/invoice.exe"}
        )
        assert fetched.url == "https://files.example/invoice.exe"


class TestPublicApi395Fields:
    """Fields and values that Threat.Zone v3.9.5 adds, and the older payloads without them."""

    def test_report_status_decline_reason_and_option_names(
        self, sample_report_status_completed: dict[str, Any]
    ) -> None:
        older = ReportStatus.model_validate(sample_report_status_completed)
        assert older.decline_reason is None
        declined = ReportStatus.model_validate(
            {
                **sample_report_status_completed,
                "status": "error",
                "declineReason": {
                    "code": "vpn_credentials_missing",
                    "text": "The OpenVPN profile needs a username and a password.",
                },
            }
        )
        assert declined.decline_reason is not None
        assert declined.decline_reason.code == "vpn_credentials_missing"
        dumped = declined.model_dump(by_alias=True)
        assert dumped["declineReason"]["code"] == "vpn_credentials_missing"

    def test_decline_reason_accepts_a_new_code(self) -> None:
        reason = DeclineReason.model_validate({"code": "vpn_new_cause", "text": "Fix it."})
        assert reason.code == "vpn_new_cause"

    def test_submission_run_verdict_and_dynamic_skipped(
        self, sample_submission_detail: dict[str, Any]
    ) -> None:
        older = Submission.model_validate(sample_submission_detail)
        assert older.dynamic_verdict is None
        assert older.dynamic_skipped is None
        submission = Submission.model_validate(
            {
                **sample_submission_detail,
                "dynamicVerdict": {
                    "level": "unknown",
                    "score": 0,
                    "summary": None,
                    "runNotes": [{"code": "sample_crashed", "text": "The sample crashed."}],
                },
                "dynamicSkipped": {
                    "reason": "no_environment_in_plan",
                    "platform": "macos",
                    "architecture": "arm64",
                },
            }
        )
        assert submission.dynamic_verdict is not None
        assert submission.dynamic_verdict.level == "unknown"
        assert submission.dynamic_verdict.run_notes[0].code == "sample_crashed"
        assert submission.dynamic_skipped is not None
        assert submission.dynamic_skipped.architecture == "arm64"

    def test_run_brief_needs_level_and_score(self) -> None:
        with pytest.raises(ValidationError):
            DynamicVerdictBrief.model_validate({"level": "suspicious"})
        brief = DynamicVerdictBrief.model_validate({"level": "suspicious", "score": 45})
        assert brief.run_notes == []

    def test_verdict_level_of_a_run_that_rated_nothing(self) -> None:
        assert Verdict.model_validate({"level": "unknown", "score": 0}).level == "unknown"

    def test_decisive_row_indicator_id(self) -> None:
        decisive = VerdictDecisive.model_validate(
            {"indicatorId": "6afdeb68057a5368fc2ff770", "text": "Clipboard read."}
        )
        assert decisive.indicator_id == "6afdeb68057a5368fc2ff770"
        assert VerdictDecisive.model_validate({"text": "Two behaviours."}).indicator_id is None

    def test_ioc_row_fields(self, sample_ioc: dict[str, Any]) -> None:
        older = IoC.model_validate(sample_ioc)
        assert older.id is None
        assert older.reasons == []
        assert older.found_in == []
        row = IoC.model_validate(
            {
                **sample_ioc,
                "type": "file",
                "id": "8c1f0a9e2b7d4c11",
                "source": "file",
                "sources": ["file", "static"],
                "state": "written",
                "binding": None,
                "grade": "high",
                "reasons": [
                    {"code": "file_written", "text": None, "effect": "raises"},
                    {"code": "a_new_code", "text": "New.", "effect": "note"},
                ],
                "label": None,
                "labelDetail": None,
                "exported": True,
                "notExportedReason": None,
                "firstSeenSeconds": 4.2,
                "process": {"pid": 4120, "image": "loader.exe", "role": "child"},
                "foundIn": [{"kind": "file", "name": "loader.exe", "artifactId": "a1"}],
                "file": {
                    "sha256": "a" * 64,
                    "sha1": None,
                    "md5": None,
                    "sha512": None,
                    "names": ["loader.exe"],
                    "writtenTo": ["C:\\\\Users\\\\admin\\\\loader.exe"],
                    "sizeBytes": 48640,
                    "class": "program",
                    "artifactId": None,
                },
                "resolvedIps": [],
                "family": None,
            }
        )
        assert row.type == "file"
        assert row.reasons[1].code == "a_new_code"
        assert row.process is not None and row.process.role == "child"
        assert row.found_in[0].artifact_id == "a1"
        assert row.file is not None
        assert row.file.class_ == "program"
        assert row.model_dump(by_alias=True)["file"]["class"] == "program"

    def test_artifact_writer_and_paging(
        self, sample_artifact: dict[str, Any], sample_artifacts_response: dict[str, Any]
    ) -> None:
        older = ArtifactsResponse.model_validate(sample_artifacts_response)
        assert older.next is None
        assert older.items[0].writer is None
        artifact = Artifact.model_validate(
            {
                **sample_artifact,
                "writer": {
                    "guestPath": "C:\\\\x.exe",
                    "process": {
                        "pid": 3940,
                        "pidGen": None,
                        "name": "setup.exe",
                        "image": None,
                        "cwd": None,
                    },
                },
            }
        )
        assert artifact.writer is not None
        assert artifact.writer.process.name == "setup.exe"

    def test_compact_indicator_without_the_full_fields(self) -> None:
        row = CompactIndicator.model_validate(
            {"id": "x", "name": "n", "description": "d", "level": "benign", "score": 1}
        )
        assert row.attack_codes == []
        assert row.event_ids == []
        with pytest.raises(ValidationError):
            Indicator.model_validate(
                {"id": "x", "name": "n", "description": "d", "level": "benign", "score": 1}
            )

    def test_network_endpoint_hosts_fields(self, sample_network_endpoints: dict[str, Any]) -> None:
        older = NetworkEndpoints.model_validate(sample_network_endpoints)
        assert older.summary is None
        assert older.items[0].rank is None
        assert older.items[0].patterns == []
        endpoint = {
            **sample_network_endpoints["items"][0],
            "group": "sample",
            "grade": "high",
            "reasons": [{"code": "beacon", "text": "Beacon.", "effect": "raises"}],
            "label": None,
            "labelDetail": None,
            "detectionLevel": "malicious",
            "patterns": ["beacon", "a_new_pattern"],
            "iocId": "8c1f0a9e2b7d4c11",
            "rank": 0,
        }
        endpoints = NetworkEndpoints.model_validate(
            {
                **sample_network_endpoints,
                "items": [endpoint],
                "summary": {
                    "hostCount": 12,
                    "ratedCount": 2,
                    "protocols": ["DNS", "TLS"],
                    "sharedCount": 5,
                    "backgroundCount": 9,
                    "backgroundWithAlerts": 1,
                    "truncated": False,
                },
            }
        )
        assert endpoints.items[0].patterns == ["beacon", "a_new_pattern"]
        assert endpoints.items[0].ioc_id == "8c1f0a9e2b7d4c11"
        assert endpoints.summary is not None
        assert endpoints.summary.background_with_alerts == 1

    def test_media_metafield_packet_and_version_fields(self) -> None:
        media = MediaFile.model_validate(
            {"id": "s.png", "name": "s.png", "kind": "screenshot", "sizeBytes": None}
        )
        assert media.download_link is None
        option = MetafieldOption.model_validate(
            {
                "key": "timeout",
                "label": "Timeout",
                "description": "Analysis timeout in seconds",
                "shortDescription": "Analysis timeout in seconds",
                "longDescription": None,
                "type": "number",
                "default": 120,
                "active": True,
                "accessible": True,
            }
        )
        assert option.short_description == "Analysis timeout in seconds"
        packet = NetworkHttpPacketResponse.model_validate(
            {
                "timeshiftSeconds": 3.42,
                "destinationIp": "10.0.2.15",
                "destinationPort": 49712,
                "statusCode": 200,
            }
        )
        assert packet.timeshift_seconds == 3.42
        assert ApiVersion.model_validate({"version": "b", "apiVersion": "3.9.5"}).api_version == (
            "3.9.5"
        )

    def test_summary_run_verdict(self, sample_overview_summary: dict[str, Any]) -> None:
        assert OverviewSummary.model_validate(sample_overview_summary).dynamic_verdict is None
        summary = OverviewSummary.model_validate(
            {**sample_overview_summary, "dynamicVerdict": {"level": "benign", "score": 5}}
        )
        assert summary.dynamic_verdict is not None
        assert summary.dynamic_verdict.level == "benign"


class TestPublicApi396Fields:
    """Fields and values that Threat.Zone v3.9.6 adds, and the older payloads without them."""

    def test_dynamic_session_running(self) -> None:
        session = DynamicSession.model_validate(
            {
                "state": "running",
                "vncAvailable": True,
                "link": "wss://gateway.example/cloudvnc?token=3f1c2d3e",
                "expiresAt": "2025-08-26T09:30:00.000Z",
            }
        )
        assert session.state == "running"
        assert session.vnc_available is True
        assert session.link == "wss://gateway.example/cloudvnc?token=3f1c2d3e"
        assert session.expires_at == datetime(2025, 8, 26, 9, 30, tzinfo=timezone.utc)
        dumped = session.model_dump(by_alias=True)
        assert dumped["vncAvailable"] is True
        assert dumped["expiresAt"] == datetime(2025, 8, 26, 9, 30, tzinfo=timezone.utc)

    def test_dynamic_session_without_access_or_run(self) -> None:
        no_access = DynamicSession.model_validate(
            {"state": "running", "vncAvailable": True, "link": None, "expiresAt": None}
        )
        assert no_access.link is None
        assert no_access.expires_at is None
        unavailable = DynamicSession.model_validate(
            {"state": "unavailable", "vncAvailable": False, "link": None, "expiresAt": None}
        )
        assert unavailable.state == "unavailable"
        assert unavailable.vnc_available is False

    def test_dynamic_session_accepts_a_new_state(self) -> None:
        session = DynamicSession.model_validate(
            {"state": "paused", "vncAvailable": False, "link": None, "expiresAt": None}
        )
        assert session.state == "paused"

    def test_dynamic_session_requires_vnc_available(self) -> None:
        with pytest.raises(ValidationError):
            DynamicSession.model_validate({"state": "running"})

    def test_entrypoint_archive_file_limit(self) -> None:
        cut = FileEntrypoint.model_validate(
            {
                "filename": "payload.exe",
                "fileLimitReached": True,
                "totalFiles": 1234,
                "analyzedFiles": 1000,
            }
        )
        assert cut.file_limit_reached is True
        assert cut.total_files == 1234
        assert cut.analyzed_files == 1000
        dumped = cut.model_dump(by_alias=True)
        assert dumped["fileLimitReached"] is True
        assert dumped["totalFiles"] == 1234
        assert dumped["analyzedFiles"] == 1000

    def test_entrypoint_within_the_file_limit(self) -> None:
        within = FileEntrypoint.model_validate(
            {
                "filename": "payload.exe",
                "fileLimitReached": False,
                "totalFiles": None,
                "analyzedFiles": None,
            }
        )
        assert within.file_limit_reached is False
        assert within.total_files is None
        assert within.analyzed_files is None

    def test_entrypoint_from_an_older_server(self) -> None:
        older = FileEntrypoint.model_validate({"filename": "payload.exe"})
        assert older.file_limit_reached is None
        assert older.total_files is None
        assert older.analyzed_files is None

    def test_submission_reads_the_archive_file_limit(
        self, sample_submission: dict[str, Any]
    ) -> None:
        sample_submission["file"] = {
            **sample_submission["file"],
            "entrypoint": {
                "filename": "payload.exe",
                "fileLimitReached": True,
                "totalFiles": 1500,
                "analyzedFiles": 1000,
            },
        }
        sub = Submission.model_validate(sample_submission)
        assert sub.file is not None
        assert sub.file.entrypoint is not None
        assert sub.file.entrypoint.file_limit_reached is True
        assert sub.file.entrypoint.total_files == 1500
        assert sub.file.entrypoint.analyzed_files == 1000

    def test_decline_reason_ended_without_behaviour(self) -> None:
        reason = DeclineReason.model_validate(
            {
                "code": "ended_without_behaviour",
                "text": "This analysis ended after 32 minutes without recording any behaviour.",
            }
        )
        assert reason.code == "ended_without_behaviour"


class TestRequestAndResponseLiterals:
    def test_report_type_has_no_open_in_browser(self) -> None:
        assert "open_in_browser" not in get_args(get_args(ReportType)[0])

    def test_list_submissions_request_types(self) -> None:
        for client in (ThreatZone, AsyncThreatZone):
            for method in ("list_submissions", "iter_submissions"):
                hints = get_type_hints(getattr(client, method))
                assert hints["order"] == SortOrder | None
                assert hints["sort"] == SubmissionSort | None
                assert hints["type"] == SubmissionTypeFilter | None
                assert hints["level"] == Sequence[ThreatLevel] | None

    def test_request_literals_are_closed(self) -> None:
        assert get_args(MediaSource) == ("dynamic", "url_analysis")
        assert get_args(SubmissionSort) == ("createdAt",)
        assert get_args(SortOrder) == ("asc", "desc")
        assert get_args(SubmissionTypeFilter) == ("file", "url")
        assert get_args(NetworkAttributionFilter) == get_args(get_args(NetworkAttribution)[0])

    def test_media_routes_take_the_media_source(self) -> None:
        for client in (ThreatZone, AsyncThreatZone):
            for method in ("list_media_files", "get_media_file", "stream_media_file"):
                assert get_type_hints(getattr(client, method))["source"] == MediaSource | None

    def test_network_routes_take_the_closed_attribution(self) -> None:
        hints = get_type_hints(ThreatZone.get_tcp_connections)
        assert hints["attribution"] == Sequence[NetworkAttributionFilter] | None

    @pytest.mark.parametrize(
        ("model", "field", "values"),
        [
            (NetworkConfigListItem, "type", {"proxy", "openvpn", "wireguard"}),
            (NetworkConfigListItem, "protocol", {"socks5", "http", "https"}),
            (
                ProcessEventItem,
                "type",
                {"file", "api_calls", "sysctl", "kernel", "memory", "registry", "mutex"},
            ),
            (
                ProcessEventItem,
                "mode",
                {"create", "delete", "set", "read", "write", "execve", "fork", "sysctl", "other"},
            ),
            (PlanInfo, "subs_time", {"monthly", "annual", "infinite", "custom"}),
            (ModuleInfo, "module_name", {"csi", "cdr", "unknown"}),
            (
                Tag,
                "type",
                {"user", "unknown", "informative", "benign", "suspicious", "malicious", "general"},
            ),
            (
                StaticScanResponse,
                "level",
                {"unknown", "informative", "benign", "suspicious", "malicious"},
            ),
        ],
    )
    def test_response_str_fields_carry_the_api_values(
        self, model: type[BaseModel], field: str, values: set[str]
    ) -> None:
        annotation = model.model_fields[field].annotation
        literal_values: set[str] = set()
        for arm in get_args(annotation):
            if get_origin(arm) is Literal:
                literal_values |= set(get_args(arm))
            elif get_origin(arm) in (Union, UnionType):
                for inner in get_args(arm):
                    if get_origin(inner) is Literal:
                        literal_values |= set(get_args(inner))
        assert values <= literal_values
        assert str in get_args(annotation)

"""Response shapes of the final API contract outside the process, kill chain and network rows."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, get_args

import httpx
import pytest

from threatzone import AsyncThreatZone, ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios
from threatzone.types import (
    AiReport,
    AiReportListStatus,
    AiReportPending,
    AiReportRegenerateResult,
    AiReportSummary,
    AiVerdict,
    AsyncUrlDownloadFile,
    DevicePresetOption,
    EnvironmentArchitecture,
    EnvironmentFormat,
    EnvironmentOption,
    FileInfo,
    FileLimits,
    IndicatorOutcome,
    IndicatorSource,
    LevelReason,
    MediaFile,
    MediaKind,
    MetafieldOption,
    MitreTechniqueUsage,
    ModuleInfo,
    SignatureCheckData,
    SignatureVerificationStatus,
    SimilarUrlAnalysis,
    SimilarUrlDimension,
    StringsPage,
    SubmissionAiReportBrief,
    SubmissionListItem,
    Tag,
    UrlAnalysisAnalystAction,
    UrlAnalysisBrowserSection,
    UrlAnalysisDownloadedFile,
    UrlAnalysisIntelDetection,
    UrlAnalysisNavigation,
    UrlAnalysisThreatAnalysis,
    UrlAnalystActionKind,
    UrlDownloadCapturedBy,
    UrlDownloadFile,
    UrlScoreExplanation,
    UrlScoreIndicator,
    UrlScoreIndicatorLevel,
    UrlScoreVerdict,
    UrlScoreVerdictAdjustment,
    VerdictSequenceEntry,
)
from threatzone.types.config import MetafieldOptionValue
from threatzone.types.me import ModuleName

LEVELS = ["unknown", "informative", "benign", "suspicious", "malicious"]


def _literal_values(alias: Any) -> set[str]:
    literal, _ = get_args(alias)
    return set(get_args(literal))


class TestLevelEnums:
    @pytest.mark.parametrize("alias", [AiVerdict, UrlScoreVerdict, UrlScoreIndicatorLevel])
    def test_level_literals_list_every_level(self, alias: Any) -> None:
        assert _literal_values(alias) == set(LEVELS)

    @pytest.mark.parametrize(
        ("model", "payload", "field"),
        [
            (AiReport, {"status": "completed", "level": "informative"}, "level"),
            (AiReportSummary, {"level": "informative"}, "level"),
            (
                UrlScoreVerdictAdjustment,
                {"ruleId": "quorum", "from": "informative", "to": "informative", "reason": "r"},
                "to",
            ),
        ],
    )
    def test_informative_parses(self, model: Any, payload: dict[str, Any], field: str) -> None:
        assert getattr(model.model_validate(payload), field) == "informative"

    def test_url_score_indicator_level_type(self) -> None:
        annotation = UrlScoreIndicator.model_fields["level"].annotation
        assert annotation == UrlScoreIndicatorLevel | None

    def test_url_score_explanation_verdict_type(self) -> None:
        assert UrlScoreExplanation.model_fields["verdict"].annotation == UrlScoreVerdict

    def test_indicator_outcome_values(self) -> None:
        assert _literal_values(IndicatorOutcome) == {
            "observed",
            "returned",
            "succeeded",
            "threw",
            "failed",
            "unknown",
        }


class TestAiReportShapes:
    def test_regenerate_result_is_queued_only(self) -> None:
        assert not issubclass(AiReportRegenerateResult, AiReportPending)
        assert "stage" not in AiReportRegenerateResult.model_fields
        result = AiReportRegenerateResult.model_validate(
            {"status": "queued", "message": "AI report queued."}
        )
        assert (result.status, result.message) == ("queued", "AI report queued.")

    def test_list_row_status_has_no_quota_value(self) -> None:
        assert _literal_values(AiReportListStatus) == {
            "in_progress",
            "completed",
            "failed",
            "stale",
        }
        assert SubmissionAiReportBrief.model_fields["status"].annotation == AiReportListStatus

    def test_fake_regenerate_answers_queued(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        result = sync_client.regenerate_ai_report(fake_api.default_uuid)

        assert result.status == "queued"


class TestConfigShapes:
    PRESET: dict[str, Any] = {
        "value": "desktop",
        "name": "Desktop",
        "category": "desktop",
        "baseKey": "desktop-chrome",
        "default": True,
        "accessible": True,
    }

    def test_device_preset_reads_value_and_accessible(self) -> None:
        preset = DevicePresetOption.model_validate(self.PRESET)

        assert (preset.value, preset.accessible) == ("desktop", True)
        assert "id" not in DevicePresetOption.model_fields

    def test_fake_device_presets_send_value(self, sync_client: ThreatZone) -> None:
        presets = sync_client.get_device_presets()

        assert presets and all(preset.value for preset in presets)
        assert all(preset.accessible is not None for preset in presets)

    async def test_fake_device_presets_send_value_async(
        self, async_client: AsyncThreatZone
    ) -> None:
        presets = await async_client.get_device_presets()

        assert presets and all(preset.value for preset in presets)

    @pytest.mark.parametrize("model", [MetafieldOption, MetafieldOptionValue])
    def test_metafield_number_keeps_a_fraction(self, model: Any) -> None:
        payload: dict[str, Any] = {"value": 1.5, "label": "l", "accessible": True}
        if model is MetafieldOption:
            payload = {
                "key": "k",
                "label": "l",
                "description": "d",
                "type": "number",
                "default": 1.5,
                "active": True,
                "accessible": True,
            }
        parsed = model.model_validate(payload)

        assert getattr(parsed, "default" if model is MetafieldOption else "value") == 1.5

    def test_environment_literals(self) -> None:
        assert _literal_values(EnvironmentArchitecture) == {"x64", "arm64", "x86"}
        assert _literal_values(EnvironmentFormat) == {"dynamic", "open_in_browser"}
        env = EnvironmentOption.model_validate(
            {
                "key": "w10",
                "name": "Windows 10",
                "platform": "windows",
                "default": True,
                "active": True,
                "accessible": True,
                "formats": ["dynamic", "new_format"],
                "architecture": "arm64",
                "defaultFor": ["open_in_browser"],
            }
        )
        assert (env.formats, env.architecture, env.default_for) == (
            ["dynamic", "new_format"],
            "arm64",
            ["open_in_browser"],
        )


class TestMeShapes:
    def test_file_limits_read_file_size_bytes(self) -> None:
        limits = FileLimits.model_validate({"extensions": ["exe"], "fileSizeBytes": 104857600})

        assert limits.file_size_bytes == 104857600
        assert "size_bytes" not in FileLimits.model_fields

    def test_module_name_follows_the_server_set(self) -> None:
        assert set(get_args(ModuleName)) == {"csi", "cdr", "unknown"}
        assert ModuleInfo.model_validate({"moduleName": "csi"}).module_name == "csi"

    def test_fake_user_info_sends_file_size_bytes(self, sync_client: ThreatZone) -> None:
        assert sync_client.get_user_info().plan.file_limits.file_size_bytes is not None


class TestSubmissionShapes:
    def test_file_info_has_no_file_type(self) -> None:
        assert "file_type" not in FileInfo.model_fields

    def test_list_item_has_no_finalized_fields(self) -> None:
        assert {"finalized", "finalized_at"}.isdisjoint(SubmissionListItem.model_fields)

    def test_fake_list_row_sends_no_finalized_keys(self, fake_api: FakeThreatZoneAPI) -> None:
        assert fake_api.default_uuid
        client = fake_api.as_httpx_client()
        client.headers["Authorization"] = "Bearer test-key"
        row = client.get("/submissions").json()["items"][0]

        assert {"finalized", "finalizedAt"}.isdisjoint(row)
        assert "lifecycle" in row

    def test_tag_type_lists_user_and_general(self) -> None:
        literal = Tag.model_fields["type"].annotation
        values = {value for arm in get_args(literal) for value in get_args(arm)}
        assert {"user", "general"} <= values

    def test_level_reason_literal(self) -> None:
        assert {"did_not_run", "ended_without_behaviour"} <= _literal_values(LevelReason)
        assert len(_literal_values(LevelReason)) == 24
        assert SubmissionListItem.model_fields["level_reasons"].annotation == list[LevelReason]

    def test_indicator_source_literal(self) -> None:
        assert _literal_values(IndicatorSource) == {
            "ioc_extractor",
            "yara_scanner",
            "yara_generator",
            "config_extractor",
            "dynamic_scan",
            "static_scan",
            "signature_checker",
            "cdr",
            "eml_analyzer",
            "url_analysis",
        }


class TestMitreShapes:
    def test_tactic_names_replace_the_single_names(self) -> None:
        item = MitreTechniqueUsage.model_validate(
            {
                "techniqueId": "T1055",
                "name": "Process Injection",
                "tacticIds": ["TA0005", "TA0004"],
                "tacticNames": ["Defense Evasion", None],
                "score": 80,
                "inVerdictChain": True,
                "attempted": False,
                "indicatorIds": [],
            }
        )

        assert item.tactic_names == ["Defense Evasion", None]
        assert {"technique_name", "tactic_name"}.isdisjoint(MitreTechniqueUsage.model_fields)

    def test_fake_mitre_sends_tactic_names(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        item = sync_client.get_mitre_techniques(fake_api.default_uuid).items[0]

        assert len(item.tactic_names) == len(item.tactic_ids)


class TestSignatureShapes:
    def test_signature_names_follow_the_schema(self) -> None:
        data = SignatureCheckData.model_validate(
            {
                "signed": True,
                "verified": False,
                "verificationStatus": "expired_certificate",
                "productVersion": "1.0",
                "signedAt": "2024-01-15T10:30:00.000Z",
                "verifiedAt": "2024-01-16T10:30:00.000Z",
            }
        )

        assert (data.product_version, data.verification_status) == ("1.0", "expired_certificate")
        assert data.signed_at == datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc)
        assert data.verified_at == datetime(2024, 1, 16, 10, 30, tzinfo=timezone.utc)
        assert {"prod_version", "date_signed", "verification_time"}.isdisjoint(
            SignatureCheckData.model_fields
        )

    def test_missing_signed_and_verified_read_none(self) -> None:
        data = SignatureCheckData.model_validate({})

        assert (data.signed, data.verified) == (None, None)

    def test_verification_status_literal(self) -> None:
        assert len(_literal_values(SignatureVerificationStatus)) == 10

    def test_fake_signature_check_sends_the_status(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        static = sync_client.create_static_submission(b"PE")
        row = sync_client.get_signature_check_results(static.uuid).items[0]

        assert row.data.verification_status == "unsigned"


class TestStaticScanShapes:
    def test_strings_page_carries_the_envelope(self) -> None:
        page = StringsPage.model_validate(
            {
                "start": 0,
                "end": 1,
                "downloadLink": "/x",
                "items": [],
                "total": 0,
                "page": 1,
                "pageSize": 100,
                "next": None,
            }
        )

        assert (page.page, page.page_size, page.next) == (1, 100, None)

    def test_fake_strings_page_sends_the_envelope(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        static = sync_client.create_static_submission(b"PE")
        page = sync_client.get_static_scan_strings_page(static.uuid, start=0, end=2)

        assert (page.page, page.page_size, page.total) == (1, 2, 5)
        assert page.next == f"/submissions/{static.uuid}/static-scan/strings/items?start=2&end=4"


class TestMediaShapes:
    def test_media_has_no_content_type(self) -> None:
        assert "content_type" not in MediaFile.model_fields
        assert _literal_values(MediaKind) == {
            "video",
            "screenshot",
            "interaction",
            "page",
            "linked_visit",
        }

    def test_fake_media_parses(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        files = sync_client.list_media_files(fake_api.default_uuid)

        assert files and all(item.kind is not None for item in files)


class TestUrlAnalysisShapes:
    def test_navigation_reads_committed_at(self) -> None:
        nav = UrlAnalysisNavigation.model_validate(
            {"url": "https://example.com/", "committedAt": "2026-11-18T15:20:40.000Z"}
        )

        assert nav.committed_at == datetime(2026, 11, 18, 15, 20, 40, tzinfo=timezone.utc)
        assert "timestamp" not in UrlAnalysisNavigation.model_fields

    def test_analyst_action_reads_kind_and_occurred_at(self) -> None:
        action = UrlAnalysisAnalystAction.model_validate(
            {"kind": "wheel", "occurredAt": "2026-11-18T15:20:41.000Z"}
        )

        assert action.occurred_at == datetime(2026, 11, 18, 15, 20, 41, tzinfo=timezone.utc)
        assert set(UrlAnalysisAnalystAction.model_fields) == {"kind", "occurred_at"}
        assert _literal_values(UrlAnalystActionKind) == {"pointer", "keyboard", "wheel"}

    def test_fake_session_sends_committed_at(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        session = sync_client.get_url_analysis_session(fake_api.running_url_session_uuid)

        assert session.navigations and session.navigations[0].committed_at is not None

    def test_browser_section_reads_manifest_hash(self) -> None:
        section = UrlAnalysisBrowserSection.model_validate(
            {"section": "tls", "manifestHash": "9f2c", "updatedAt": None, "data": {}}
        )

        assert section.manifest_hash == "9f2c"
        assert "revision" not in UrlAnalysisBrowserSection.model_fields

    def test_fake_browser_section_sends_manifest_hash(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        section = sync_client.get_url_analysis_browser_section(fake_api.url_uuid, "overview")

        assert section.manifest_hash

    def test_intel_detection_reads_source_label(self) -> None:
        hit = UrlAnalysisIntelDetection.model_validate(
            {
                "source": "malware_feed",
                "sourceLabel": "Malware feed",
                "detectionType": "url",
                "level": "malicious",
                "details": None,
            }
        )

        assert hit.source_label == "Malware feed"

    def test_threat_analysis_reads_blacklist(self) -> None:
        analysis = UrlAnalysisThreatAnalysis.model_validate({"blacklist": True, "urlResults": []})

        assert analysis.blacklist is True

    def test_fake_url_report_sends_blacklist(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        report = sync_client.get_url_analysis(fake_api.url_uuid)

        assert report.threat_analysis is not None
        assert report.threat_analysis.blacklist is not None

    def test_url_literals(self) -> None:
        assert _literal_values(UrlDownloadCapturedBy) == {"browser"}
        assert _literal_values(SimilarUrlDimension) == {
            "dom",
            "phash",
            "favicon",
            "title",
            "form",
            "js",
            "kit",
        }
        assert UrlAnalysisDownloadedFile.model_fields["captured_by"].annotation == (
            UrlDownloadCapturedBy | None
        )
        assert (
            SimilarUrlAnalysis.model_fields["matched_dimensions"].annotation
            == (list[SimilarUrlDimension])
        )


class TestVerdictShapes:
    def test_sequence_entry_reads_process(self) -> None:
        entry = VerdictSequenceEntry.model_validate(
            {
                "seq": 1,
                "tOffsetSeconds": 1.2,
                "text": "t",
                "process": {
                    "pid": 1508,
                    "pidGen": None,
                    "name": "a.exe",
                    "image": None,
                    "cwd": None,
                },
            }
        )

        assert entry.process is not None and entry.process.name == "a.exe"
        assert {"pid", "image"}.isdisjoint(VerdictSequenceEntry.model_fields)

    def test_fake_verdict_sequence_sends_process(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        verdict = sync_client.get_verdict(fake_api.default_uuid)

        assert verdict.narrative is not None
        assert verdict.narrative.sequence[0].process is not None


def _zip_response() -> httpx.Response:
    return httpx.Response(
        200,
        content=b"PK\x03\x04",
        headers={
            "content-type": "application/zip",
            "x-file-mimetype": "application/pdf",
            "x-file-size": "2048",
        },
        request=httpx.Request("GET", "https://test.threat.zone/submissions/url-download"),
    )


class TestUrlDownloadFileNames:
    @pytest.mark.parametrize("model", [UrlDownloadFile, AsyncUrlDownloadFile])
    def test_file_facts_use_the_submission_names(self, model: Any) -> None:
        download = model(_zip_response())

        assert (download.mime_type, download.size_bytes) == ("application/pdf", 2048)
        assert not hasattr(download, "mimetype")
        assert not hasattr(download, "file_size")

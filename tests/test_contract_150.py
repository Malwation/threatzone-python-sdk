"""Contract tests for SDK 1.5.0. One class per task."""

from __future__ import annotations

import inspect
import json
import re
import types
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Union, get_args, get_origin

import pytest
from pydantic import BaseModel, ValidationError

import threatzone
import threatzone.types
from tests._models import STATIC_SCAN_ENGINE_KEY_MODELS, _all_models
from tests.conftest import (
    RequestRecorder,
    artifact_payload,
    connection_payload,
    dns_payload,
    dynamic_verdict_payload,
    environment_payload,
    exfil_payload,
    ioc_payload,
    reason_payload,
    report_row_payload,
    run_notes_payload,
    session_payload,
    ssl_payload,
    submission_payload,
    summary_payload,
    threat_payload,
    url_analysis_payload,
    verdict_payload,
)
from threatzone import AsyncThreatZone, NotFoundError, ThreatZone
from threatzone._constants import DEFAULT_WAIT_TIMEOUT, WAIT_PADDING_SECONDS
from threatzone.testing import FakeThreatZoneAPI, _responses, scenarios
from threatzone.types import (
    AiReport,
    AiReportPending,
    AiReportStatusFilter,
    ArchivePart,
    Artifact,
    ArtifactAnalysisStatusFilter,
    ArtifactType,
    ArtifactTypeFilter,
    BehaviourExitStatus,
    BehaviourSummary,
    CdrResponse,
    CdrSanitizedFileInfo,
    ConfigC2,
    Connection,
    DnsQuery,
    DynamicSession,
    DynamicVerdictBrief,
    EmlAnalysis,
    EmlAnalysisAttachment,
    EnvironmentOption,
    ExtractedConfig,
    FileInfo,
    FileLimits,
    HttpRequest,
    HumanSimulation,
    HumanSimulationAction,
    HumanSimulationIdentity,
    Indicator,
    IndicatorOutcome,
    IndicatorRelated,
    IoC,
    IoCFile,
    IoCsResponse,
    Killchain,
    KillchainDroppedFile,
    KillchainDumpFile,
    KillchainProcess,
    ListEnvelope,
    MediaFile,
    MetafieldEntry,
    MetafieldMap,
    MetafieldOption,
    Metafields,
    MitreResponse,
    MitreTechniqueUsage,
    ModuleInfo,
    NetworkEndpoint,
    NetworkExfilRequest,
    NetworkHostAlert,
    NetworkHostFlow,
    NetworkHttpPacket,
    NetworkHttpPacketResponse,
    NetworkSummary,
    NetworkThreat,
    NetworkThreatTls,
    OverviewSummary,
    PlanInfo,
    Process,
    ProcessMethod,
    ProcessNetworkItem,
    ProcessRef,
    ReportStatus,
    ReportStatusFilter,
    ReportTypeFilter,
    RunAnalysisCutShort,
    RunJavaOutput,
    RunNote,
    RunNotes,
    ScoreBreakdown,
    ScoreContributor,
    SessionStateValue,
    SignatureCheckResult,
    SimilarUrlAnalysis,
    StaticScanFileInfo,
    StaticScanOneNoteEmbeddedFile,
    StaticScanResponse,
    StringItem,
    StringObservable,
    StringsPage,
    Submission,
    SubmissionListItem,
    SubmissionMetrics,
    SubmissionOverview,
    SubmissionScopeFilter,
    Tag,
    TypedCredential,
    UrlAnalysisAnalystAction,
    UrlAnalysisBrowserSection,
    UrlAnalysisBrowserSnapshot,
    UrlAnalysisDownloadedFile,
    UrlAnalysisIntelDetection,
    UrlAnalysisIpInfo,
    UrlAnalysisNavigation,
    UrlAnalysisNavigationSslCertificate,
    UrlAnalysisNetworkConfigSource,
    UrlAnalysisPrivacyRiskBand,
    UrlAnalysisResponse,
    UrlAnalysisRiskBand,
    UrlAnalysisSession,
    UrlAnalysisSslCertificate,
    UrlAnalysisThreatAnalysis,
    UrlAnalysisThreatDetailItem,
    UrlAnalysisThreatOverviewItem,
    UrlDownloadSubmission,
    UrlScoreAggregation,
    UrlScoreBrowserSnapshot,
    UrlScoreExplanation,
    UrlScoreIndicator,
    UrlScoreIndicatorDisposition,
    UrlScoreIndicatorDispositionFilter,
    UrlScoreReputationCredit,
    Verdict,
    VerdictNarrative,
    YaraRule,
)
from threatzone.types.submissions import requested_analysis_seconds


class TestScoreAndVerdict:
    def test_contributor_reads_score(self) -> None:
        c = ScoreContributor.model_validate(
            {"source": "indicator", "title": "t", "score": 42.5, "level": "malicious"}
        )
        assert c.score == 42.5
        assert not hasattr(c, "points") and not hasattr(c, "indicator_id")

    def test_breakdown_reads_level(self) -> None:
        b = ScoreBreakdown.model_validate(
            {"level": "suspicious", "score": 55.0, "contributors": []}
        )
        assert b.level == "suspicious"
        assert {"verdict", "deciding_layer", "what_would_change"}.isdisjoint(
            ScoreBreakdown.model_fields
        )

    def test_dynamic_verdict_reads_level_and_summary(self) -> None:
        d = DynamicVerdictBrief.model_validate(dynamic_verdict_payload())
        assert d.level == "malicious"
        assert {"tier", "headline", "tier_reason", "comparison"}.isdisjoint(
            DynamicVerdictBrief.model_fields
        )

    def test_verdict_has_no_prose_tier_or_format(self) -> None:
        v = Verdict.model_validate(verdict_payload())
        assert v.level == "malicious"
        assert {"tier", "format"}.isdisjoint(Verdict.model_fields)
        assert {"headline", "tier_reason", "text"}.isdisjoint(VerdictNarrative.model_fields)
        assert not hasattr(threatzone, "VerdictTier")
        assert not hasattr(threatzone.types, "VerdictTier")

    def test_seconds_suffixes(self) -> None:
        assert Indicator.model_fields["t_offset_seconds"].alias == "tOffsetSeconds"
        assert Indicator.model_fields["span_seconds"].alias == "spanSeconds"
        assert Indicator.model_fields["why_this_level"].alias == "whyThisLevel"
        assert RunAnalysisCutShort.model_fields["ended_at_seconds"].alias == "endedAtSeconds"
        assert {"t_offset_s", "actor"}.isdisjoint(IndicatorRelated.model_fields)
        assert {"summary", "what_happened", "why_it_matters", "why_matched"}.isdisjoint(
            Indicator.model_fields
        )

    def test_network_notes_are_code_and_text(self) -> None:
        notes = RunNotes.model_validate(
            run_notes_payload(
                networkNotes=[
                    {"code": "internet_connection_failed", "text": "The run had no internet."}
                ]
            )
        )
        assert notes.network_notes[0].code == "internet_connection_failed"

    def test_old_names_do_not_parse_into_new_fields(self) -> None:
        with pytest.raises(ValidationError):
            ScoreContributor.model_validate(
                {"source": "indicator", "title": "t", "points": 1.0, "level": "benign"}
            )


class TestFamiliesAndRows:
    def test_coper_octo_has_two_families_and_family_is_the_first_config(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        sub = sync_client.get_submission(fake_api.coper_octo_uuid)
        assert [f.name for f in sub.families] == ["Coper", "Octo"]
        assert {f.source for f in sub.families} == {"config_extractor"}
        assert sub.family == "Coper" and sub.config_extracted is True and sub.config_count == 2

    def test_list_row_carries_the_summary_shape(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        assert fake_api.coper_octo_uuid
        row = next(sync_client.iter_submissions())
        assert {
            "score",
            "level",
            "level_reasons",
            "family",
            "families",
            "config_extracted",
            "updated_at",
            "hashes",
            "ai_report",
        } <= set(SubmissionListItem.model_fields)
        assert "source_url" not in SubmissionListItem.model_fields
        assert isinstance(row.level_reasons, list)
        assert row.family == "Coper" and [f.name for f in row.families] == ["Coper", "Octo"]

    def test_search_row_is_the_list_row(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        assert fake_api.coper_octo_uuid
        sha256 = next(sync_client.iter_submissions()).sha256
        assert sha256 is not None
        found = sync_client.search_by_sha256(sha256).items[0]
        assert isinstance(found, SubmissionListItem)
        assert [f.name for f in found.families] == ["Coper", "Octo"]

    def test_family_and_config_filters_are_sent(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        sync_client.list_submissions(family=["coper", "octo"], config_extracted=True)
        params = fake_api.last_request.url.params
        assert params.get_list("family") == ["coper", "octo"]
        assert params["configExtracted"] == "true"

    def test_filters_narrow_the_fake_list(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        coper = fake_api.coper_octo_uuid
        assert fake_api.default_uuid
        assert [r.uuid for r in sync_client.list_submissions(family=["coper"]).items] == [coper]
        assert [r.uuid for r in sync_client.list_submissions(config_extracted=True).items] == [
            coper
        ]
        assert len(sync_client.list_submissions(config_extracted=False).items) == 1

    def test_summary_has_level_and_level_reasons(self) -> None:
        s = OverviewSummary.model_validate(
            summary_payload(level="benign", levelReasons=["sample_crashed"])
        )
        assert s.level == "benign" and s.level_reasons == ["sample_crashed"]

    def test_tag_origins_is_a_list(self) -> None:
        tag = Tag.model_validate(
            {
                "type": "malicious",
                "value": "coper",
                "origins": ["config_extractor", "yara"],
                "author": "system",
            }
        )
        assert tag.origins == ["config_extractor", "yara"]
        assert "origin" not in Tag.model_fields

    def test_families_docstring_has_the_coper_octo_example(self) -> None:
        doc = Submission.model_fields["families"].description or ""
        assert "Coper" in doc and "Octo" in doc

    async def test_async_client_reads_families_and_sends_filters(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        sub = await async_client.get_submission(fake_api.coper_octo_uuid)
        assert [f.name for f in sub.families] == ["Coper", "Octo"]
        await async_client.list_submissions(family=["coper", "octo"], config_extracted=False)
        params = fake_api.last_request.url.params
        assert params.get_list("family") == ["coper", "octo"]
        assert params["configExtracted"] == "false"
        rows = [row async for row in async_client.iter_submissions(family=["octo"])]
        assert [row.uuid for row in rows] == [fake_api.coper_octo_uuid]
        sha256 = rows[0].sha256
        assert sha256 is not None
        found = (await async_client.search_by_sha256(sha256)).items[0]
        assert isinstance(found, SubmissionListItem)


class TestLifecycle:
    @pytest.mark.parametrize("model", [Submission, SubmissionListItem])
    def test_detail_list_and_search_rows_carry_the_lifecycle_fields(
        self, model: type[Submission] | type[SubmissionListItem]
    ) -> None:
        fields = model.model_fields
        assert fields["finalized"].default is False
        assert fields["finalized_at"].alias == "finalizedAt"
        assert fields["lifecycle"].default is None

    def test_wait_for_completion_takes_no_fixed_default_timeout(self) -> None:
        for client in (ThreatZone, AsyncThreatZone):
            timeout = inspect.signature(client.wait_for_completion).parameters["timeout"]
            assert timeout.default is None

    def test_the_wait_padding_is_600_seconds(self) -> None:
        assert WAIT_PADDING_SECONDS == 600.0
        assert DEFAULT_WAIT_TIMEOUT == 600.0


class TestIoCs:
    def test_first_seen_seconds(self) -> None:
        ioc = IoC.model_validate(ioc_payload(firstSeenSeconds=12.5))
        assert ioc.first_seen_seconds == 12.5
        assert {"first_seen", "artifacts"}.isdisjoint(IoC.model_fields)

    def test_labelled_count(self) -> None:
        page = IoCsResponse.model_validate(
            {
                "items": [],
                "total": 0,
                "page": 1,
                "pageSize": 50,
                "next": None,
                "labelledCount": 3,
            }
        )
        assert page.labelled_count == 3

    def test_fake_counts_labelled_items(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_iocs(fake_api.default_uuid)
        assert page.labelled_count == 0

    def test_fake_default_is_the_report_set(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        default = sync_client.get_iocs(fake_api.default_uuid)
        explicit = sync_client.get_iocs(fake_api.default_uuid, tier="ioc", group="file")
        assert default.items == explicit.items
        types = [item.type for item in default.items]
        assert "file" in types and "sha256" not in types

    def test_fake_group_value_lists_every_hash(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_iocs(fake_api.default_uuid, tier="all", group="value")
        types = [item.type for item in page.items]
        assert "sha256" in types and "file" not in types

    async def test_async_fake_default_is_the_report_set(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        default = await async_client.get_iocs(fake_api.default_uuid)
        explicit = await async_client.get_iocs(fake_api.default_uuid, tier="ioc", group="file")
        assert default.items == explicit.items
        assert "file" in [item.type for item in default.items]

    def test_new_filters_are_sent(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        sync_client.get_iocs(fake_api.default_uuid, artifacts=["a1", "a2"], pid=4242, search="evil")
        params = fake_api.last_request.url.params
        assert params.get_list("artifacts") == ["a1", "a2"]
        assert params["pid"] == "4242"
        assert params["search"] == "evil"

    async def test_async_and_iter_send_the_new_filters(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        await async_client.get_iocs(fake_api.default_uuid, artifacts=["a1", "a2"], pid=1)
        params = fake_api.last_request.url.params
        assert params.get_list("artifacts") == ["a1", "a2"] and params["pid"] == "1"
        _ = [
            row
            async for row in async_client.iter_iocs(
                fake_api.default_uuid, artifacts=["a1"], search="x"
            )
        ]
        params = fake_api.last_request.url.params
        assert params.get_list("artifacts") == ["a1"] and params["search"] == "x"

    def test_iter_iocs_sends_the_new_filters(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        _ = list(sync_client.iter_iocs(fake_api.default_uuid, pid=7, search="x"))
        params = fake_api.last_request.url.params
        assert params["pid"] == "7" and params["search"] == "x"

    def test_type_filter_is_closed(self) -> None:
        from typing import get_args

        from threatzone.types import IoCTypeFilter

        assert "domain" in get_args(IoCTypeFilter)
        assert str not in get_args(IoCTypeFilter)

    def test_reason_ref_and_network_refs(self) -> None:
        ioc = IoC.model_validate(
            ioc_payload(
                networkRefs=[
                    {
                        "protocol": "dns",
                        "endpointKey": "evil.example",
                        "connectionId": None,
                        "requestId": None,
                    }
                ],
                reasons=[
                    {
                        **reason_payload(),
                        "ref": {
                            "yaraRule": "Coper_Android",
                            "artifactId": "a1",
                            "pid": None,
                            "family": "Coper",
                            "alertCount": None,
                        },
                    }
                ],
            )
        )
        assert ioc.network_refs[0].endpoint_key == "evil.example"
        ref = ioc.reasons[0].ref
        assert ref is not None and ref.yara_rule == "Coper_Android"


class TestYaraConfigsArtifacts:
    def test_yara_rule_has_level_tag_family(self) -> None:
        r = YaraRule.model_validate(
            {
                "rule": "Coper_Android",
                "level": "malicious",
                "tag": "malware",
                "family": "Coper",
                "artifacts": ["a1"],
            }
        )
        assert (r.level, r.tag, r.family) == ("malicious", "malware", "Coper")
        assert "category" not in YaraRule.model_fields

    def test_yara_rule_accepts_an_unknown_level(self) -> None:
        r = YaraRule.model_validate({"rule": "x", "level": "unknown", "artifacts": []})
        assert r.level == "unknown" and r.tag is None and r.family is None

    def test_yara_category_types_are_gone(self) -> None:
        for name in ("YaraRuleCategory", "YaraRuleCategoryFilter"):
            assert not hasattr(threatzone.types, name)

    def test_yara_level_filter(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        sync_client.get_yara_rules(fake_api.default_uuid, level="malicious")
        assert fake_api.last_request.url.params["level"] == "malicious"
        assert "category" not in fake_api.last_request.url.params

    def test_iter_yara_rules_level_filter(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        rows = list(sync_client.iter_yara_rules(fake_api.default_uuid, level="suspicious"))
        assert fake_api.last_request.url.params["level"] == "suspicious"
        assert all(row.level == "suspicious" for row in rows)

    async def test_async_yara_level_filter(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        page = await async_client.get_yara_rules(fake_api.default_uuid, level="malicious")
        assert fake_api.last_request.url.params["level"] == "malicious"
        assert all(row.level == "malicious" for row in page.items)
        _ = [
            row async for row in async_client.iter_yara_rules(fake_api.default_uuid, level="benign")
        ]
        assert fake_api.last_request.url.params["level"] == "benign"

    def test_config_item_shape(self) -> None:
        c = ExtractedConfig.model_validate(
            {
                "family": None,
                "configHash": "h1",
                "config": {},
                "c2s": ["evil.example:443"],
                "c2Details": [
                    {"raw": "evil.example:443", "host": "evil.example", "port": 443, "url": None}
                ],
                "artifacts": ["a1", "a2"],
            }
        )
        assert c.family is None and c.config_hash == "h1"
        assert c.c2s == ["evil.example:443"] and c.c2_details[0].port == 443

    def test_config_item_reads_the_object_c2s_of_api_3_10_0(self) -> None:
        c = ExtractedConfig.model_validate(
            {
                "family": None,
                "configHash": "h1",
                "config": {},
                "c2s": [
                    {"raw": "evil.example:443", "host": "evil.example", "port": 443, "url": None}
                ],
                "artifacts": [],
            }
        )
        assert c.c2s == ["evil.example:443"] and c.c2_details[0].host == "evil.example"

    def test_config_item_without_c2_details(self) -> None:
        c = ExtractedConfig.model_validate(
            {"family": "X", "config": {}, "c2s": ["evil.example:443"], "artifacts": []}
        )
        assert c.c2s == ["evil.example:443"] and c.c2_details == []

    def test_fake_config_carries_hash_and_c2_details(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        [config] = sync_client.get_extracted_configs(fake_api.default_uuid).items
        assert config.config_hash
        assert isinstance(config.c2_details[0], ConfigC2)
        assert config.c2s == [config.c2_details[0].raw]

    def test_artifact_type_values(self) -> None:
        values = set(get_args(get_args(ArtifactType)[0]))
        assert "page_source" in values and {"dropped_file", "screenshot"}.isdisjoint(values)
        assert "process_attribution" not in Artifact.model_fields

    def test_artifact_filters_are_closed(self) -> None:
        assert str not in get_args(ArtifactTypeFilter)
        assert str not in get_args(ArtifactAnalysisStatusFilter)
        assert "page_source" not in get_args(ArtifactTypeFilter)

    def test_artifact_new_fields(self) -> None:
        artifact = Artifact.model_validate(
            {
                **artifact_payload(),
                "type": "memory_dump",
                "analysisReason": "AUTO_ANALYSIS_LIMIT",
                "dumpOrigins": [
                    {
                        "process": {
                            "pid": 1912,
                            "pidGen": 1,
                            "name": "wannaCry.exe",
                            "image": None,
                            "cwd": None,
                        },
                        "offsetStart": "0x7548e000",
                        "offsetEnd": "0x7548f000",
                        "dumpedAt": "2023-11-14T22:13:22.000Z",
                    }
                ],
            }
        )
        origin = artifact.dump_origins[0]
        assert (origin.process.pid, origin.process.name, origin.offset_start) == (
            1912,
            "wannaCry.exe",
            "0x7548e000",
        )
        assert origin.dumped_at == datetime(2023, 11, 14, 22, 13, 22, tzinfo=timezone.utc)
        plain = Artifact.model_validate(artifact_payload())
        assert plain.dump_origins == []

    def test_artifact_filters_are_sent(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        page = sync_client.get_artifacts(
            uuid, type=["memory_dump", "file_dump"], analysis_status=["analyzed"]
        )
        params = fake_api.last_request.url.params
        assert params["type"] == "memory_dump,file_dump"
        assert params["analysisStatus"] == "analyzed"
        assert page.items
        assert sync_client.get_artifacts(uuid, type=["memory_dump"]).items == []
        assert sync_client.get_artifacts(uuid, analysis_status=["not_analyzed"]).items == []
        rows = list(sync_client.iter_artifacts(uuid, type=["pcap"]))
        assert rows == [] and fake_api.last_request.url.params["type"] == "pcap"

    async def test_async_artifact_filters_are_sent(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        await async_client.get_artifacts(uuid, type=["memory_dump"], analysis_status=["failed"])
        params = fake_api.last_request.url.params
        assert params["type"] == "memory_dump" and params["analysisStatus"] == "failed"
        _ = [row async for row in async_client.iter_artifacts(uuid, analysis_status=["skipped"])]
        assert fake_api.last_request.url.params["analysisStatus"] == "skipped"

    def test_get_artifact_by_id(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        first = next(sync_client.iter_artifacts(fake_api.default_uuid))
        assert sync_client.get_artifact(fake_api.default_uuid, first.id) == first

    def test_get_artifact_unknown_id(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        with pytest.raises(NotFoundError) as info:
            sync_client.get_artifact(fake_api.default_uuid, "no-such-artifact")
        assert info.value.code == "ARTIFACT_NOT_FOUND"

    def test_artifact_index_reads_once(
        self,
        fake_api: FakeThreatZoneAPI,
        sync_client: ThreatZone,
        pages_of: Callable[[str], int],
    ) -> None:
        index = sync_client.artifact_index(fake_api.default_uuid)
        again = sync_client.artifact_index(fake_api.default_uuid)
        assert index is again
        assert fake_api.requests_for("get_artifacts") == pages_of(fake_api.default_uuid)
        sync_client.artifact_index(fake_api.default_uuid, refresh=True)
        assert fake_api.requests_for("get_artifacts") == 2 * pages_of(fake_api.default_uuid)
        first = next(sync_client.iter_artifacts(fake_api.default_uuid))
        assert index[first.id] == first

    async def test_async_get_artifact_by_id(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        first = (await async_client.get_artifacts(fake_api.default_uuid)).items[0]
        assert await async_client.get_artifact(fake_api.default_uuid, first.id) == first

    async def test_async_artifact_index_reads_once(
        self,
        fake_api: FakeThreatZoneAPI,
        async_client: AsyncThreatZone,
        pages_of: Callable[[str], int],
    ) -> None:
        index = await async_client.artifact_index(fake_api.default_uuid)
        again = await async_client.artifact_index(fake_api.default_uuid)
        assert index is again
        assert fake_api.requests_for("get_artifacts") == pages_of(fake_api.default_uuid)
        await async_client.artifact_index(fake_api.default_uuid, refresh=True)
        assert fake_api.requests_for("get_artifacts") == 2 * pages_of(fake_api.default_uuid)

    def test_killchain_dump_file(self) -> None:
        dump = KillchainDumpFile.model_validate(
            {
                "fileName": "4712_wannaCry.exe_0x7548e000-0x7548f000.bin",
                "sha256": None,
                "sizeBytes": 4096,
                "timestamp": 1.5,
                "artifactId": "a1",
                "analysisStatus": "not_analyzed",
                "analysisReason": "AUTO_ANALYSIS_LIMIT",
            }
        )
        assert dump.file_name.startswith("4712_") and dump.size_bytes == 4096
        assert "path" not in KillchainDumpFile.model_fields
        assert not hasattr(threatzone, "KillchainMemoryDump")
        assert not issubclass(KillchainDroppedFile, KillchainDumpFile)
        assert "path" in KillchainDroppedFile.model_fields

    def test_fake_killchain_dumps_carry_file_name(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        killchain = sync_client.get_killchain(fake_api.default_uuid)
        [dump] = killchain.mem_dumps[0].regions[0].dumps
        assert isinstance(dump, KillchainDumpFile) and dump.file_name


class TestNetwork:
    def test_exfil_target_level_first_seen_at(self) -> None:
        row = NetworkExfilRequest.model_validate(
            exfil_payload(
                target="https://api.telegram.org/bot1/sendMessage",
                level="malicious",
                firstSeenAt="2026-12-01T10:00:00Z",
            )
        )
        assert row.target is not None and row.target.startswith("https://")
        assert row.level == "malicious"
        assert row.first_seen_at == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
        assert {"masked_target", "tier", "first_seen"}.isdisjoint(NetworkExfilRequest.model_fields)

    def test_threat_priority_and_severity(self) -> None:
        t = NetworkThreat.model_validate(threat_payload(priority=2, severity="medium"))
        assert (t.priority, t.severity) == (2, "medium")
        assert "severity_level" not in NetworkThreat.model_fields

    def test_dns_rcode_and_null_type(self) -> None:
        q = DnsQuery.model_validate(dns_payload(type=None, rcode="NXDOMAIN"))
        assert q.type is None and q.rcode == "NXDOMAIN"
        assert {"status", "status_text", "timeshift"}.isdisjoint(DnsQuery.model_fields)

    def test_protocol_is_lowercase_with_ip_version(self) -> None:
        c = Connection.model_validate(connection_payload(protocol="tcp", ipVersion=6))
        assert (c.protocol, c.ip_version) == ("tcp", 6)

    def test_rows_carry_a_process_object(self) -> None:
        q = DnsQuery.model_validate(
            dns_payload(
                process={
                    "pid": 4242,
                    "pidGen": 1,
                    "name": "evil.exe",
                    "image": "C:\\evil.exe",
                    "cwd": None,
                }
            )
        )
        assert q.process is not None and q.process.pid == 4242
        assert (q.process.pid_gen, q.process.name, q.process.cwd) == (1, "evil.exe", None)
        assert {"process_id", "process_image"}.isdisjoint(DnsQuery.model_fields)

    def test_process_ref_shape(self) -> None:
        assert set(ProcessRef.model_fields) == {"pid", "pid_gen", "name", "image", "cwd"}
        assert ProcessRef.model_fields["pid_gen"].alias == "pidGen"
        assert threatzone.ProcessRef is ProcessRef

    def test_exfil_rows_carry_a_process_object(self) -> None:
        row = NetworkExfilRequest.model_validate(exfil_payload(process={"pid": 7}))
        assert row.process is not None and row.process.pid == 7
        assert {"process_id", "process_image"}.isdisjoint(NetworkExfilRequest.model_fields)

    def test_timeshifts_carry_the_seconds_suffix(self) -> None:
        for model in (Connection, NetworkThreat, NetworkHttpPacket, NetworkHttpPacketResponse):
            assert "timeshift" not in model.model_fields
            assert model.model_fields["timeshift_seconds"].alias == "timeshiftSeconds"
        for model in (NetworkEndpoint, NetworkHostFlow):
            assert {"first_timeshift", "last_timeshift"}.isdisjoint(model.model_fields)
            assert model.model_fields["first_timeshift_ms"].alias == "firstTimeshiftMs"
            assert model.model_fields["last_timeshift_ms"].alias == "lastTimeshiftMs"
        assert "first_timeshift" not in NetworkHostAlert.model_fields
        assert NetworkHostAlert.model_fields["first_timeshift_ms"].alias == "firstTimeshiftMs"

    def test_threat_timeshift_can_be_null(self) -> None:
        t = NetworkThreat.model_validate(threat_payload(timeshiftSeconds=None))
        assert t.timeshift_seconds is None

    def test_removed_network_aliases(self) -> None:
        for name in ("NetworkThreatSeverityLevel", "DnsStatus"):
            assert not hasattr(threatzone.types, name)

    def test_process_network_item_protocol_and_ip_version(self) -> None:
        item = ProcessNetworkItem.model_validate(
            {"ip": "2001:db8::1", "port": 443, "protocol": "tcp", "ipVersion": 6}
        )
        assert (item.protocol, item.ip_version) == ("tcp", 6)

    def test_fake_threats_follow_the_priority_map(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        threats = sync_client.get_network_threats(fake_api.default_uuid).items
        assert threats
        labels = {1: "high", 2: "medium", 3: "low", 4: "info"}
        for threat in threats:
            assert threat.priority is not None and threat.severity == labels[threat.priority]
            assert threat.protocol == "tcp" and threat.app_proto in {"HTTP", "TLS", "DNS"}
            assert threat.ip_version == 4

    def test_fake_rows_use_the_new_names(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        [dns, *_] = sync_client.get_dns_queries(uuid).items
        assert dns.rcode == "NOERROR" and dns.timeshift_seconds is not None
        [tcp, *_] = sync_client.get_tcp_connections(uuid).items
        assert tcp.protocol == "tcp" and tcp.ip_version == 4
        endpoints = sync_client.get_network_endpoints(uuid).items
        assert all(p == p.upper() for e in endpoints for p in e.protocols)
        assert all(e.first_timeshift_ms is not None for e in endpoints)
        flows = sync_client.get_network_host_flows(uuid, endpoints[0].key).items
        assert flows and all(flow.protocol == flow.protocol.lower() for flow in flows)
        [process, *_] = sync_client.get_processes(uuid).items
        assert all(item.protocol == "tcp" for item in process.network.items)

    async def test_async_fake_exfil_rows_use_the_new_names(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        [row] = (await async_client.get_network_exfil_requests(fake_api.default_uuid)).items
        assert row.target is not None and row.level == "malicious"
        assert row.first_seen_at is not None


class TestUrlAnalysis:
    def test_removed_fields(self) -> None:
        assert {
            "job_id",
            "extracted_file",
            "verdict_provenance",
            "risk_level",
            "privacy_risk_level",
            "pages",
        }.isdisjoint(UrlAnalysisResponse.model_fields)
        assert {"schema_version", "scoring_version", "pass_", "job_id"}.isdisjoint(
            UrlScoreExplanation.model_fields
        )
        assert {"high_points", "heuristic_points", "exempt_points"}.isdisjoint(
            UrlScoreAggregation.model_fields
        )
        assert {"rule_id", "original_rule_score", "weighted_points", "suppressed_by"}.isdisjoint(
            UrlScoreIndicator.model_fields
        )
        assert {"overview", "threat_details"}.isdisjoint(UrlAnalysisThreatAnalysis.model_fields)
        assert "threat_status" not in UrlAnalysisIpInfo.model_fields
        assert {"job_id", "revision"}.isdisjoint(UrlAnalysisBrowserSnapshot.model_fields)
        assert "job_id" not in UrlScoreBrowserSnapshot.model_fields
        assert "job_id" not in UrlAnalysisBrowserSection.model_fields
        assert "manifest_hash" in UrlAnalysisBrowserSection.model_fields
        assert "revision" not in UrlAnalysisBrowserSection.model_fields
        assert "session_config" not in UrlAnalysisSession.model_fields

    def test_removed_types(self) -> None:
        for name in (
            "UrlAnalysisSessionConfig",
            "UrlAnalysisThreatStatus",
            "UrlAnalysisExtractedFile",
            "UrlAnalysisVerdictProvenance",
            "UrlScorePass",
            "DynamicSessionState",
        ):
            assert not hasattr(threatzone.types, name)
            assert not hasattr(threatzone, name)

    def test_score_fields_carry_the_score_suffix(self) -> None:
        aggregation = UrlScoreAggregation.model_fields
        assert aggregation["high_score"].alias == "highScore"
        assert aggregation["heuristic_score"].alias == "heuristicScore"
        assert aggregation["exempt_score"].alias == "exemptScore"
        credit = UrlScoreReputationCredit.model_validate(
            {"ruleId": "tranco", "eligible": True, "nominalScore": 10, "reason": "listed"}
        )
        assert credit.nominal_score == 10
        assert "nominal_points" not in UrlScoreReputationCredit.model_fields

    def test_bands_and_sitemap(self) -> None:
        r = UrlAnalysisResponse.model_validate(
            url_analysis_payload(
                riskBand="high", privacyRiskBand="critical", sitemapUrls=["https://example.org/a"]
            )
        )
        assert (r.risk_band, r.privacy_risk_band, r.sitemap_urls) == (
            "high",
            "critical",
            ["https://example.org/a"],
        )

    def test_band_value_sets(self) -> None:
        assert get_args(get_args(UrlAnalysisRiskBand)[0]) == ("minimal", "low", "medium", "high")
        assert get_args(get_args(UrlAnalysisPrivacyRiskBand)[0]) == (
            "low",
            "medium",
            "high",
            "critical",
        )

    def test_session_metafields_replace_session_config(self) -> None:
        s = UrlAnalysisSession.model_validate(
            session_payload(
                metafields={
                    "timeout": {"value": 120, "label": "2 minutes"},
                    "network_config": {"value": "tor", "label": "Tor", "source": "admin_default"},
                }
            )
        )
        assert s.metafields["timeout"].value == 120
        assert s.metafields["network_config"].source == "admin_default"
        assert "session_config" not in UrlAnalysisSession.model_fields

    def test_metafield_map_shape(self) -> None:
        assert MetafieldMap == dict[str, MetafieldEntry]
        assert set(MetafieldEntry.model_fields) == {"value", "label", "source"}
        entry = MetafieldEntry.model_validate({"value": True, "label": None})
        assert entry.value is True and entry.source is None
        report = UrlAnalysisResponse.model_validate(
            url_analysis_payload(metafields={"private": {"value": False, "label": "No"}})
        )
        assert report.metafields["private"].value is False

    def test_fractional_metafield_values_parse(self) -> None:
        fractional = {"speed": {"value": 1.5, "label": "1.5x"}}
        session = UrlAnalysisSession.model_validate(session_payload(metafields=fractional))
        report = UrlAnalysisResponse.model_validate(url_analysis_payload(metafields=fractional))
        assert session.metafields["speed"].value == 1.5
        assert report.metafields["speed"].value == 1.5
        assert MetafieldEntry.model_validate({"value": 120}).value == 120
        assert isinstance(MetafieldEntry.model_validate({"value": 120}).value, int)
        assert MetafieldEntry.model_validate({"value": True}).value is True

    def test_fake_keeps_a_fractional_metafield_value(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        target = "https://fractional.example.org"
        fake_api.register_url_analysis(url=target)
        created = sync_client.create_url_submission(target, metafields={"speed": 1.5})
        assert sync_client.get_url_analysis(created.uuid).metafields["speed"].value == 1.5
        assert sync_client.get_url_analysis_session(created.uuid).metafields["speed"].value == 1.5

    async def test_async_fake_keeps_a_fractional_metafield_value(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        target = "https://fractional.example.org"
        fake_api.register_url_analysis(url=target)
        created = await async_client.create_url_submission(target, metafields={"speed": 1.5})
        report = await async_client.get_url_analysis(created.uuid)
        session = await async_client.get_url_analysis_session(created.uuid)
        assert report.metafields["speed"].value == 1.5
        assert session.metafields["speed"].value == 1.5

    def test_metafield_source_is_an_open_alias(self) -> None:
        assert MetafieldEntry.model_fields["source"].annotation == (
            UrlAnalysisNetworkConfigSource | None
        )
        assert MetafieldEntry.model_validate({"source": "workspace"}).source == "workspace"

    def test_url_results_default_to_an_empty_list(self) -> None:
        assert UrlAnalysisThreatAnalysis.model_validate({}).url_results == []

    def test_null_metafields_read_as_an_empty_map(self) -> None:
        session = UrlAnalysisSession.model_validate(session_payload(metafields=None))
        report = UrlAnalysisResponse.model_validate(url_analysis_payload(metafields=None))
        assert session.metafields == {} and report.metafields == {}

    def test_ssl_dates_are_iso(self) -> None:
        cert = UrlAnalysisSslCertificate.model_validate(
            ssl_payload(validFrom="2026-01-01T00:00:00Z", validTo="2027-01-01T00:00:00Z")
        )
        assert cert.valid_to is not None and cert.valid_to.year == 2027
        assert cert.valid_from == datetime(2026, 1, 1, tzinfo=timezone.utc)
        for model in (UrlAnalysisSslCertificate, UrlAnalysisNavigationSslCertificate):
            assert {"renewed_at", "expires_at"}.isdisjoint(model.model_fields)
            assert model.model_fields["valid_from"].alias == "validFrom"
            assert model.model_fields["valid_to"].alias == "validTo"
        hop = UrlAnalysisNavigationSslCertificate.model_validate(
            {"subject": "s", "issuer": "i", "validTo": "2027-01-15T08:00:00.000Z"}
        )
        assert hop.valid_to == datetime(2027, 1, 15, 8, tzinfo=timezone.utc)

    def test_sources_are_ids_with_a_label(self) -> None:
        item = UrlAnalysisThreatOverviewItem.model_validate(
            {
                "source": "threatfox_domain",
                "sourceLabel": "ThreatFox (Domain)",
                "title": "t",
                "description": "d",
                "verdict": "benign",
            }
        )
        assert (item.source, item.source_label) == ("threatfox_domain", "ThreatFox (Domain)")
        detail = UrlAnalysisThreatDetailItem.model_validate({"source": "virustotal_ip"})
        assert detail.source_label is None

    def test_evidence_route_takes_revision(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        sync_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid,
            "domain-age",
            "whois",
            revision="0123456789abcdef0123456789abcdef",
            scored_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        )
        params = fake_api.last_request.url.params
        assert params["revision"] == "0123456789abcdef0123456789abcdef"
        assert params["scoredAt"] == "2026-12-01T10:00:00.000Z"
        assert "jobId" not in params

    def test_evidence_reads_the_snapshot_revision(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.url_uuid
        snapshot = sync_client.get_url_analysis_indicators(uuid).snapshot
        assert snapshot is not None and snapshot.revision is not None
        assert snapshot.scored_at is not None
        assert len(snapshot.revision) == 32
        evidence = sync_client.get_url_analysis_indicator_evidence(uuid, "domain-age", "whois")
        assert evidence.state == "available"
        params = fake_api.last_request.url.params
        scored_at = snapshot.scored_at.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        assert (params["revision"], params["scoredAt"]) == (snapshot.revision, scored_at)
        stale = sync_client.get_url_analysis_indicator_evidence(
            uuid, "domain-age", "whois", revision="f" * 32, scored_at=snapshot.scored_at
        )
        assert stale.state == "unavailable"

    def test_evidence_keyword_is_revision(self) -> None:
        for client in (ThreatZone, AsyncThreatZone):
            params = inspect.signature(client.get_url_analysis_indicator_evidence).parameters
            assert list(params)[1:6] == [
                "uuid",
                "indicator_id",
                "reference_id",
                "revision",
                "scored_at",
            ]
            assert "job_id" not in params

    async def test_async_evidence_route_takes_revision(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        evidence = await async_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid, "domain-age", "whois"
        )
        assert evidence.state == "available"
        assert "revision" in fake_api.last_request.url.params
        assert "jobId" not in fake_api.last_request.url.params

    def test_disposition_filter(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        assert get_args(UrlScoreIndicatorDispositionFilter) == get_args(
            get_args(UrlScoreIndicatorDisposition)[0]
        )
        uuid = fake_api.url_uuid
        result = sync_client.get_url_analysis_indicators(uuid, disposition="no_match")
        assert fake_api.last_request.url.params["disposition"] == "no_match"
        assert result.snapshot is not None and result.snapshot.indicators == []
        one = sync_client.get_url_analysis_indicators(uuid, disposition="contributing")
        assert fake_api.last_request.url.params["disposition"] == "contributing"
        assert one.snapshot is not None and one.snapshot.indicators
        assert {i.disposition for i in one.snapshot.indicators} == {"contributing"}

    async def test_async_disposition_filter(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        result = await async_client.get_url_analysis_indicators(
            fake_api.url_uuid, disposition="contributing"
        )
        assert fake_api.last_request.url.params["disposition"] == "contributing"
        assert result.snapshot is not None
        assert {i.disposition for i in result.snapshot.indicators} == {"contributing"}

    def test_session_state_and_config_source(self) -> None:
        assert {"capacity", "stopped"} <= set(get_args(get_args(SessionStateValue)[0]))
        assert "admin_default" in get_args(get_args(UrlAnalysisNetworkConfigSource)[0])
        assert UrlAnalysisSession.model_fields["state"].annotation == SessionStateValue
        assert DynamicSession.model_fields["state"].annotation == SessionStateValue

    def test_intel_detection_level(self) -> None:
        detection = UrlAnalysisIntelDetection.model_validate(
            {"source": "virustotal", "detectionType": "url", "level": "malicious"}
        )
        assert detection.level == "malicious"
        assert "severity" not in UrlAnalysisIntelDetection.model_fields

    def test_fake_report_uses_the_new_names(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        report = sync_client.get_url_analysis(fake_api.url_uuid)
        assert report.risk_band == "high" and report.privacy_risk_band == "medium"
        assert report.sitemap_urls
        assert report.ssl_certificate is not None and report.ssl_certificate.valid_to is not None
        assert [d.level for d in report.intel_detections] == ["malicious"]
        assert report.threat_analysis is not None
        [overview] = report.threat_analysis.url_results[0].overview
        assert (overview.source, overview.source_label) == ("fake_feed", "Fake Feed")


class TestReportRows:
    def test_report_row_metafields_and_region(self) -> None:
        row = ReportStatus.model_validate(
            report_row_payload(
                metafields={"timeout": {"value": 300, "label": "5 minutes"}},
                region={"key": "tr", "label": "Turkey", "countryCode": "TR"},
            )
        )
        assert row.metafields["timeout"].value == 300
        assert row.region is not None and row.region.country_code == "TR"
        assert {
            "metafield_values",
            "metafield_value_labels",
            "execution_duration_seconds",
        }.isdisjoint(ReportStatus.model_fields)

    def test_a_null_report_metafields_reads_as_an_empty_map(self) -> None:
        row = ReportStatus.model_validate(report_row_payload(metafields=None))
        assert row.metafields == {} and row.region is None

    def test_one_dump_collector_flag_name(self) -> None:
        assert RunNotes.model_fields["dump_collector_enabled"].alias == "dumpCollectorEnabled"
        assert Killchain.model_fields["dump_collector_enabled"].alias == "dumpCollectorEnabled"

    def test_static_and_cdr_have_no_metafields(self) -> None:
        assert "metafields" not in StaticScanResponse.model_fields
        assert "metafields" not in CdrResponse.model_fields

    def test_environment_formats_and_default_for(self) -> None:
        env = EnvironmentOption.model_validate(
            environment_payload(formats=["dynamic"], architecture="x64", defaultFor=["dynamic"])
        )
        assert env.formats == ["dynamic"] and env.architecture == "x64"
        assert env.default_for == ["dynamic"]

    def test_metafield_option_defaults_per_environment(self) -> None:
        option = MetafieldOption.model_validate(
            {
                "key": "timeout",
                "label": "Timeout",
                "description": "d",
                "type": "number",
                "default": 120,
                "active": True,
                "accessible": True,
                "defaults": {"w10_64": 120, "ub22": 90.5},
            }
        )
        assert option.defaults == {"w10_64": 120, "ub22": 90.5}

    def test_requested_analysis_seconds_reads_the_value(self) -> None:
        payload = submission_payload()
        payload["reports"] = [
            report_row_payload(
                type="dynamic", metafields={"timeout": {"value": 300, "label": "5 minutes"}}
            )
        ]
        assert requested_analysis_seconds(Submission.model_validate(payload)) == 300.0


class TestNoDeprecatedFields:
    @pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
    def test_no_field_is_deprecated(self, model: type[BaseModel]) -> None:
        assert [name for name, field in model.model_fields.items() if field.deprecated] == []

    @pytest.mark.parametrize("client_class", [ThreatZone, AsyncThreatZone])
    def test_behaviour_singular_parameters_are_gone(self, client_class: type) -> None:
        params = inspect.signature(client_class.get_behaviours).parameters
        assert {"type", "pid", "operation", "process_name"}.isdisjoint(params)

    def test_ai_report_has_no_job_id(self) -> None:
        assert "job_id" not in AiReport.model_fields
        assert "job_id" not in AiReportPending.model_fields

    def test_killchain_files_without_an_artifact_are_not_applicable(self) -> None:
        dump = KillchainDumpFile.model_validate(
            {"fileName": "a.bin", "artifactId": None, "analysisStatus": "not_applicable"}
        )
        dropped = KillchainDroppedFile.model_validate(
            {"path": "C:\\a.exe", "artifactId": None, "analysisStatus": "not_applicable"}
        )
        assert dump.analysis_status == "not_applicable"
        assert dropped.analysis_status == "not_applicable"


# Engine sizes keep the engine name; their unit differs per section (hex string or bytes).
_STATIC_SCAN_ENGINE_SIZE_KEYS: dict[str, list[str]] = {
    "StaticScanResource": ["size"],
    "StaticScanDebugInfo": ["size"],
    "StaticScanElfSection": ["size"],
}


def _is_datetime(annotation: object) -> bool:
    if annotation is datetime:
        return True
    if get_origin(annotation) in (Union, types.UnionType):
        return set(get_args(annotation)) == {datetime, type(None)}
    return False


class TestUnits:
    @pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
    def test_no_unitless_size_or_time(self, model: type[BaseModel]) -> None:
        bad = [
            f.alias or n
            for n, f in model.model_fields.items()
            if (f.alias or n)
            in {
                "size",
                "fileSize",
                "guestSize",
                "duration",
                "timeshift",
                "firstTimeshift",
                "lastTimeshift",
            }
            or re.search(r"[a-z]S$", f.alias or n)
        ]
        assert bad == _STATIC_SCAN_ENGINE_SIZE_KEYS.get(model.__name__, [])

    @pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
    def test_at_fields_are_datetimes(self, model: type[BaseModel]) -> None:
        bad = [
            n
            for n, f in model.model_fields.items()
            if (f.alias or n).endswith("At") and not _is_datetime(f.annotation)
        ]
        assert bad == []

    def test_size_fields_are_size_bytes(self) -> None:
        for model in (
            FileInfo,
            IoCFile,
            Artifact,
            UrlDownloadSubmission,
            StaticScanOneNoteEmbeddedFile,
            StaticScanFileInfo,
            EmlAnalysisAttachment,
            MediaFile,
            UrlAnalysisDownloadedFile,
            RunJavaOutput,
            KillchainDumpFile,
            KillchainDroppedFile,
            CdrSanitizedFileInfo,
            SubmissionListItem,
        ):
            field = model.model_fields["size_bytes"]
            assert field.alias == "sizeBytes", model.__name__
            assert field.annotation == int | None, model.__name__
        assert {"filesize", "size"}.isdisjoint(StaticScanOneNoteEmbeddedFile.model_fields)
        assert "filesize" not in StaticScanFileInfo.model_fields
        limit = FileLimits.model_fields["file_size_bytes"]
        assert (limit.alias, limit.annotation) == ("fileSizeBytes", int | None)
        assert {"file_size", "size_bytes"}.isdisjoint(FileLimits.model_fields)
        assert KillchainDroppedFile.model_fields["guest_size_bytes"].alias == "guestSizeBytes"

    def test_durations_are_seconds(self) -> None:
        assert ReportStatus.model_fields["duration_seconds"].alias == "durationSeconds"
        assert SubmissionOverview.model_fields["duration_seconds"].alias == "durationSeconds"
        scan = StaticScanResponse.model_fields["analysis_time_seconds"]
        assert (scan.alias, scan.annotation) == ("analysisTimeSeconds", float | None)
        cdr = CdrResponse.model_fields["elapsed_seconds"]
        assert (cdr.alias, cdr.annotation) == ("elapsedSeconds", float | None)
        assert "analysis_time" not in StaticScanResponse.model_fields
        assert "elapsed_time" not in CdrResponse.model_fields

    def test_plan_has_no_display_times(self) -> None:
        for model in (PlanInfo, ModuleInfo):
            assert {"start_time", "end_time"}.isdisjoint(model.model_fields)

    def test_fake_user_info_reads_file_size_bytes(self, sync_client: ThreatZone) -> None:
        limits = sync_client.get_user_info().plan.file_limits
        assert limits.file_size_bytes == 104857600

    def test_iso_times_parse(self, url_analysis_session_payload: dict[str, Any]) -> None:
        session = UrlAnalysisSession.model_validate(
            {
                **url_analysis_session_payload,
                "startedAt": "2026-11-12T09:30:00.000Z",
                "expiresAt": "2026-11-12T09:35:00.000Z",
            }
        )
        assert session.started_at == datetime(2026, 11, 12, 9, 30, tzinfo=timezone.utc)
        assert session.expires_at == datetime(2026, 11, 12, 9, 35, tzinfo=timezone.utc)

    def test_fake_static_scan_and_cdr_use_units(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        static = sync_client.create_static_submission(b"PE")
        scan = sync_client.get_static_scan_results(static.uuid)
        assert isinstance(scan.analysis_time_seconds, float)
        assert scan.file_info is not None and isinstance(scan.file_info.size_bytes, int)
        scenarios.seed_cdr_document(fake_api)
        cdr = sync_client.get_cdr_results(sync_client.create_cdr_submission(b"DOCX").uuid)
        assert cdr.elapsed_seconds == 43.0
        assert cdr.sanitized_file_info is not None
        info = cdr.sanitized_file_info
        assert (info.size_bytes, info.md5, info.sha1) == (1024, "0" * 32, "0" * 40)
        assert info.download_link is not None

    def test_signature_check_is_typed(self) -> None:
        row = SignatureCheckResult.model_validate(
            {
                "artifactId": "65f0aa000000000000000001",
                "data": {
                    "signed": True,
                    "verified": True,
                    "verifyDescription": "Signed",
                    "publisher": "Example Publisher",
                    "signedAt": "2024-01-15T10:30:00.000Z",
                    "verifiedAt": "2026-11-12T09:30:00.000Z",
                    "signers": [
                        {
                            "name": "Example Publisher",
                            "issuer": "Example CA",
                            "validFrom": "2023-01-01T00:00:00.000Z",
                            "validTo": "2026-01-01T00:00:00.000Z",
                            "serialNumber": "01",
                        }
                    ],
                    "counterSigners": [],
                    "tags": ["signed"],
                },
            }
        )
        assert row.artifact_id == "65f0aa000000000000000001"
        assert (row.data.signed, row.data.verified) == (True, True)
        assert row.data.signed_at == datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc)
        assert row.data.signers[0].serial_number == "01"
        assert isinstance(row.data.signers[0].valid_to, datetime)
        assert "artifact" not in SignatureCheckResult.model_fields

    def test_fake_signature_check_is_typed(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        static = sync_client.create_static_submission(b"PE")
        result = sync_client.get_signature_check_results(static.uuid)
        assert result.items
        assert result.items[0].data.signed is False
        assert result.items[0].data.verified is False

    def test_exit_status_and_code(self) -> None:
        summary = BehaviourSummary.model_validate(
            {
                "total": 0,
                "byType": [],
                "byOperation": [],
                "byProcess": [],
                "exits": [
                    {"pid": 1, "eventId": 2, "status": "failed", "exitCode": 3221225477},
                    {"pid": 3, "eventId": 4, "status": "signalled", "exitCode": None},
                ],
            }
        )
        assert [(e.pid, e.status, e.exit_code) for e in summary.exits] == [
            (1, "failed", 3221225477),
            (3, "signalled", None),
        ]
        assert get_args(get_args(BehaviourExitStatus)[0]) == (
            "succeeded",
            "failed",
            "signalled",
            "unknown",
        )

    def test_indicator_outcome_and_return_value(self, sample_indicator: dict[str, Any]) -> None:
        row = Indicator.model_validate(
            {**sample_indicator, "outcome": "returned", "returnValue": "0xc0183"}
        )
        assert (row.outcome, row.return_value) == ("returned", "0xc0183")
        assert Indicator.model_fields["return_value"].alias == "returnValue"
        assert "observed" in get_args(get_args(IndicatorOutcome)[0])
        assert Indicator.model_fields["outcome"].annotation == IndicatorOutcome | None

    def test_evidence_sends_scored_at_like_to_iso_string(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scored_at = datetime(2026, 11, 12, 12, 30, 0, 123456, tzinfo=timezone(timedelta(hours=3)))
        sync_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid, "domain-age", "whois", revision="0" * 32, scored_at=scored_at
        )
        assert fake_api.last_request.url.params["scoredAt"] == "2026-11-12T09:30:00.123Z"

    async def test_async_evidence_sends_scored_at_like_to_iso_string(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        scored_at = datetime(2026, 11, 12, 9, 30, tzinfo=timezone.utc)
        await async_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid, "domain-age", "whois", revision="0" * 32, scored_at=scored_at
        )
        assert fake_api.last_request.url.params["scoredAt"] == "2026-11-12T09:30:00.000Z"

    def test_evidence_round_trip_with_the_snapshot_time(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        snapshot = sync_client.get_url_analysis_indicators(fake_api.url_uuid).snapshot
        assert snapshot is not None and isinstance(snapshot.scored_at, datetime)
        evidence = sync_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid, "domain-age", "whois"
        )
        assert evidence.state == "available"

    def test_tls_server_hello_fields_can_be_null(self) -> None:
        tls = NetworkThreatTls.model_validate(
            {
                "version": "TLS 1.2",
                "sni": "example.org",
                "ja3Hash": "a" * 32,
                "ja3sHash": None,
                "ja3String": "771,4865",
                "ja3sString": None,
            }
        )
        assert (tls.ja3s_hash, tls.ja3s_string) == (None, None)


# Scan-type map keys are snake scan-type IDs (D-108), not DTO field names.
_SCAN_TYPE_KEYS: dict[type[BaseModel], set[str]] = {Metafields: {"url_analysis", "open_in_browser"}}


# The ELF header "file_type" is the ELF object type (EXEC, DYN), not a MIME file type.
_STATIC_SCAN_ENGINE_FILE_TYPE_KEYS: dict[str, list[str]] = {"StaticScanElfHeader": ["file_type"]}


def _detail_copies(row: dict[str, Any]) -> list[str]:
    """Detail keys that repeat the subject, the operation or the process image of the row.

    The API removes a detail only when it is such a copy. A detail with other text stays.
    """
    details, operation = row["details"], row["operation"].lower()
    copies = [
        key
        for key in ("api", "function", "Method")
        if isinstance(details.get(key), str)
        and (details[key] == row["subject"] or details[key].lower() == operation)
    ]
    if str(details.get("semanticOperation", "")).lower() == operation:
        copies.append("semanticOperation")
    if "processImage" in details and details["processImage"] == row["process"]["image"]:
        copies.append("processImage")
    return copies


class TestNames:
    @pytest.mark.parametrize(
        "model",
        [m for m in _all_models() if m.__name__ not in STATIC_SCAN_ENGINE_KEY_MODELS],
        ids=lambda m: m.__name__,
    )
    def test_wire_names_are_camel_case(self, model: type[BaseModel]) -> None:
        exempt = _SCAN_TYPE_KEYS.get(model, set())
        bad = [
            n
            for n, f in model.model_fields.items()
            if "_" in n.strip("_")
            and (f.alias is None or "_" in f.alias)
            and (f.alias or n) not in exempt
        ]
        assert bad == []

    def test_static_scan_engine_key_models_are_exported(self) -> None:
        assert set(threatzone.types.__all__) >= STATIC_SCAN_ENGINE_KEY_MODELS
        camel_case_models = {
            "StaticScanPe",
            "StaticScanPeHeaders",
            "StaticScanPeCharacteristics",
            "StaticScanElf",
            "StaticScanElfSymbols",
            "StaticScanOffice",
            "StaticScanPdf",
            "StaticScanPdfActions",
            "StaticScanApk",
            "StaticScanEmbeddedFile",
        }
        assert camel_case_models <= set(threatzone.types.__all__)
        assert camel_case_models.isdisjoint(STATIC_SCAN_ENGINE_KEY_MODELS)

    @pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
    def test_no_mimetype_spelling(self, model: type[BaseModel]) -> None:
        bad = [
            f.alias or n
            for n, f in model.model_fields.items()
            if (f.alias or n) in {"mimetype", "mime_type", "file_type"}
        ]
        assert bad == _STATIC_SCAN_ENGINE_FILE_TYPE_KEYS.get(model.__name__, [])

    def test_file_info_names(self) -> None:
        assert {"mime_type", "size_bytes"} <= set(FileInfo.model_fields)
        assert {"mimetype", "extension", "file_type"}.isdisjoint(FileInfo.model_fields)
        assert "filename" not in Submission.model_fields

    def test_file_info_reads_camel_case_keys(self) -> None:
        info = FileInfo.model_validate(
            {
                "name": "a.exe",
                "mimeType": "application/x-dosexec",
                "isMimetypeChecked": True,
                "source": {"type": "upload"},
            }
        )
        assert info.mime_type == "application/x-dosexec"

    def test_list_item_and_url_download_mime_type(self) -> None:
        assert SubmissionListItem.model_fields["mime_type"].alias == "mimeType"
        assert UrlDownloadSubmission.model_fields["mime_type"].alias == "mimeType"

    def test_static_scan_format(self) -> None:
        assert StaticScanResponse.model_fields["format"].alias in (None, "format")
        assert "report_format" not in StaticScanResponse.model_fields

    def test_static_scan_file_info_names(self) -> None:
        info = StaticScanFileInfo.model_validate({"mimeType": "text/plain", "fileType": "ASCII"})
        assert (info.mime_type, info.file_type) == ("text/plain", "ASCII")

    def test_mitre_has_no_techniques_copy(self) -> None:
        assert "techniques" not in MitreResponse.model_fields

    def test_killchain_process_names(self) -> None:
        assert {"name", "cwd"} <= set(KillchainProcess.model_fields)
        assert {"process_name", "work_dir"}.isdisjoint(KillchainProcess.model_fields)

    def test_process_method_is_open(self) -> None:
        assert set(get_args(get_args(ProcessMethod)[0])) == {"spawn", "fork", "exec", "adopted"}
        assert Process.model_fields["method"].annotation == ProcessMethod | None
        assert KillchainProcess.model_fields["method"].annotation == ProcessMethod | None

    def test_eml_keys_are_camel_case(self) -> None:
        eml = EmlAnalysis.model_validate(
            {
                "headers": {
                    "messageId": "<m@example.org>",
                    "subject": "s",
                    "date": "d",
                    "fromEmail": "a@example.org",
                    "toEmails": ["b@example.org"],
                    "ccEmails": [],
                    "bccEmails": [],
                },
                "otherHeaders": {"X-Mailer": "Outlook"},
                "attachments": [
                    {
                        "filename": "a.pdf",
                        "sizeBytes": 1,
                        "extension": "pdf",
                        "mimeType": "application/pdf",
                        "hash": {},
                    }
                ],
                "qrResults": [],
                "artifact": "art-1",
            }
        )
        assert eml.headers.message_id == "<m@example.org>"
        assert eml.other_headers == {"X-Mailer": "Outlook"}
        assert eml.attachments[0].mime_type == "application/pdf"

    def test_string_names(self) -> None:
        assert StringItem.model_fields["from_source"].alias == "fromSource"
        assert "display" not in StringObservable.model_fields
        assert "items_count" not in StringsPage.model_fields

    def test_metafield_scan_type_keys(self) -> None:
        assert Metafields.model_fields["open_in_browser"].alias is None
        assert Metafields.model_fields["url_analysis"].alias == "url_analysis"
        assert "url" not in Metafields.model_fields

    def test_fake_sends_new_names(self, fake_api: FakeThreatZoneAPI) -> None:
        uuid = fake_api.default_uuid
        with fake_api.as_httpx_client() as http:
            http.headers["Authorization"] = "Bearer test-key"

            def get(path: str) -> Any:
                return http.get(f"https://fake.threat.zone/public-api{path}").json()

            self._check_fake_payloads(uuid, get)

    def _check_fake_payloads(self, uuid: str, get: Callable[[str], Any]) -> None:
        detail = get(f"/submissions/{uuid}")
        assert "filename" not in detail
        assert "mimeType" in detail["file"]
        assert {"mimetype", "extension"}.isdisjoint(detail["file"])
        listed = get("/submissions")["items"][0]
        assert "mimeType" in listed and "mimetype" not in listed
        assert "techniques" not in get(f"/submissions/{uuid}/mitre")
        process = get(f"/submissions/{uuid}/killchain")["createdProcesses"][0]
        assert {"name", "cwd"} <= set(process) and process["method"] == "spawn"
        assert {"processName", "workDir"}.isdisjoint(process)
        assert all(p["method"] == "spawn" for p in get(f"/submissions/{uuid}/processes")["items"])
        metafields = get("/config/metafields")
        assert {"url_analysis", "open_in_browser"} <= set(metafields)
        assert "url" not in metafields

    def test_fake_static_scan_uses_format(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        scenarios.seed_static_only_submission(fake_api)
        static = sync_client.create_static_submission(b"PE")
        scan = sync_client.get_static_scan_results(static.uuid)
        assert scan.format == "exe"
        assert scan.file_info is not None
        assert (scan.file_info.mime_type, scan.file_info.file_type) == (
            "application/x-dosexec",
            "PE32",
        )
        with fake_api.as_httpx_client() as http:
            http.headers["Authorization"] = "Bearer test-key"
            base = f"https://fake.threat.zone/public-api/submissions/{static.uuid}/static-scan"
            raw = http.get(base).json()
            facts = http.get(f"{base}/string-facts").json()
            strings = http.get(f"{base}/strings/items").json()
        assert raw["format"] == "exe" and "reportFormat" not in raw
        assert {"mimeType", "fileType"} <= set(raw["fileInfo"])
        assert facts["observables"] and all("display" not in o for o in facts["observables"])
        assert strings["items"] and all("fromSource" in item for item in strings["items"])
        page = sync_client.get_static_scan_strings_page(static.uuid)
        assert page.items and page.items[0].from_source == "ascii"

    def test_client_parses_fake_new_names(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        submission = sync_client.get_submission(uuid)
        assert submission.file is not None and submission.file.mime_type
        killchain = sync_client.get_killchain(uuid)
        assert killchain.created_processes[0].name
        metafields = sync_client.get_metafields()
        assert isinstance(metafields, Metafields)
        assert metafields.url_analysis == [] and metafields.open_in_browser == []

    async def test_async_client_parses_fake_new_names(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        submission = await async_client.get_submission(uuid)
        assert submission.file is not None and submission.file.mime_type
        killchain = await async_client.get_killchain(uuid)
        assert killchain.created_processes[0].cwd == "C:\\Users\\test"
        metafields = await async_client.get_metafields()
        assert isinstance(metafields, Metafields)
        assert metafields.url_analysis == []

    def test_behaviour_details_have_no_copies(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        copies = {"api", "function", "Method", "semanticOperation", "args", "processImage"}
        recorded = Path(__file__).parent / "fixtures" / "recorded"
        rows = [
            row
            for path in sorted(recorded.glob("*/behaviours_limit_5.json"))
            for row in json.loads(path.read_text())["items"]
        ]
        events = sync_client.get_behaviours(fake_api.default_uuid).items
        assert rows and events
        assert [copy for row in rows for copy in _detail_copies(row)] == []
        assert all(copies.isdisjoint(event.details) for event in events)


_LIST_FILTER_KEYWORDS: dict[str, Any] = {
    "scope": "workspace",
    "report_type": "dynamic",
    "report_status": "completed",
    "environment": "w10_x64",
    "ai_report_status": "completed",
    "search": "invoice",
    "min_score": 10,
    "max_score": 90,
}

_LIST_FILTER_WIRE: dict[str, str] = {
    "scope": "workspace",
    "reportType": "dynamic",
    "reportStatus": "completed",
    "environment": "w10_x64",
    "aiReportStatus": "completed",
    "search": "invoice",
    "minScore": "10",
    "maxScore": "90",
}

_HUMAN_SIMULATION = {
    "on": True,
    "identity": {
        "name": "Jane Doe",
        "email": "jane@example.org",
        "password": "Pa55word!",
        "culture": "en-US",
    },
    "extensionSeconds": 60,
    "loginDetection": "https+local",
    "pointerMoves": 42,
    "actions": [{"code": "typed_identity", "text": "Typed the identity.", "atSeconds": 12.5}],
}


def _without(payload: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key not in keys}


class TestAdditive:
    def test_run_human_simulation(self) -> None:
        run = RunNotes.model_validate(run_notes_payload(humanSimulation=_HUMAN_SIMULATION))
        assert run.human_simulation is not None
        simulation = run.human_simulation
        assert simulation.on is True
        assert simulation.identity is not None
        assert simulation.identity.password == "Pa55word!"
        assert simulation.identity.culture == "en-US"
        assert (simulation.extension_seconds, simulation.login_detection) == (60, "https+local")
        assert simulation.pointer_moves == 42
        assert simulation.actions[0].code == "typed_identity"
        assert simulation.actions[0].at_seconds == 12.5
        absent = RunNotes.model_validate(_without(run_notes_payload(), "humanSimulation"))
        assert absent.human_simulation is None
        off = RunNotes.model_validate(
            run_notes_payload(humanSimulation={"on": False, "identity": None})
        )
        assert off.human_simulation is not None
        assert (off.human_simulation.on, off.human_simulation.identity) == (False, None)
        assert off.human_simulation.actions == []
        assert "enabled" not in HumanSimulation.model_fields

    def test_run_note_at_and_until_seconds(self) -> None:
        note = RunNote.model_validate(
            {"code": "x", "text": "t", "atSeconds": 1.5, "untilSeconds": 4.0}
        )
        assert (note.at_seconds, note.until_seconds) == (1.5, 4.0)
        bare = RunNote.model_validate({"text": "t"})
        assert (bare.at_seconds, bare.until_seconds) == (None, None)

    def test_http_request_answered(self) -> None:
        row = {"id": "h", "host": "a.example", "ip": "192.0.2.1", "port": 80}
        assert HttpRequest.model_validate({**row, "answered": False}).answered is False
        assert HttpRequest.model_validate(row).answered is None

    def test_unanswered_http_request_with_null_address(self) -> None:
        row = HttpRequest.model_validate(
            {"id": "h", "host": None, "ip": None, "port": None, "answered": False}
        )
        assert (row.host, row.ip, row.port, row.answered) == (None, None, None, False)
        assert HttpRequest.model_validate({"id": "h"}).host is None

    def test_network_summary_typed_credential_count(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        summary = sync_client.get_network_summary(fake_api.default_uuid)
        rows = sync_client.get_typed_credentials(fake_api.default_uuid)
        assert summary.typed_credential_count == rows.total > 0
        bare = summary.model_dump(by_alias=True)
        bare.pop("typedCredentialCount")
        assert NetworkSummary.model_validate(bare).typed_credential_count is None

    def test_downloaded_file_new_fields(self) -> None:
        row = url_analysis_payload()["downloadedFiles"][0]
        new = {
            "childSubmissionUuid": "child-1",
            "frameUrl": "https://example.org/frame",
            "suggestedFilename": "invoice.html",
            "capturedBy": "browser",
        }
        parsed = UrlAnalysisDownloadedFile.model_validate({**row, **new})
        assert (
            parsed.child_submission_uuid,
            parsed.frame_url,
            parsed.suggested_filename,
            parsed.captured_by,
        ) == ("child-1", "https://example.org/frame", "invoice.html", "browser")
        bare = UrlAnalysisDownloadedFile.model_validate(_without(row, *new))
        assert (
            bare.child_submission_uuid,
            bare.frame_url,
            bare.suggested_filename,
            bare.captured_by,
        ) == (None, None, None, None)

    def test_session_navigations_and_analyst_actions(self) -> None:
        session = UrlAnalysisSession.model_validate(
            session_payload(
                navigations=[
                    {"url": "https://example.org/", "committedAt": "2025-12-07T09:33:20.000Z"}
                ],
                analystActions=[{"kind": "pointer", "occurredAt": "2025-12-07T09:33:20.000Z"}],
            )
        )
        expected = datetime(2025, 12, 7, 9, 33, 20, tzinfo=timezone.utc)
        assert session.navigations[0].url == "https://example.org/"
        assert session.navigations[0].committed_at == expected
        assert session.analyst_actions[0].occurred_at == expected
        assert session.analyst_actions[0].kind == "pointer"
        bare = UrlAnalysisSession.model_validate(
            _without(session_payload(), "navigations", "analystActions")
        )
        assert (bare.navigations, bare.analyst_actions) == ([], [])
        assert UrlAnalysisNavigation.model_validate({}).url is None
        assert UrlAnalysisAnalystAction.model_validate({}).kind is None

    def test_media_file_url_and_ordinal(self) -> None:
        row = {"id": "m", "name": "page.png"}
        media = MediaFile.model_validate({**row, "url": "https://example.org/", "ordinal": 2})
        assert (media.url, media.ordinal) == ("https://example.org/", 2)
        bare = MediaFile.model_validate(row)
        assert (bare.url, bare.ordinal) == (None, None)

    def test_dynamic_session_remaining_seconds_and_extensions(self) -> None:
        session = DynamicSession.model_validate(
            {
                "state": "running",
                "vncAvailable": True,
                "remainingSeconds": 300,
                "extensionsUsed": 1,
                "extensionsMax": 3,
            }
        )
        assert (session.remaining_seconds, session.extensions_used, session.extensions_max) == (
            300,
            1,
            3,
        )
        bare = DynamicSession.model_validate({"state": "unavailable", "vncAvailable": False})
        assert (bare.remaining_seconds, bare.extensions_used, bare.extensions_max) == (
            None,
            None,
            None,
        )

    def test_fake_dynamic_session_remaining_seconds(self) -> None:
        fake = FakeThreatZoneAPI()
        sha = scenarios.seed_malicious_pe(fake)
        state = fake._activate_pending_seed(sha)
        state.report_status_overrides["dynamic"] = "in_progress"
        session = _responses.build_dynamic_session(state, can_open_live_view=True)
        assert session.remaining_seconds is not None and session.remaining_seconds >= 0
        assert (session.extensions_used, session.extensions_max) == (0, 3)

    def test_eml_new_fields(self) -> None:
        payload: dict[str, Any] = {
            "headers": {
                "messageId": "<m@example.org>",
                "subject": "s",
                "date": "d",
                "fromEmail": "a@example.org",
                "toEmails": [],
                "ccEmails": [],
                "bccEmails": [],
            },
            "otherHeaders": {},
            "attachments": [
                {
                    "filename": "a.pdf",
                    "sizeBytes": 1,
                    "extension": "pdf",
                    "mimeType": "application/pdf",
                    "hash": {},
                    "artifactId": "art-1",
                }
            ],
            "qrResults": [],
            "artifact": "art-0",
            "authentication": {
                "spf": {"result": "pass", "detail": "ok", "smtpMailfrom": "example.org"},
                "dkim": {"result": "fail", "detail": "bad", "signatureExpired": True},
                "dmarc": {"result": "none", "detail": "", "spfAligned": False},
            },
            "links": [{"url": "https://example.org/login", "text": "Log in"}],
            "senderDomain": "example.org",
        }
        eml = EmlAnalysis.model_validate(payload)
        assert eml.attachments[0].artifact_id == "art-1"
        assert eml.authentication is not None
        assert eml.authentication.spf is not None
        assert eml.authentication.spf.smtp_mailfrom == "example.org"
        assert eml.authentication.dkim is not None
        assert eml.authentication.dkim.signature_expired is True
        assert eml.authentication.dmarc is not None
        assert eml.authentication.dmarc.spf_aligned is False
        assert eml.links[0].url == "https://example.org/login"
        assert eml.sender_domain == "example.org"
        bare_attachment = _without(payload["attachments"][0], "artifactId")
        bare = EmlAnalysis.model_validate(
            {
                **_without(payload, "authentication", "links", "senderDomain"),
                "attachments": [bare_attachment],
            }
        )
        assert bare.attachments[0].artifact_id is None
        assert (bare.authentication, bare.links, bare.sender_domain) == (None, [], None)

    def test_string_observable_artifact_id_and_offset(self) -> None:
        row = {
            "kind": "url",
            "value": "https://example.org",
            "count": 1,
            "source": "https://example.org",
            "secret": False,
        }
        observable = StringObservable.model_validate({**row, "artifactId": "art-1", "offset": 64})
        assert (observable.artifact_id, observable.offset) == ("art-1", 64)
        bare = StringObservable.model_validate(row)
        assert (bare.artifact_id, bare.offset) == (None, None)

    def test_mitre_tactic_names(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        item = sync_client.get_mitre_techniques(fake_api.default_uuid).items[0]
        assert item.tactic_names and item.tactic_names[0]
        bare = item.model_dump(by_alias=True)
        bare.pop("tacticNames")
        assert MitreTechniqueUsage.model_validate(bare).tactic_names == []

    def test_new_models_have_optional_fields(self) -> None:
        for model in (
            SubmissionMetrics,
            TypedCredential,
            SimilarUrlAnalysis,
            HumanSimulation,
            HumanSimulationIdentity,
            HumanSimulationAction,
            UrlAnalysisNavigation,
            UrlAnalysisAnalystAction,
        ):
            model.model_validate({})

    def test_list_submissions_sends_the_new_filters(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        recorder.client.list_submissions(**_LIST_FILTER_KEYWORDS)
        params = recorder.last.url.params
        assert {key: params[key] for key in _LIST_FILTER_WIRE} == _LIST_FILTER_WIRE

    def test_iter_submissions_sends_the_new_filters(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        list(recorder.client.iter_submissions(**_LIST_FILTER_KEYWORDS))
        params = recorder.last.url.params
        assert {key: params[key] for key in _LIST_FILTER_WIRE} == _LIST_FILTER_WIRE

    async def test_async_list_submissions_sends_the_new_filters(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        await async_recorder.client.list_submissions(**_LIST_FILTER_KEYWORDS)
        params = async_recorder.last.url.params
        assert {key: params[key] for key in _LIST_FILTER_WIRE} == _LIST_FILTER_WIRE

    async def test_async_iter_submissions_sends_the_new_filters(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        [row async for row in async_recorder.client.iter_submissions(**_LIST_FILTER_KEYWORDS)]
        params = async_recorder.last.url.params
        assert {key: params[key] for key in _LIST_FILTER_WIRE} == _LIST_FILTER_WIRE
        assert "q" not in params

    def test_list_submissions_sends_no_q(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.client.list_submissions(search="invoice")
        assert "q" not in recorder.last.url.params
        assert recorder.last.url.params["search"] == "invoice"

    def test_list_filter_types_are_closed(self) -> None:
        hints = inspect.signature(ThreatZone.list_submissions).parameters
        assert get_args(SubmissionScopeFilter) == ("workspace", "public", "all")
        assert get_args(ReportTypeFilter) == ("dynamic", "static", "cdr", "url_analysis")
        assert "completed" in get_args(ReportStatusFilter)
        assert "skipped_quota" not in get_args(AiReportStatusFilter)
        assert hints["scope"].annotation == "SubmissionScopeFilter | None"
        assert hints["report_type"].annotation == "ReportTypeFilter | None"
        assert hints["report_status"].annotation == "ReportStatusFilter | None"
        assert hints["ai_report_status"].annotation == "AiReportStatusFilter | None"
        assert hints["environment"].annotation == "str | None"
        assert get_args(ReportStatusFilter) == (
            "error",
            "not_started",
            "accepted",
            "in_progress",
            "clean_up",
            "completed",
        )
        assert get_args(AiReportStatusFilter) == ("in_progress", "completed", "failed", "stale")

    @pytest.mark.parametrize("client_class", [ThreatZone, AsyncThreatZone])
    def test_metrics_keywords_are_the_list_filters(self, client_class: type) -> None:
        listed = inspect.signature(client_class.list_submissions).parameters
        metrics = inspect.signature(client_class.get_submission_metrics).parameters
        expected = {
            name: param.annotation
            for name, param in listed.items()
            if name not in {"self", "page", "page_size", "sort", "order"}
        }
        assert {n: p.annotation for n, p in metrics.items() if n != "self"} == expected
        assert all(
            p.kind is inspect.Parameter.KEYWORD_ONLY for n, p in metrics.items() if n != "self"
        )

    def test_get_submission_metrics(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        assert fake_api.default_uuid
        assert fake_api.url_uuid
        metrics = sync_client.get_submission_metrics(type="file")
        assert isinstance(metrics, SubmissionMetrics)
        assert metrics.total == sync_client.list_submissions(type="file").total > 0
        assert sum(metrics.levels.values()) == metrics.total
        assert fake_api.requests_for("get_submission_metrics") == 1
        assert fake_api.last_request.url.params["type"] == "file"

    async def test_async_get_submission_metrics(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        assert fake_api.default_uuid
        metrics = await async_client.get_submission_metrics()
        assert metrics.total == (await async_client.list_submissions()).total > 0
        assert fake_api.requests_for("get_submission_metrics") == 1

    def test_get_submission_metrics_sends_the_filters(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        recorder.client.get_submission_metrics(**_LIST_FILTER_KEYWORDS)
        assert recorder.last.url.path.endswith("/submissions/metrics")
        params = recorder.last.url.params
        assert {key: params[key] for key in _LIST_FILTER_WIRE} == _LIST_FILTER_WIRE
        assert {"page", "pageSize", "sort", "order"}.isdisjoint(params)

    def test_get_typed_credentials(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_typed_credentials(fake_api.default_uuid)
        assert isinstance(page, ListEnvelope) and page.items
        row = page.items[0]
        assert isinstance(row, TypedCredential)
        assert row.page_origin and row.sent_to and row.channel
        assert row.fields and row.level == "malicious"
        assert isinstance(row.first_seen_at, datetime)
        assert {"tier", "first_seen"}.isdisjoint(TypedCredential.model_fields)
        assert list(sync_client.iter_typed_credentials(fake_api.default_uuid)) == page.items

    async def test_async_get_typed_credentials(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        page = await async_client.get_typed_credentials(fake_api.default_uuid)
        assert page.items and isinstance(page.items[0], TypedCredential)
        rows = [row async for row in async_client.iter_typed_credentials(fake_api.default_uuid)]
        assert rows == page.items

    def test_get_typed_credentials_sends_pageSize_and_skip(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        recorder.client.get_typed_credentials(recorder.uuid, page_size=10, skip=20)
        params = recorder.last.url.params
        assert recorder.last.url.path.endswith("/network/typed-credentials")
        assert (params["pageSize"], params["skip"]) == ("10", "20")
        assert "limit" not in params

    def test_iter_typed_credentials_follows_next(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        rows = list(sync_client.iter_typed_credentials(fake_api.default_uuid, page_size=1))
        assert fake_api.requests_for("get_typed_credentials") == len(rows) == 2
        assert rows == sync_client.get_typed_credentials(fake_api.default_uuid).items

    def test_get_similar_url_analyses(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_similar_url_analyses(fake_api.url_uuid)
        assert isinstance(page, ListEnvelope) and page.items
        row = page.items[0]
        assert isinstance(row, SimilarUrlAnalysis)
        assert row.submission_uuid and row.host and row.matched_dimensions
        assert isinstance(row.scored_at, datetime)
        assert row.level == "malicious"
        assert "verdict" not in SimilarUrlAnalysis.model_fields
        assert "pageSize" not in fake_api.last_request.url.params

    async def test_async_get_similar_url_analyses(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        page = await async_client.get_similar_url_analyses(fake_api.url_uuid, page_size=1)
        assert len(page.items) == 1 and page.page_size == 1
        assert isinstance(page.items[0], SimilarUrlAnalysis)

    def test_get_similar_url_analyses_sends_pageSize(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        recorder.client.get_similar_url_analyses(recorder.url_uuid, page_size=5)
        params = recorder.last.url.params
        assert recorder.last.url.path.endswith("/url-analysis/similar")
        assert params["pageSize"] == "5"
        assert "limit" not in params

    def test_download_archive(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        with sync_client.download_archive(
            fake_api.default_uuid, parts=["raw-report", "raw-eve"]
        ) as archive:
            body = archive.read()
            assert archive.content_type == "application/zip"
        assert body.startswith(b"PK")
        assert b"report_v2.json" in body and b"eve.json" in body
        assert fake_api.last_request.url.params["parts"] == "raw-report,raw-eve"

    async def test_async_download_archive(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        async with await async_client.download_archive(
            fake_api.default_uuid, parts=["raw-network"]
        ) as archive:
            body = await archive.read()
        assert body.startswith(b"PK") and b"network_data.json" in body
        assert fake_api.last_request.url.params["parts"] == "raw-network"

    def test_download_archive_rejects_no_parts(self, sync_client: ThreatZone) -> None:
        with pytest.raises(ValueError):
            sync_client.download_archive("u1", parts=[])

    def test_archive_part_values(self) -> None:
        assert get_args(ArchivePart) == ("raw-report", "raw-eve", "raw-network")

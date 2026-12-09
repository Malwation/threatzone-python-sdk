"""Contract tests for SDK 1.5.0. One class per task."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from datetime import datetime, timezone
from typing import get_args

import pytest
from pydantic import ValidationError

import threatzone
import threatzone.types
from tests.conftest import (
    artifact_payload,
    connection_payload,
    dns_payload,
    dynamic_verdict_payload,
    exfil_payload,
    ioc_payload,
    reason_payload,
    run_notes_payload,
    summary_payload,
    threat_payload,
    verdict_payload,
)
from threatzone import AsyncThreatZone, NotFoundError, ThreatZone
from threatzone._constants import DEFAULT_WAIT_TIMEOUT, WAIT_PADDING_SECONDS
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import (
    Artifact,
    ArtifactAnalysisStatusFilter,
    ArtifactType,
    ArtifactTypeFilter,
    ConfigC2,
    Connection,
    DnsQuery,
    DynamicVerdictBrief,
    ExtractedConfig,
    Indicator,
    IndicatorRelated,
    IoC,
    IoCsResponse,
    KillchainDroppedFile,
    KillchainDumpFile,
    NetworkEndpoint,
    NetworkExfilRequest,
    NetworkHostAlert,
    NetworkHostFlow,
    NetworkHttpPacket,
    NetworkHttpPacketResponse,
    NetworkThreat,
    OverviewSummary,
    ProcessNetworkItem,
    ProcessRef,
    RunAnalysisCutShort,
    RunNotes,
    ScoreBreakdown,
    ScoreContributor,
    Submission,
    SubmissionListItem,
    Tag,
    Verdict,
    VerdictNarrative,
    YaraRule,
)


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
                "c2s": [
                    {"raw": "evil.example:443", "host": "evil.example", "port": 443, "url": None}
                ],
                "artifacts": ["a1", "a2"],
            }
        )
        assert c.family is None and c.config_hash == "h1" and c.c2s[0].port == 443

    def test_fake_config_carries_hash_and_parsed_c2s(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        [config] = sync_client.get_extracted_configs(fake_api.default_uuid).items
        assert config.config_hash
        assert isinstance(config.c2s[0], ConfigC2) and config.c2s[0].raw

    def test_artifact_type_values(self) -> None:
        values = set(get_args(get_args(ArtifactType)[0]))
        assert "page_source" in values and {"dropped_file", "screenshot"}.isdisjoint(values)
        assert "process_attribution" not in Artifact.model_fields

    def test_artifact_filters_are_closed(self) -> None:
        assert str not in get_args(ArtifactTypeFilter)
        assert str not in get_args(ArtifactAnalysisStatusFilter)
        assert "page_source" in get_args(ArtifactTypeFilter)

    def test_artifact_new_fields(self) -> None:
        artifact = Artifact.model_validate(
            {
                **artifact_payload(),
                "type": "memory_dump",
                "analysisReason": "AUTO_ANALYSIS_LIMIT",
                "dumpOrigins": [
                    {
                        "pid": 1912,
                        "processName": "wannaCry.exe",
                        "offsetStart": "0x7548e000",
                        "offsetEnd": "0x7548f000",
                        "timestamp": 1700000002.0,
                    }
                ],
                "protection": "PAGE_EXECUTE_READWRITE",
                "regionDetail": "private",
                "trigger": "periodic",
                "reason": "rwx_region",
                "pidGen": 1,
            }
        )
        origin = artifact.dump_origins[0]
        assert (origin.pid, origin.process_name, origin.offset_start) == (
            1912,
            "wannaCry.exe",
            "0x7548e000",
        )
        assert artifact.protection == "PAGE_EXECUTE_READWRITE"
        assert (artifact.region_detail, artifact.trigger, artifact.reason, artifact.pid_gen) == (
            "private",
            "periodic",
            "rwx_region",
            1,
        )
        plain = Artifact.model_validate(artifact_payload())
        assert plain.dump_origins == [] and plain.protection is None and plain.pid_gen is None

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
                "fileSize": 4096,
                "timestamp": 1.5,
                "artifactId": "a1",
                "analysisStatus": "not_analyzed",
                "analysisReason": "AUTO_ANALYSIS_LIMIT",
            }
        )
        assert dump.file_name.startswith("4712_") and dump.file_size == 4096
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
            assert threat.protocol == "tcp" and threat.app_proto in {"http", "tls", "dns"}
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
        assert all(p == p.lower() for e in endpoints for p in e.protocols)
        assert all(e.first_timeshift_ms is not None for e in endpoints)
        flows = sync_client.get_network_host_flows(uuid, endpoints[0].key).flows
        assert flows and all(flow.protocol == flow.protocol.lower() for flow in flows)
        [process, *_] = sync_client.get_processes(uuid).items
        assert all(item.protocol == "tcp" for item in process.network.items)

    async def test_async_fake_exfil_rows_use_the_new_names(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        [row] = (await async_client.get_network_exfil_requests(fake_api.default_uuid)).items
        assert row.target is not None and row.level == "malicious"
        assert row.first_seen_at is not None

"""Contract tests for SDK 1.5.0. One class per task."""

from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

import threatzone
import threatzone.types
from tests.conftest import (
    dynamic_verdict_payload,
    ioc_payload,
    reason_payload,
    run_notes_payload,
    summary_payload,
    verdict_payload,
)
from threatzone import AsyncThreatZone, ThreatZone
from threatzone._constants import DEFAULT_WAIT_TIMEOUT, WAIT_PADDING_SECONDS
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import (
    DynamicVerdictBrief,
    Indicator,
    IndicatorRelated,
    IoC,
    IoCsResponse,
    OverviewSummary,
    RunAnalysisCutShort,
    RunNotes,
    ScoreBreakdown,
    ScoreContributor,
    Submission,
    SubmissionListItem,
    Tag,
    Verdict,
    VerdictNarrative,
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

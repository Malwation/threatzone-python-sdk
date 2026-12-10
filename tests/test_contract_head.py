"""The SDK reads the response shapes of the final API contract head."""

from __future__ import annotations

from typing import Any

import pytest

from threatzone import AsyncThreatZone, BadRequestError, ReportUnavailableError, ThreatZone
from threatzone._exceptions import raise_for_status
from threatzone.testing import FakeThreatZoneAPI, _responses, scenarios
from threatzone.types import (
    AiReport,
    BehaviourExit,
    OverviewSummary,
    ProcessRef,
    SubmissionListItem,
    VerdictStoryStep,
)

from .test_exceptions import _envelope


class TestListRowCompletionSignal:
    def test_list_row_reads_finalized_and_finalized_at(self) -> None:
        fields = SubmissionListItem.model_fields
        assert fields["finalized"].default is False
        assert fields["finalized_at"].alias == "finalizedAt"

    def test_fake_list_and_search_rows_send_the_completion_signal(
        self, fake_api: FakeThreatZoneAPI
    ) -> None:
        assert fake_api.default_uuid
        client = fake_api.as_httpx_client()
        client.headers["Authorization"] = "Bearer test-key"
        row = client.get("/submissions").json()["items"][0]
        found = client.get(f"/submissions/search/sha256/{row['sha256']}").json()["items"][0]

        for item in (row, found):
            assert item["finalized"] is True
            assert item["finalizedAt"] is not None

    def test_fake_list_row_is_not_finalized_while_the_score_can_change(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.finalizing_uuid
        row = next(item for item in sync_client.list_submissions().items if item.uuid == uuid)

        assert (row.finalized, row.finalized_at) == (False, None)


class TestSummaryCompletionSignal:
    def test_summary_reads_finalized_and_finalized_at(self) -> None:
        fields = OverviewSummary.model_fields
        assert fields["finalized"].default is False
        assert fields["finalized_at"].alias == "finalizedAt"
        assert fields["finalized_at"].default is None

    def test_fake_summary_matches_the_detail(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        detail = sync_client.get_submission(uuid)
        summary = sync_client.get_overview_summary(uuid)

        assert (summary.finalized, summary.finalized_at) == (detail.finalized, detail.finalized_at)
        assert summary.score == detail.score
        assert summary.score is not None

    async def test_async_fake_summary_matches_the_detail(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        detail = await async_client.get_submission(uuid)
        summary = await async_client.get_overview_summary(uuid)

        assert (summary.finalized, summary.finalized_at, summary.score) == (
            detail.finalized,
            detail.finalized_at,
            detail.score,
        )


class TestVerdictStoryProcess:
    def test_story_step_process_is_the_process_reference(self) -> None:
        assert VerdictStoryStep.model_fields["process"].annotation is ProcessRef

    def test_story_process_type_is_not_exported(self) -> None:
        import threatzone
        import threatzone.types

        assert not hasattr(threatzone.types, "VerdictStoryProcess")
        assert "VerdictStoryProcess" not in threatzone.types.__all__
        assert "VerdictStoryProcess" not in threatzone.__all__

    def test_fake_story_step_sends_the_image_name_in_name(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        verdict = sync_client.get_verdict(fake_api.default_uuid)

        assert verdict.story is not None
        process = verdict.story.steps[0].process
        assert (process.pid, process.name) == (1508, "malware.exe")
        assert (process.pid_gen, process.image, process.cwd) == (None, None, None)


class TestBehaviourExitPid:
    def test_exit_reads_pid(self) -> None:
        exit_row = BehaviourExit.model_validate(
            {"pid": 1508, "eventId": 2048, "status": "failed", "exitCode": 255}
        )

        assert (exit_row.pid, exit_row.event_id, exit_row.exit_code) == (1508, 2048, 255)
        assert "process_id" not in BehaviourExit.model_fields


class TestAiReportLevel:
    @pytest.fixture
    def benign_state(self) -> Any:
        fake = FakeThreatZoneAPI()
        state = fake._activate_pending_seed(scenarios.seed_benign_document(fake))
        state.settle()
        return state

    def test_fake_ai_benign_verdict_is_informative(self, benign_state: Any) -> None:
        report = _responses.build_ai_report(benign_state)

        assert isinstance(report, AiReport)
        assert report.level == "informative"
        assert report.report is not None
        assert report.report.summary.level == "informative"

    def test_fake_ai_engine_verdict_keeps_the_submission_level(self, benign_state: Any) -> None:
        report = _responses.build_ai_report(benign_state)

        assert isinstance(report, AiReport) and report.report is not None
        assert report.report.summary.engine_verdict == "benign"


class TestUploadFormErrors:
    @pytest.mark.parametrize("field", ["metafields", "configurations", "file"])
    def test_invalid_form_part_is_a_bad_request_with_the_part(self, field: str) -> None:
        with pytest.raises(BadRequestError) as info:
            raise_for_status(_envelope(400, "INVALID_REQUEST_BODY", {"field": field}))

        assert (info.value.code, info.value.field) == ("INVALID_REQUEST_BODY", field)


class TestMediaWithoutTheReport:
    @pytest.fixture
    def static_only_uuid(self, fake_api: FakeThreatZoneAPI) -> str:
        state = fake_api._activate_pending_seed(scenarios.seed_benign_document(fake_api))
        state.settle()
        return state.uuid

    def test_no_media_report_is_dynamic_report_unavailable(
        self, sync_client: ThreatZone, static_only_uuid: str
    ) -> None:
        with pytest.raises(ReportUnavailableError) as info:
            sync_client.list_media_files(static_only_uuid)

        assert (info.value.status_code, info.value.code) == (409, "DYNAMIC_REPORT_UNAVAILABLE")
        assert info.value.required_report == "dynamic"

    def test_requested_source_without_its_report_is_its_report_unavailable(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        with pytest.raises(ReportUnavailableError) as info:
            sync_client.list_media_files(fake_api.default_uuid, source="url_analysis")

        assert info.value.code == "URL_ANALYSIS_REPORT_UNAVAILABLE"

    async def test_async_media_file_without_the_report_is_report_unavailable(
        self, async_client: AsyncThreatZone, static_only_uuid: str
    ) -> None:
        with pytest.raises(ReportUnavailableError) as info:
            await async_client.get_media_file(static_only_uuid, "screenshot_001.png")

        assert info.value.code == "DYNAMIC_REPORT_UNAVAILABLE"


class TestAsyncListRowCompletionSignal:
    async def test_async_list_and_search_rows_read_finalized(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        row = next(
            item for item in (await async_client.list_submissions()).items if item.uuid == uuid
        )
        assert row.sha256 is not None
        found = (await async_client.search_by_sha256(row.sha256)).items[0]

        for item in (row, found):
            assert item.finalized is True
            assert item.finalized_at is not None


class TestUrlSessionOnAFileSubmission:
    @pytest.mark.parametrize("call", ["start_url_analysis_session", "restart_url_analysis_session"])
    def test_start_and_restart_refuse_a_file_submission(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone, call: str
    ) -> None:
        with pytest.raises(ReportUnavailableError) as info:
            getattr(sync_client, call)(fake_api.default_uuid)

        assert info.value.code == "URL_ANALYSIS_REPORT_UNAVAILABLE"

    @pytest.mark.parametrize("call", ["start_url_analysis_session", "restart_url_analysis_session"])
    async def test_async_start_and_restart_refuse_a_file_submission(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone, call: str
    ) -> None:
        with pytest.raises(ReportUnavailableError) as info:
            await getattr(async_client, call)(fake_api.default_uuid)

        assert info.value.code == "URL_ANALYSIS_REPORT_UNAVAILABLE"

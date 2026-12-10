"""Completion rule of a submission and the deadline of ``wait_for_completion``."""

from __future__ import annotations

import pytest

from tests.conftest import FakeClock, submission_payload
from threatzone import AnalysisTimeoutError, AsyncThreatZone, ThreatZone
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import Submission, requested_analysis_seconds


def test_empty_reports_is_not_complete() -> None:
    assert not Submission.model_validate(
        submission_payload(reports=[], finalized=False, lifecycle="queued")
    ).is_complete()


def test_terminal_reports_without_finalized_is_not_complete() -> None:
    assert not Submission.model_validate(
        submission_payload(finalized=False, lifecycle="finalizing")
    ).is_complete()


def test_finalized_is_complete_whatever_the_lifecycle() -> None:
    assert Submission.model_validate(
        submission_payload(finalized=True, lifecycle="archived")
    ).is_complete()


@pytest.mark.parametrize("lifecycle", ["done", "failed"])
def test_a_final_lifecycle_is_complete(lifecycle: str) -> None:
    assert Submission.model_validate(
        submission_payload(finalized=False, lifecycle=lifecycle)
    ).is_complete()


def test_a_body_without_the_lifecycle_keys_is_not_complete() -> None:
    payload = submission_payload()
    for key in ("finalized", "finalizedAt", "lifecycle"):
        payload.pop(key)
    sub = Submission.model_validate(payload)
    assert (sub.finalized, sub.finalized_at, sub.lifecycle) == (False, None, None)
    assert not sub.is_complete()


def test_requested_analysis_seconds_reads_the_dynamic_row() -> None:
    payload = submission_payload()
    for report in payload["reports"]:
        if report["type"] == "dynamic":
            report["metafields"] = {"timeout": {"value": 300, "label": "5 minutes"}}
    assert requested_analysis_seconds(Submission.model_validate(payload)) == 300.0


def test_requested_analysis_seconds_is_none_without_a_dynamic_row() -> None:
    payload = submission_payload()
    payload["reports"] = [r for r in payload["reports"] if r["type"] != "dynamic"]
    assert requested_analysis_seconds(Submission.model_validate(payload)) is None


class TestFakeLifecycle:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        self.fake, self.client = fake_api, sync_client

    def test_a_submission_walks_queued_running_finalizing_done(self) -> None:
        self.fake.register_sample(sha256="f" * 64, advance_after_polls=2)
        created = self.client.create_sandbox_submission(b"data")
        assert self.client.list_submissions().items[0].lifecycle == "queued"
        seen = [self.client.get_submission(created.uuid) for _ in range(3)]
        assert [s.lifecycle for s in seen] == ["running", "finalizing", "done"]
        assert [s.finalized for s in seen] == [False, False, True]
        assert seen[1].finalized_at is None
        assert seen[2].finalized_at is not None

    def test_list_and_search_rows_carry_the_lifecycle(self) -> None:
        uuid = self.fake.default_uuid
        row = self.client.list_submissions().items[0]
        assert (row.uuid, row.lifecycle, row.finalized) == (uuid, "done", True)
        assert row.finalized_at is not None
        assert row.sha256 is not None
        found = self.client.search_by_sha256(row.sha256).items[0]
        assert (found.lifecycle, found.finalized) == ("done", True)

    def test_a_submission_with_no_reports_stays_queued(self) -> None:
        sub = self.client.get_submission(self.fake.no_reports_uuid)
        assert (sub.reports, sub.lifecycle, sub.finalized) == ([], "queued", False)


class TestWaitForCompletion:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        self.fake, self.client = fake_api, sync_client

    def test_wait_returns_when_finalized(self) -> None:
        sub = self.client.wait_for_completion(self.fake.finalizing_uuid, poll_interval=0)
        assert sub.finalized is True and sub.lifecycle == "done"
        assert self.fake.requests_for("get_submission") >= 2

    def test_wait_returns_a_failed_lifecycle(self) -> None:
        sub = self.client.wait_for_completion(self.fake.failed_uuid, poll_interval=0)
        assert sub.lifecycle == "failed"

    def test_default_timeout_follows_the_requested_analysis_time(self, clock: FakeClock) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            self.client.wait_for_completion(self.fake.stuck_uuid_timeout_300, poll_interval=60)
        assert 900 <= info.value.elapsed < 960
        assert info.value.elapsed == clock.now
        assert "running" in str(info.value)

    def test_default_timeout_without_a_dynamic_report_is_600(self, clock: FakeClock) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            self.client.wait_for_completion(self.fake.stuck_static_uuid, poll_interval=60)
        assert 600 <= info.value.elapsed < 660
        assert info.value.elapsed == clock.now

    def test_a_future_lifecycle_value_keeps_polling_until_timeout(self, clock: FakeClock) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            self.client.wait_for_completion(
                self.fake.future_lifecycle_uuid, timeout=120, poll_interval=60
            )
        assert 120 <= info.value.elapsed < 180
        assert info.value.elapsed == clock.now
        assert "archived" in str(info.value)

    def test_no_reports_waits_for_the_default_timeout(self, clock: FakeClock) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            self.client.wait_for_completion(self.fake.no_reports_uuid, poll_interval=60)
        assert 600 <= info.value.elapsed < 660
        assert info.value.elapsed == clock.now


class TestAsyncWaitForCompletion:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone) -> None:
        self.fake, self.client = fake_api, async_client

    async def test_wait_returns_when_finalized(self) -> None:
        sub = await self.client.wait_for_completion(self.fake.finalizing_uuid, poll_interval=0)
        assert sub.finalized is True and sub.lifecycle == "done"
        assert self.fake.requests_for("get_submission") >= 2

    async def test_wait_returns_a_failed_lifecycle(self) -> None:
        sub = await self.client.wait_for_completion(self.fake.failed_uuid, poll_interval=0)
        assert sub.lifecycle == "failed"

    async def test_default_timeout_follows_the_requested_analysis_time(
        self, clock: FakeClock
    ) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            await self.client.wait_for_completion(
                self.fake.stuck_uuid_timeout_300, poll_interval=60
            )
        assert 900 <= info.value.elapsed < 960
        assert info.value.elapsed == clock.now
        assert "running" in str(info.value)

    async def test_default_timeout_without_a_dynamic_report_is_600(self, clock: FakeClock) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            await self.client.wait_for_completion(self.fake.stuck_static_uuid, poll_interval=60)
        assert 600 <= info.value.elapsed < 660
        assert info.value.elapsed == clock.now

    async def test_a_future_lifecycle_value_keeps_polling_until_timeout(
        self, clock: FakeClock
    ) -> None:
        with pytest.raises(AnalysisTimeoutError) as info:
            await self.client.wait_for_completion(
                self.fake.future_lifecycle_uuid, timeout=120, poll_interval=60
            )
        assert 120 <= info.value.elapsed < 180
        assert info.value.elapsed == clock.now
        assert "archived" in str(info.value)

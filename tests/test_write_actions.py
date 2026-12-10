"""Tests for the submission write actions: tags, private flag and delete."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from tests.conftest import RequestRecorder
from threatzone import (
    AsyncThreatZone,
    BadRequestError,
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    TagLimitReachedError,
    ThreatZone,
)
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import SessionState

_TAG_VALUE = "a/b c"


def _add_then_remove_tag(client: ThreatZone, uuid: str) -> object:
    client.add_submission_tag(uuid, _TAG_VALUE)
    return client.remove_submission_tag(uuid, _TAG_VALUE)


WRITE_CALLS: dict[str, Callable[[ThreatZone, str], object]] = {
    "add_tag": lambda client, uuid: client.add_submission_tag(uuid, _TAG_VALUE),
    "remove_tag": _add_then_remove_tag,
    "set_private": lambda client, uuid: client.set_submission_private(uuid, True),
    "delete": lambda client, uuid: client.delete_submission(uuid),
}


class TestSubmissionWriteActions:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        self.fake, self.client = fake_api, sync_client

    def test_add_tag_returns_the_tag_list(self) -> None:
        tags = self.client.add_submission_tag(self.fake.default_uuid, "campaign-x")
        assert (tags.total, tags.page, tags.next) == (len(tags.items), 1, None)
        assert [t.origins for t in tags.items if t.value == "campaign-x"] == [[]]
        detail = self.client.get_submission(self.fake.default_uuid)
        assert "campaign-x" in [t.value for t in detail.tags]

    def test_fourth_user_tag_raises_tag_limit_reached(self) -> None:
        for value in ("a", "b", "c"):
            self.client.add_submission_tag(self.fake.default_uuid, value)
        with pytest.raises(TagLimitReachedError) as info:
            self.client.add_submission_tag(self.fake.default_uuid, "d")
        assert (info.value.status_code, info.value.code) == (409, "TAG_LIMIT_REACHED")

    def test_remove_tag_returns_the_list_without_it(self) -> None:
        self.client.add_submission_tag(self.fake.default_uuid, "campaign-x")
        tags = self.client.remove_submission_tag(self.fake.default_uuid, "campaign-x")
        assert "campaign-x" not in [t.value for t in tags.items]

    def test_set_private_returns_the_detail(self) -> None:
        submission = self.client.set_submission_private(self.fake.default_uuid, True)
        assert submission.private is True

    def test_delete_then_get_is_not_found(self) -> None:
        assert self.client.delete_submission(self.fake.default_uuid) is None
        with pytest.raises(NotFoundError):
            self.client.get_submission(self.fake.default_uuid)

    def test_delete_then_second_delete_is_not_found(self) -> None:
        self.client.delete_submission(self.fake.default_uuid)
        with pytest.raises(NotFoundError) as info:
            self.client.delete_submission(self.fake.default_uuid)
        assert info.value.code == "NOT_FOUND"

    def test_unknown_submission_is_not_found(self) -> None:
        with pytest.raises(NotFoundError):
            self.client.add_submission_tag("missing", "x")

    def test_user_tag_type_is_user(self) -> None:
        tags = self.client.add_submission_tag(self.fake.default_uuid, "campaign-x")
        assert [(t.type, t.author) for t in tags.items if t.value == "campaign-x"] == [
            ("user", "user")
        ]

    def test_same_tag_twice_is_a_conflict(self) -> None:
        self.client.add_submission_tag(self.fake.default_uuid, "twice")
        with pytest.raises(ConflictError) as info:
            self.client.add_submission_tag(self.fake.default_uuid, "twice")
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "CONFLICT")

    def test_same_tag_on_a_full_submission_is_tag_limit_reached(self) -> None:
        for value in ("a", "b", "c"):
            self.client.add_submission_tag(self.fake.default_uuid, value)
        with pytest.raises(TagLimitReachedError):
            self.client.add_submission_tag(self.fake.default_uuid, "a")

    @pytest.mark.parametrize("value", ["", "x" * 25, "blazekit"])
    def test_bad_tag_value_is_invalid_request_body(self, value: str) -> None:
        with pytest.raises(BadRequestError) as info:
            self.client.add_submission_tag(self.fake.default_uuid, value)
        assert (info.value.code, info.value.field) == ("INVALID_REQUEST_BODY", "value")

    def test_bad_private_body_is_invalid_request_body(self) -> None:
        with self.fake.as_httpx_client() as http:
            response = http.patch(
                f"/submissions/{self.fake.default_uuid}",
                json={},
                headers={"Authorization": "Bearer test-key"},
            )
        body = response.json()
        assert (response.status_code, body["code"]) == (400, "INVALID_REQUEST_BODY")
        assert body["details"] == {"field": "private"}


class TestAsyncSubmissionWriteActions:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone) -> None:
        self.fake, self.client = fake_api, async_client

    async def test_async_add_tag_returns_the_tag_list(self) -> None:
        tags = await self.client.add_submission_tag(self.fake.default_uuid, "campaign-x")
        assert (tags.total, tags.page, tags.next) == (len(tags.items), 1, None)
        assert [t.origins for t in tags.items if t.value == "campaign-x"] == [[]]
        detail = await self.client.get_submission(self.fake.default_uuid)
        assert "campaign-x" in [t.value for t in detail.tags]

    async def test_async_fourth_user_tag_raises_tag_limit_reached(self) -> None:
        for value in ("a", "b", "c"):
            await self.client.add_submission_tag(self.fake.default_uuid, value)
        with pytest.raises(TagLimitReachedError) as info:
            await self.client.add_submission_tag(self.fake.default_uuid, "d")
        assert (info.value.status_code, info.value.code) == (409, "TAG_LIMIT_REACHED")

    async def test_async_remove_tag_returns_the_list_without_it(self) -> None:
        await self.client.add_submission_tag(self.fake.default_uuid, "campaign-x")
        tags = await self.client.remove_submission_tag(self.fake.default_uuid, "campaign-x")
        assert "campaign-x" not in [t.value for t in tags.items]

    async def test_async_set_private_returns_the_detail(self) -> None:
        submission = await self.client.set_submission_private(self.fake.default_uuid, True)
        assert submission.private is True

    async def test_async_delete_then_get_is_not_found(self) -> None:
        assert await self.client.delete_submission(self.fake.default_uuid) is None
        with pytest.raises(NotFoundError):
            await self.client.get_submission(self.fake.default_uuid)

    async def test_async_same_tag_twice_is_a_conflict(self) -> None:
        await self.client.add_submission_tag(self.fake.default_uuid, "twice")
        with pytest.raises(ConflictError) as info:
            await self.client.add_submission_tag(self.fake.default_uuid, "twice")
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "CONFLICT")

    async def test_async_bad_tag_value_is_invalid_request_body(self) -> None:
        with pytest.raises(BadRequestError) as info:
            await self.client.add_submission_tag(self.fake.default_uuid, "x" * 25)
        assert (info.value.code, info.value.field) == ("INVALID_REQUEST_BODY", "value")


def test_write_requests(recorder: RequestRecorder[ThreatZone]) -> None:
    uuid = recorder.uuid
    recorder.client.add_submission_tag(uuid, "a/b c")
    assert (recorder.last.method, recorder.last.url.path) == ("POST", f"/submissions/{uuid}/tags")
    assert json.loads(recorder.last.content) == {"value": "a/b c"}
    recorder.client.remove_submission_tag(uuid, "a/b c")
    assert recorder.last.method == "DELETE"
    assert recorder.last.url.raw_path == f"/submissions/{uuid}/tags/a%2Fb%20c".encode()
    recorder.client.set_submission_private(uuid, False)
    assert (recorder.last.method, json.loads(recorder.last.content)) == (
        "PATCH",
        {"private": False},
    )
    recorder.client.delete_submission(uuid)
    assert (recorder.last.method, recorder.last.url.path) == ("DELETE", f"/submissions/{uuid}")


async def test_async_write_requests(async_recorder: RequestRecorder[AsyncThreatZone]) -> None:
    uuid = async_recorder.uuid
    await async_recorder.client.add_submission_tag(uuid, "a/b c")
    assert json.loads(async_recorder.last.content) == {"value": "a/b c"}
    await async_recorder.client.remove_submission_tag(uuid, "a/b c")
    assert async_recorder.last.url.raw_path == f"/submissions/{uuid}/tags/a%2Fb%20c".encode()
    await async_recorder.client.set_submission_private(uuid, False)
    assert (async_recorder.last.method, json.loads(async_recorder.last.content)) == (
        "PATCH",
        {"private": False},
    )
    await async_recorder.client.delete_submission(uuid)
    assert (async_recorder.last.method, async_recorder.last.url.path) == (
        "DELETE",
        f"/submissions/{uuid}",
    )


@pytest.mark.parametrize("call", sorted(WRITE_CALLS))
def test_write_requests_send_no_idempotency_key(
    call: str, recorder: RequestRecorder[ThreatZone]
) -> None:
    WRITE_CALLS[call](recorder.client, recorder.uuid)
    assert "Idempotency-Key" not in recorder.last.headers


def test_patch_is_not_retried_on_503(recorder: RequestRecorder[ThreatZone]) -> None:
    recorder.answer_next(
        503, {"statusCode": 503, "message": "busy", "code": "SERVICE_UNAVAILABLE", "details": {}}
    )
    with pytest.raises(ServiceUnavailableError):
        recorder.client.set_submission_private(recorder.uuid, True)
    assert len(recorder.requests) == 1


async def test_async_patch_is_not_retried_on_503(
    async_recorder: RequestRecorder[AsyncThreatZone],
) -> None:
    async_recorder.answer_next(
        503, {"statusCode": 503, "message": "busy", "code": "SERVICE_UNAVAILABLE", "details": {}}
    )
    with pytest.raises(ServiceUnavailableError):
        await async_recorder.client.set_submission_private(async_recorder.uuid, True)
    assert len(async_recorder.requests) == 1


class TestSessionActions:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        self.fake, self.client = fake_api, sync_client

    def test_extend_dynamic_session_uses_one_extension(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        result = self.client.extend_dynamic_session(uuid)
        assert result.state == "running"
        assert result.extensions_used == 1 and result.extensions_max == 3
        assert result.remaining_seconds > 0 and result.expires_at.tzinfo is not None
        assert self.client.get_dynamic_session(uuid).extensions_used == 1

    def test_stop_dynamic_session_ends_the_live_view(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        result = self.client.stop_dynamic_session(uuid)
        assert (result.state, result.remaining_seconds) == ("stopped", 0)
        assert result.expires_at is not None and result.expires_at <= datetime.now(timezone.utc)
        assert self.client.get_dynamic_session(uuid).state != "running"

    def test_extend_url_session_returns_the_counts(self) -> None:
        result = self.client.extend_url_analysis_session(self.fake.running_url_session_uuid)
        assert result.state == "running" and result.extensions_used == 1
        assert isinstance(result.expires_at, datetime)

    def test_dynamic_extend_past_the_limit_is_session_extension_limit_reached(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        for _ in range(3):
            self.client.extend_dynamic_session(uuid)
        with pytest.raises(ConflictError) as info:
            self.client.extend_dynamic_session(uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_EXTENSION_LIMIT_REACHED")

    @pytest.mark.parametrize("call", ["extend_dynamic_session", "stop_dynamic_session"])
    def test_dynamic_action_on_a_run_that_is_not_running_is_session_not_running(
        self, call: str
    ) -> None:
        with pytest.raises(ConflictError) as info:
            getattr(self.client, call)(self.fake.default_uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_NOT_RUNNING")

    def test_dynamic_stop_of_a_stopped_run_is_session_service_unavailable(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        self.client.stop_dynamic_session(uuid)
        with pytest.raises(ServiceUnavailableError) as info:
            self.client.stop_dynamic_session(uuid)
        assert (info.value.status_code, info.value.code) == (503, "SESSION_SERVICE_UNAVAILABLE")

    @pytest.mark.parametrize("call", ["extend_url_analysis_session", "stop_url_analysis_session"])
    def test_url_action_on_a_finished_session_is_session_not_running(self, call: str) -> None:
        with pytest.raises(ConflictError) as info:
            getattr(self.client, call)(self.fake.finished_url_session_uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_NOT_RUNNING")

    def test_url_extend_past_the_limit_is_session_extension_limit_reached(self) -> None:
        uuid = self.fake.running_url_session_uuid
        for _ in range(3):
            self.client.extend_url_analysis_session(uuid)
        with pytest.raises(ConflictError) as info:
            self.client.extend_url_analysis_session(uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_EXTENSION_LIMIT_REACHED")

    def test_url_extend_without_a_session_is_session_not_found(self) -> None:
        with pytest.raises(NotFoundError) as info:
            self.client.extend_url_analysis_session(self.fake.url_uuid)
        assert (info.value.status_code, info.value.code) == (404, "SESSION_NOT_FOUND")

    @pytest.mark.parametrize(
        ("call", "scenario"),
        [
            ("extend_dynamic_session", "running_dynamic_uuid"),
            ("stop_dynamic_session", "running_dynamic_uuid"),
            ("extend_url_analysis_session", "running_url_session_uuid"),
            ("stop_url_analysis_session", "running_url_session_uuid"),
        ],
    )
    def test_session_service_down_is_session_service_unavailable(
        self, call: str, scenario: str
    ) -> None:
        uuid = getattr(self.fake, scenario)
        self.fake.mark_session_service_unavailable(retry_after=12)
        with pytest.raises(ServiceUnavailableError) as info:
            getattr(self.client, call)(uuid)
        assert (info.value.status_code, info.value.code) == (503, "SESSION_SERVICE_UNAVAILABLE")
        assert info.value.retry_after == 12.0

    def test_reset_ends_the_session_service_outage(self) -> None:
        self.fake.mark_session_service_unavailable()
        self.fake.reset()
        result = self.client.extend_dynamic_session(self.fake.running_dynamic_uuid)
        assert result.extensions_used == 1


class TestAsyncSessionActions:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone) -> None:
        self.fake, self.client = fake_api, async_client

    async def test_async_extend_dynamic_session_uses_one_extension(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        result = await self.client.extend_dynamic_session(uuid)
        assert result.state == "running"
        assert result.extensions_used == 1 and result.extensions_max == 3
        assert result.remaining_seconds > 0 and result.expires_at.tzinfo is not None
        assert (await self.client.get_dynamic_session(uuid)).extensions_used == 1

    async def test_async_stop_dynamic_session_ends_the_live_view(self) -> None:
        uuid = self.fake.running_dynamic_uuid
        result = await self.client.stop_dynamic_session(uuid)
        assert (result.state, result.remaining_seconds) == ("stopped", 0)
        assert result.expires_at <= datetime.now(timezone.utc)
        assert (await self.client.get_dynamic_session(uuid)).state != "running"

    async def test_async_extend_url_session_returns_the_counts(self) -> None:
        result = await self.client.extend_url_analysis_session(self.fake.running_url_session_uuid)
        assert result.state == "running" and result.extensions_used == 1
        assert isinstance(result.expires_at, datetime)

    async def test_async_dynamic_extend_past_the_limit_is_session_extension_limit_reached(
        self,
    ) -> None:
        uuid = self.fake.running_dynamic_uuid
        for _ in range(3):
            await self.client.extend_dynamic_session(uuid)
        with pytest.raises(ConflictError) as info:
            await self.client.extend_dynamic_session(uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_EXTENSION_LIMIT_REACHED")

    @pytest.mark.parametrize("call", ["extend_dynamic_session", "stop_dynamic_session"])
    async def test_async_dynamic_action_on_a_run_that_is_not_running_is_session_not_running(
        self, call: str
    ) -> None:
        with pytest.raises(ConflictError) as info:
            await getattr(self.client, call)(self.fake.default_uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_NOT_RUNNING")

    async def test_async_dynamic_stop_of_a_stopped_run_is_session_service_unavailable(
        self,
    ) -> None:
        uuid = self.fake.running_dynamic_uuid
        await self.client.stop_dynamic_session(uuid)
        with pytest.raises(ServiceUnavailableError) as info:
            await self.client.stop_dynamic_session(uuid)
        assert (info.value.status_code, info.value.code) == (503, "SESSION_SERVICE_UNAVAILABLE")

    @pytest.mark.parametrize("call", ["extend_url_analysis_session", "stop_url_analysis_session"])
    async def test_async_url_action_on_a_finished_session_is_session_not_running(
        self, call: str
    ) -> None:
        with pytest.raises(ConflictError) as info:
            await getattr(self.client, call)(self.fake.finished_url_session_uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_NOT_RUNNING")

    async def test_async_url_extend_past_the_limit_is_session_extension_limit_reached(
        self,
    ) -> None:
        uuid = self.fake.running_url_session_uuid
        for _ in range(3):
            await self.client.extend_url_analysis_session(uuid)
        with pytest.raises(ConflictError) as info:
            await self.client.extend_url_analysis_session(uuid)
        assert type(info.value) is ConflictError
        assert (info.value.status_code, info.value.code) == (409, "SESSION_EXTENSION_LIMIT_REACHED")

    async def test_async_url_extend_without_a_session_is_session_not_found(self) -> None:
        with pytest.raises(NotFoundError) as info:
            await self.client.extend_url_analysis_session(self.fake.url_uuid)
        assert (info.value.status_code, info.value.code) == (404, "SESSION_NOT_FOUND")

    @pytest.mark.parametrize(
        ("call", "scenario"),
        [
            ("extend_dynamic_session", "running_dynamic_uuid"),
            ("stop_dynamic_session", "running_dynamic_uuid"),
            ("extend_url_analysis_session", "running_url_session_uuid"),
            ("stop_url_analysis_session", "running_url_session_uuid"),
        ],
    )
    async def test_async_session_service_down_is_session_service_unavailable(
        self, call: str, scenario: str
    ) -> None:
        uuid = getattr(self.fake, scenario)
        self.fake.mark_session_service_unavailable(retry_after=12)
        with pytest.raises(ServiceUnavailableError) as info:
            await getattr(self.client, call)(uuid)
        assert (info.value.status_code, info.value.code) == (503, "SESSION_SERVICE_UNAVAILABLE")
        assert info.value.retry_after == 12.0


@pytest.mark.parametrize(
    ("call", "path"),
    [
        ("extend_dynamic_session", "/submissions/{uuid}/dynamic/session/extend"),
        ("stop_dynamic_session", "/submissions/{uuid}/dynamic/session/stop"),
    ],
)
def test_dynamic_session_action_requests(
    call: str, path: str, recorder: RequestRecorder[ThreatZone]
) -> None:
    uuid = recorder.fake.running_dynamic_uuid
    getattr(recorder.client, call)(uuid)
    assert (recorder.last.method, recorder.last.url.path) == ("POST", path.format(uuid=uuid))
    assert "Idempotency-Key" not in recorder.last.headers


def test_extend_url_session_request(recorder: RequestRecorder[ThreatZone]) -> None:
    uuid = recorder.fake.running_url_session_uuid
    recorder.client.extend_url_analysis_session(uuid)
    assert (recorder.last.method, recorder.last.url.path) == (
        "POST",
        f"/submissions/{uuid}/url-analysis/session/extend",
    )
    assert "Idempotency-Key" not in recorder.last.headers


async def test_async_session_action_requests(
    async_recorder: RequestRecorder[AsyncThreatZone],
) -> None:
    uuid = async_recorder.fake.running_dynamic_uuid
    await async_recorder.client.extend_dynamic_session(uuid)
    assert async_recorder.last.url.path == f"/submissions/{uuid}/dynamic/session/extend"
    await async_recorder.client.stop_dynamic_session(uuid)
    assert async_recorder.last.url.path == f"/submissions/{uuid}/dynamic/session/stop"
    url_uuid = async_recorder.fake.running_url_session_uuid
    await async_recorder.client.extend_url_analysis_session(url_uuid)
    assert async_recorder.last.url.path == f"/submissions/{url_uuid}/url-analysis/session/extend"
    assert all("Idempotency-Key" not in request.headers for request in async_recorder.requests)


def test_session_action_is_not_retried_on_503(recorder: RequestRecorder[ThreatZone]) -> None:
    uuid = recorder.fake.running_dynamic_uuid
    recorder.answer_next(
        503, {"statusCode": 503, "message": "busy", "code": "SERVICE_UNAVAILABLE", "details": {}}
    )
    with pytest.raises(ServiceUnavailableError):
        recorder.client.extend_dynamic_session(uuid)
    assert len(recorder.requests) == 1


def test_session_state_parses_the_d134_body() -> None:
    state = SessionState.model_validate(
        {
            "state": "stopped",
            "expiresAt": "2026-12-07T09:38:20.000Z",
            "remainingSeconds": 0,
            "extensionsUsed": 1,
            "extensionsMax": 3,
        }
    )
    assert state.state == "stopped" and state.remaining_seconds == 0
    assert state.expires_at == datetime(2026, 12, 7, 9, 38, 20, tzinfo=timezone.utc)


def test_session_state_rejects_a_body_without_expires_at() -> None:
    with pytest.raises(ValidationError):
        SessionState.model_validate(
            {"state": "running", "remainingSeconds": 10, "extensionsUsed": 0, "extensionsMax": 3}
        )


def test_stopped_session_state_rejects_null_remaining_seconds() -> None:
    with pytest.raises(ValidationError):
        SessionState.model_validate(
            {
                "state": "stopped",
                "expiresAt": "2026-12-07T09:38:20.000Z",
                "remainingSeconds": None,
                "extensionsUsed": 1,
                "extensionsMax": 3,
            }
        )

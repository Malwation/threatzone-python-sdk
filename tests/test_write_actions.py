"""Tests for the submission write actions: tags, private flag and delete."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from tests.conftest import RequestRecorder
from threatzone import (
    AsyncThreatZone,
    NotFoundError,
    ServiceUnavailableError,
    TagLimitReachedError,
    ThreatZone,
)
from threatzone.testing import FakeThreatZoneAPI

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
        assert info.value.code == "SUBMISSION_NOT_FOUND"

    def test_unknown_submission_is_not_found(self) -> None:
        with pytest.raises(NotFoundError):
            self.client.add_submission_tag("missing", "x")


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

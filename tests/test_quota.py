"""Quota groups: GET /quota, the typed refusal errors, and the retry rules."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from threatzone import (
    AsyncThreatZone,
    MinuteRateLimitError,
    PermissionDeniedError,
    QuotaExceededError,
    QuotaGroupNotInPlanError,
    RateLimitError,
    ThreatZone,
)
from threatzone import _client as client_module

BASE_URL = "https://fake.threat.zone/public-api"

Handler = Callable[[httpx.Request], httpx.Response]

_QUOTA: dict[str, Any] = {
    "period": "2026-12",
    "resetsAt": "2027-01-01T00:00:00.000Z",
    "groups": [
        {
            "group": "create",
            "monthly": {"limit": 500, "used": 412, "remaining": 88},
            "perMinute": {"limit": 30},
        },
        {
            "group": "status",
            "monthly": {"limit": -1, "used": 9120, "remaining": -1},
            "perMinute": {"limit": 600},
        },
        {"group": "free", "perMinute": {"limit": 120}},
    ],
}


@pytest.fixture(autouse=True)
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []

    def fake_sleep(seconds: float) -> None:
        recorded.append(seconds)

    async def fake_async_sleep(seconds: float) -> None:
        recorded.append(seconds)

    monkeypatch.setattr(client_module, "_sleep", fake_sleep)
    monkeypatch.setattr(client_module, "_async_sleep", fake_async_sleep)
    return recorded


def _sequence(*steps: httpx.Response) -> tuple[Handler, list[httpx.Request]]:
    seen: list[httpx.Request] = []
    queue = list(steps)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return queue.pop(0) if len(queue) > 1 else queue[0]

    return handler, seen


def _sync(handler: Handler) -> ThreatZone:
    return ThreatZone(
        api_key="test-key",
        base_url=BASE_URL,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def _async(handler: Handler) -> AsyncThreatZone:
    return AsyncThreatZone(
        api_key="test-key",
        base_url=BASE_URL,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


def _quota_exceeded() -> httpx.Response:
    return httpx.Response(
        429,
        json={
            "statusCode": 429,
            "error": "Too Many Requests",
            "message": "The monthly limit of the create group is used up.",
            "code": "QUOTA_EXCEEDED",
            "details": {
                "group": "create",
                "limit": 500,
                "resetsAt": "2027-01-01T00:00:00.000Z",
                "retryAfterSeconds": 864000,
            },
        },
        headers={"Retry-After": "864000"},
    )


def _rate_limited(retry_after: str = "2") -> httpx.Response:
    return httpx.Response(
        429,
        json={
            "statusCode": 429,
            "error": "Too Many Requests",
            "message": "Too many requests of the status group in this minute.",
            "code": "RATE_LIMITED",
            "details": {"group": "status", "limit": 600, "retryAfterSeconds": int(retry_after)},
        },
        headers={"Retry-After": retry_after},
    )


def _not_in_plan() -> httpx.Response:
    return httpx.Response(
        403,
        json={
            "statusCode": 403,
            "error": "Forbidden",
            "message": "The plan does not include the download group.",
            "code": "QUOTA_GROUP_NOT_IN_PLAN",
            "details": {"group": "download"},
        },
    )


class TestGetQuota:
    def test_parses_groups(self) -> None:
        handler, seen = _sequence(httpx.Response(200, json=_QUOTA))
        with _sync(handler) as client:
            quota = client.get_quota()
        assert str(seen[0].url) == f"{BASE_URL}/quota"
        assert quota.period == "2026-12"
        assert quota.resets_at == datetime(2027, 1, 1, tzinfo=timezone.utc)
        assert [g.group for g in quota.groups] == ["create", "status", "free"]
        create = quota.group("create")
        assert create is not None
        assert create.monthly is not None
        assert (create.monthly.limit, create.monthly.used, create.monthly.remaining) == (
            500,
            412,
            88,
        )
        assert create.per_minute.limit == 30

    def test_unlimited_and_free_groups(self) -> None:
        handler, _ = _sequence(httpx.Response(200, json=_QUOTA))
        with _sync(handler) as client:
            quota = client.get_quota()
        status = quota.group("status")
        free = quota.group("free")
        assert status is not None and status.monthly is not None
        assert status.monthly.limit == -1
        assert status.monthly.remaining == -1
        assert free is not None
        assert free.monthly is None
        assert quota.group("unknown") is None

    def test_unknown_group_name_is_accepted(self) -> None:
        body = {**_QUOTA, "groups": [{"group": "future", "perMinute": {"limit": 5}}]}
        handler, _ = _sequence(httpx.Response(200, json=body))
        with _sync(handler) as client:
            assert client.get_quota().groups[0].group == "future"

    async def test_async(self) -> None:
        handler, seen = _sequence(httpx.Response(200, json=_QUOTA))
        async with _async(handler) as client:
            quota = await client.get_quota()
        assert str(seen[0].url) == f"{BASE_URL}/quota"
        assert quota.period == "2026-12"


class TestRefusals:
    def test_quota_exceeded(self) -> None:
        handler, _ = _sequence(_quota_exceeded())
        with _sync(handler) as client, pytest.raises(QuotaExceededError) as exc_info:
            client.get_user_info()
        error = exc_info.value
        assert isinstance(error, RateLimitError)
        assert error.code == "QUOTA_EXCEEDED"
        assert error.group == "create"
        assert error.limit_value == 500
        assert error.resets_at == datetime(2027, 1, 1, tzinfo=timezone.utc)
        assert error.retry_after == 864000.0
        assert error.limit is None

    def test_rate_limited(self) -> None:
        handler, _ = _sequence(_rate_limited("90"))
        with _sync(handler) as client, pytest.raises(MinuteRateLimitError) as exc_info:
            client.get_user_info()
        error = exc_info.value
        assert isinstance(error, RateLimitError)
        assert error.code == "RATE_LIMITED"
        assert error.group == "status"
        assert error.limit_value == 600
        assert error.retry_after == 90.0

    def test_group_not_in_plan(self) -> None:
        handler, seen = _sequence(_not_in_plan())
        with _sync(handler) as client, pytest.raises(QuotaGroupNotInPlanError) as exc_info:
            client.get_user_info()
        assert isinstance(exc_info.value, PermissionDeniedError)
        assert exc_info.value.group == "download"
        assert len(seen) == 1

    def test_heavy_route_code_is_unchanged(self) -> None:
        body = {
            "statusCode": 429,
            "message": "Heavy route limit",
            "code": "RATE_LIMIT_EXCEEDED",
            "details": {"limit": "heavy_route", "retryAfterSeconds": 5},
        }
        handler, _ = _sequence(httpx.Response(429, json=body, headers={"Retry-After": "5"}))
        with _sync(handler) as client, pytest.raises(RateLimitError) as exc_info:
            client.get_user_info()
        assert type(exc_info.value) is RateLimitError
        assert exc_info.value.limit == "heavy_route"

    def test_old_monthly_api_limit_stays_a_string(self) -> None:
        body = {
            "statusCode": 429,
            "message": "old",
            "code": "RATE_LIMIT_EXCEEDED",
            "details": {"limit": "monthly_api", "retryAfterSeconds": 5},
        }
        handler, _ = _sequence(httpx.Response(429, json=body, headers={"Retry-After": "99999"}))
        with _sync(handler) as client, pytest.raises(RateLimitError) as exc_info:
            client.get_user_info()
        assert exc_info.value.limit == "monthly_api"

    def test_null_monthly_parses(self) -> None:
        body = {
            **_QUOTA,
            "groups": [{"group": "free", "monthly": None, "perMinute": {"limit": -1}}],
        }
        handler, _ = _sequence(httpx.Response(200, json=body))
        with _sync(handler) as client:
            free = client.get_quota().groups[0]
        assert free.monthly is None
        assert free.per_minute.limit == -1

    def test_missing_details_do_not_fail(self) -> None:
        body = {"statusCode": 429, "message": "x", "code": "QUOTA_EXCEEDED"}
        handler, _ = _sequence(httpx.Response(429, json=body))
        with _sync(handler) as client, pytest.raises(QuotaExceededError) as exc_info:
            client.get_user_info()
        assert exc_info.value.group is None
        assert exc_info.value.limit_value is None
        assert exc_info.value.resets_at is None


class TestRetryRules:
    def test_rate_limited_is_retried_after_a_short_wait(self, sleeps: list[float]) -> None:
        handler, seen = _sequence(_rate_limited("2"), httpx.Response(200, json=_QUOTA))
        with _sync(handler) as client:
            assert client.get_quota().period == "2026-12"
        assert len(seen) == 2
        assert sleeps == [2.0]

    def test_rate_limited_with_a_long_wait_is_not_retried(self, sleeps: list[float]) -> None:
        handler, seen = _sequence(_rate_limited("3600"), httpx.Response(200, json=_QUOTA))
        with _sync(handler) as client, pytest.raises(MinuteRateLimitError):
            client.get_quota()
        assert len(seen) == 1
        assert sleeps == []

    def test_quota_exceeded_is_never_retried(self, sleeps: list[float]) -> None:
        short = httpx.Response(
            429,
            json={"statusCode": 429, "message": "x", "code": "QUOTA_EXCEEDED"},
            headers={"Retry-After": "1"},
        )
        handler, seen = _sequence(short, httpx.Response(200, json=_QUOTA))
        with _sync(handler) as client, pytest.raises(QuotaExceededError):
            client.get_quota()
        assert len(seen) == 1
        assert sleeps == []

    async def test_async_quota_exceeded_is_never_retried(self, sleeps: list[float]) -> None:
        handler, seen = _sequence(_quota_exceeded(), httpx.Response(200, json=_QUOTA))
        async with _async(handler) as client:
            with pytest.raises(QuotaExceededError):
                await client.get_quota()
        assert len(seen) == 1
        assert sleeps == []

    async def test_async_rate_limited_is_retried(self, sleeps: list[float]) -> None:
        handler, seen = _sequence(_rate_limited("1"), httpx.Response(200, json=_QUOTA))
        async with _async(handler) as client:
            assert (await client.get_quota()).period == "2026-12"
        assert len(seen) == 2
        assert sleeps == [1.0]


def test_fake_api_free_group_has_null_monthly() -> None:
    from threatzone.testing import FakeThreatZoneAPI

    http = FakeThreatZoneAPI().as_httpx_client()
    raw = http.get(
        "https://fake.threat.zone/public-api/quota", headers={"Authorization": "Bearer x"}
    ).json()
    free = next(g for g in raw["groups"] if g["group"] == "free")
    assert "monthly" in free and free["monthly"] is None
    assert free["perMinute"] == {"limit": 120}


def test_fake_api_lists_all_six_groups_in_order() -> None:
    from threatzone.testing import FakeThreatZoneAPI

    http = FakeThreatZoneAPI().as_httpx_client()
    raw = http.get(
        "https://fake.threat.zone/public-api/quota", headers={"Authorization": "Bearer x"}
    ).json()
    assert [g["group"] for g in raw["groups"]] == [
        "create",
        "status",
        "read",
        "list_search",
        "download",
        "free",
    ]

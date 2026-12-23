"""Retention responses: typed errors, the retry policy and the availability of a submission.

``fixtures/retention/`` is a verbatim copy of the platform contract fixtures.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, get_args

import httpx
import pytest

import threatzone
from tests.conftest import submission_payload
from threatzone import (
    APIError,
    AsyncThreatZone,
    ConflictError,
    NotFoundError,
    RetentionExpiredError,
    RetentionHeldError,
    RetentionUnresolvedError,
    ServiceUnavailableError,
    StoragePressureError,
    StorageUnavailableError,
    ThreatZone,
)
from threatzone import _client as client_module
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import RetentionAvailability, RetentionCategory, Submission

BASE_URL = "https://fake.threat.zone/public-api"
UUID = "00000000-0000-4000-8000-000000000001"
FIXTURES = Path(__file__).parent / "fixtures" / "retention"

EXPECTED: dict[str, tuple[type[APIError], str, float | None]] = {
    "retention-conflict.409": (ConflictError, "RETENTION_CONFLICT", None),
    "retention-expired.410": (RetentionExpiredError, "RETENTION_EXPIRED", None),
    "retention-held.409": (RetentionHeldError, "RETENTION_HELD", None),
    "retention-not-produced.404": (NotFoundError, "RETENTION_NOT_PRODUCED", None),
    "retention-unresolved.503": (RetentionUnresolvedError, "RETENTION_UNRESOLVED", 30.0),
    "storage-pressure.503": (StoragePressureError, "STORAGE_PRESSURE", 60.0),
    "storage-unavailable.503": (StorageUnavailableError, "STORAGE_UNAVAILABLE", 5.0),
}


@pytest.fixture(autouse=True)
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []

    async def fake_async_sleep(seconds: float) -> None:
        recorded.append(seconds)

    monkeypatch.setattr(client_module, "_sleep", recorded.append)
    monkeypatch.setattr(client_module, "_async_sleep", fake_async_sleep)
    return recorded


def _contract(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def _response(name: str, details: Any = ...) -> httpx.Response:
    fixture = _contract(name)
    body = fixture["body"]
    if details is None:
        body.pop("details", None)
    elif details is not ...:
        body["details"] = details
    return httpx.Response(fixture["status"], json=body, headers=fixture["headers"])


def _handler(
    build: Callable[[], httpx.Response],
) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return build()

    return httpx.MockTransport(handle), seen


def _client(
    build: Callable[[], httpx.Response], **kwargs: Any
) -> tuple[ThreatZone, list[httpx.Request]]:
    transport, seen = _handler(build)
    client = ThreatZone(
        api_key="k", base_url=BASE_URL, http_client=httpx.Client(transport=transport), **kwargs
    )
    return client, seen


def test_every_contract_fixture_has_an_expected_error() -> None:
    assert {path.stem for path in FIXTURES.glob("*.json")} == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_contract_fixture_raises_its_typed_error(name: str) -> None:
    error_type, code, retry_after = EXPECTED[name]
    client, _ = _client(lambda: _response(name), max_retries=0)

    with pytest.raises(error_type) as info:
        client.get_processes(UUID)

    assert type(info.value) is error_type
    assert (info.value.status_code, info.value.code) == (_contract(name)["status"], code)
    assert info.value.message == _contract(name)["body"]["message"]
    assert getattr(info.value, "retry_after", None) == retry_after


def test_expired_error_names_the_category_the_time_and_the_reason() -> None:
    client, _ = _client(lambda: _response("retention-expired.410"))

    with pytest.raises(RetentionExpiredError) as info:
        client.get_processes(UUID)

    assert info.value.category == "dynamic_details"
    assert info.value.expired_at == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert info.value.reason == "age"


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        (None, (None, None, None)),
        (
            {"category": "future_kind", "expiredAt": None, "reason": "future"},
            ("future_kind", None, "future"),
        ),
        ({"category": 7, "expiredAt": "not a time", "reason": None}, (None, None, None)),
    ],
)
def test_expired_error_accepts_missing_and_unknown_details(
    details: dict[str, Any] | None, expected: tuple[Any, Any, Any]
) -> None:
    client, _ = _client(lambda: _response("retention-expired.410", details))

    with pytest.raises(RetentionExpiredError) as info:
        client.get_processes(UUID)

    assert (info.value.category, info.value.expired_at, info.value.reason) == expected


def test_a_410_with_another_code_stays_a_plain_api_error() -> None:
    client, _ = _client(lambda: httpx.Response(410, json={"message": "Gone", "code": "OTHER"}))

    with pytest.raises(APIError) as info:
        client.get_processes(UUID)

    assert type(info.value) is APIError


def test_unresolved_error_reads_the_optional_category() -> None:
    details = {"retryAfterSeconds": 30, "category": "pcap", "expiredAt": None, "reason": None}
    named, _ = _client(lambda: _response("retention-unresolved.503", details), max_retries=0)
    unnamed, _ = _client(lambda: _response("retention-unresolved.503"), max_retries=0)

    with pytest.raises(RetentionUnresolvedError) as with_category:
        named.get_processes(UUID)
    with pytest.raises(RetentionUnresolvedError) as without_category:
        unnamed.get_processes(UUID)

    assert with_category.value.category == "pcap"
    assert without_category.value.category is None
    assert isinstance(with_category.value, ServiceUnavailableError)


@pytest.mark.parametrize("call", ["get_processes", "download_pcap"])
def test_expired_data_is_requested_once(call: str, sleeps: list[float]) -> None:
    client, seen = _client(lambda: _response("retention-expired.410"), max_retries=2)

    with pytest.raises(RetentionExpiredError):
        getattr(client, call)(UUID)

    assert (len(seen), sleeps) == (1, [])


@pytest.mark.parametrize(
    ("name", "wait"),
    [
        ("retention-unresolved.503", 30.0),
        ("storage-pressure.503", 60.0),
        ("storage-unavailable.503", 5.0),
    ],
)
@pytest.mark.parametrize("call", ["get_processes", "download_pcap"])
def test_a_read_waits_for_retry_after(
    call: str, name: str, wait: float, sleeps: list[float]
) -> None:
    client, seen = _client(lambda: _response(name), max_retries=1)

    with pytest.raises(EXPECTED[name][0]):
        getattr(client, call)(UUID)

    assert (len(seen), sleeps) == (2, [wait])


@pytest.mark.parametrize("name", ["storage-pressure.503", "storage-unavailable.503"])
def test_a_create_request_is_not_sent_again(name: str, sleeps: list[float]) -> None:
    client, seen = _client(lambda: _response(name), max_retries=2)

    with pytest.raises(EXPECTED[name][0]) as info:
        client.create_url_submission("https://example.org/")

    assert (len(seen), sleeps) == (1, [])
    assert info.value.idempotency_key is not None


def test_delete_of_a_held_submission_is_sent_once() -> None:
    client, seen = _client(lambda: _response("retention-held.409"), max_retries=2)

    with pytest.raises(RetentionHeldError) as info:
        client.delete_submission(UUID)

    assert isinstance(info.value, ConflictError)
    assert [request.method for request in seen] == ["DELETE"]


@pytest.mark.parametrize("call", ["get_processes", "download_pcap"])
async def test_async_client_raises_the_same_errors(call: str, sleeps: list[float]) -> None:
    for name, count in (("retention-expired.410", 1), ("retention-unresolved.503", 2)):
        transport, seen = _handler(lambda name=name: _response(name))
        client = AsyncThreatZone(
            api_key="k",
            base_url=BASE_URL,
            http_client=httpx.AsyncClient(transport=transport),
            max_retries=1,
        )
        with pytest.raises(EXPECTED[name][0]):
            await getattr(client, call)(UUID)
        assert len(seen) == count
    assert sleeps == [30.0]


def test_availability_parses_the_documented_row() -> None:
    documented = json.loads(
        (FIXTURES.parent / "api_docs" / "submission.json").read_text(encoding="utf-8")
    )
    availability = Submission.model_validate(documented).availability

    assert availability is not None
    entry = availability[0]
    assert (entry.category, entry.state, entry.expiry_reason) == (
        "dynamic_details",
        "expired",
        "age",
    )
    assert (entry.available, entry.expired, entry.unresolved, entry.not_produced) == (0, 1, 0, 0)
    assert entry.expires_at is None
    assert entry.expired_at == datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_null_missing_and_empty_availability_are_separate() -> None:
    payload = submission_payload()
    payload.pop("availability", None)

    assert Submission.model_validate(payload).availability is None
    assert Submission.model_validate({**payload, "availability": None}).availability is None
    assert Submission.model_validate({**payload, "availability": []}).availability == []


def test_unknown_category_state_and_reason_do_not_raise() -> None:
    row = {"category": "future_kind", "state": "future_state", "expiryReason": "future_reason"}
    availability = Submission.model_validate(
        {**submission_payload(), "availability": [row]}
    ).availability

    assert availability is not None
    entry = availability[0]
    assert (entry.category, entry.state, entry.expiry_reason) == (
        "future_kind",
        "future_state",
        "future_reason",
    )


def test_the_fake_api_sends_the_set_availability() -> None:
    fake = FakeThreatZoneAPI()
    uuid = fake.default_uuid
    entry = RetentionAvailability(category="pcap", state="expired", expired=2)
    with ThreatZone(api_key="k", base_url=BASE_URL, http_client=fake.as_httpx_client()) as client:
        assert client.get_submission(uuid).availability == []
        fake.set_availability(uuid, [entry])
        assert client.get_submission(uuid).availability == [entry]
        fake.set_availability(uuid, None)
        assert client.get_submission(uuid).availability is None


def test_the_fake_api_rejects_availability_of_an_unknown_submission() -> None:
    with pytest.raises(KeyError):
        FakeThreatZoneAPI().set_availability(UUID, [])


def test_storage_unavailable_on_a_report_read_has_the_wait_of_the_route() -> None:
    fixture = _contract("storage-unavailable.503")
    body = {**fixture["body"], "details": {"retryAfterSeconds": 30}}
    client, _ = _client(
        lambda: httpx.Response(503, json=body, headers={"retry-after": "30"}), max_retries=0
    )

    with pytest.raises(StorageUnavailableError) as info:
        client.get_behaviours(UUID)

    assert info.value.retry_after == 30.0


def test_the_known_categories_include_the_archives_and_the_record() -> None:
    known = set(get_args(get_args(RetentionCategory)[0]))
    assert len(known) == 26
    assert {"raw_sandbox_archive", "failure_archives", "submission_record"} <= known


def test_retention_names_are_exported() -> None:
    names = {
        "RetentionAvailability",
        "RetentionCategory",
        "RetentionExpiredError",
        "RetentionExpiryReason",
        "RetentionHeldError",
        "RetentionState",
        "RetentionUnresolvedError",
        "StoragePressureError",
        "StorageUnavailableError",
    }
    assert names <= set(threatzone.__all__)
    assert all(hasattr(threatzone, name) for name in names)

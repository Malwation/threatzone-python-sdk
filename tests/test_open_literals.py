"""Every response model accepts values the SDK does not know yet."""

from __future__ import annotations

import inspect
import types as pytypes
from collections.abc import Mapping, Sequence
from typing import Annotated, Any, Literal, Union, get_args, get_origin, get_type_hints

import httpx
import pytest
from pydantic import BaseModel

from tests._models import _all_models
from tests.conftest import submission_payload
from threatzone import AsyncThreatZone, ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios
from threatzone.types import (
    LEVEL_PRIORITY,
    AiReport,
    AiReportSummary,
    AiVerdict,
    IndicatorLevels,
    NetworkExfilRequestApi,
    NetworkExfilRequestKind,
    Submission,
    ThreatLevel,
)

_UNION_ORIGINS = (Union, pytypes.UnionType)


def _closed_literals(annotation: object) -> list[object]:
    """Literal types in the annotation that are not in a union with their base type."""
    found: list[object] = []
    _walk(annotation, found)
    return found


def _base_type(literal: object) -> type:
    values = get_args(literal)
    return (
        int
        if values and all(isinstance(v, int) and not isinstance(v, bool) for v in values)
        else str
    )


def _walk(annotation: object, found: list[object]) -> None:
    origin = get_origin(annotation)
    if origin is Literal:
        found.append(annotation)
        return
    if origin in _UNION_ORIGINS:
        members = get_args(annotation)
        for member in members:
            if get_origin(member) is Literal:
                if _base_type(member) not in members:
                    found.append(member)
            else:
                _walk(member, found)
        return
    if origin is Annotated:
        _walk(get_args(annotation)[0], found)
        return
    for arg in get_args(annotation):
        _walk(arg, found)


def _authorized(fake: FakeThreatZoneAPI) -> httpx.Client:
    client = fake.as_httpx_client()
    client.headers["Authorization"] = "Bearer test-key"
    return client


def _completed_fake() -> tuple[FakeThreatZoneAPI, str]:
    fake = FakeThreatZoneAPI()
    sha256 = scenarios.seed_malicious_pe(fake)
    client = _authorized(fake)
    uuid = client.get(f"/submissions/search/sha256/{sha256}").json()["items"][0]["uuid"]
    for _ in range(4):
        client.get(f"/submissions/{uuid}")
    return fake, uuid


def ai_report_payload(**overrides: Any) -> dict[str, Any]:
    """Payload of a completed AI report, read from the fake."""
    fake, uuid = _completed_fake()
    payload: dict[str, Any] = _authorized(fake).get(f"/submissions/{uuid}/ai-report").json()
    return {**payload, **overrides}


@pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
def test_response_literals_are_open(model: type[BaseModel]) -> None:
    closed = [
        f"{model.__name__}.{name}"
        for name, field in model.model_fields.items()
        if _closed_literals(field.annotation)
    ]
    assert closed == []


def test_walker_sees_closed_and_open_literals() -> None:
    assert _closed_literals(Literal["a"]) != []
    assert _closed_literals(Literal["a"] | str) == []
    assert _closed_literals(Literal[1, 2] | int) == []
    assert _closed_literals(list[Literal["a"]] | None) != []
    assert _closed_literals(dict[str, Literal["a"] | str]) == []


def test_threat_level_has_informative_in_priority_order() -> None:
    assert get_args(ThreatLevel) == ("unknown", "informative", "benign", "suspicious", "malicious")
    assert sorted(LEVEL_PRIORITY, key=LEVEL_PRIORITY.__getitem__) == list(get_args(ThreatLevel))
    assert isinstance(LEVEL_PRIORITY, Mapping)


def test_a_future_level_parses_and_stays_a_string() -> None:
    sub = Submission.model_validate(submission_payload(level="critical"))
    assert sub.level == "critical"


def test_ai_report_level_has_no_inconclusive() -> None:
    assert "inconclusive" not in get_args(get_args(AiVerdict)[0])
    assert AiReport.model_validate(ai_report_payload(level="unknown")).level == "unknown"
    assert "verdict" not in AiReport.model_fields
    assert "verdict" not in AiReportSummary.model_fields


def test_exfil_literals_match_the_api() -> None:
    assert "stealer_panel" in get_args(get_args(NetworkExfilRequestApi)[0])
    assert "register" in get_args(get_args(NetworkExfilRequestKind)[0])


def test_level_counts_carry_informative() -> None:
    counts = {"malicious": 1, "suspicious": 0, "benign": 0, "informative": 3}
    assert IndicatorLevels.model_validate(counts).informative == 3


LEVEL_FILTER_METHODS = ("get_indicators", "iter_indicators")
SUBMISSION_LEVEL_METHODS = ("list_submissions", "iter_submissions")


@pytest.mark.parametrize("client", [ThreatZone, AsyncThreatZone], ids=lambda c: c.__name__)
def test_level_request_parameters_use_the_closed_threat_level(client: type) -> None:
    for name in LEVEL_FILTER_METHODS:
        hints = get_type_hints(getattr(client, name))
        assert hints["level"] == ThreatLevel | None, name
    for name in SUBMISSION_LEVEL_METHODS:
        hints = get_type_hints(getattr(client, name))
        assert hints["level"] == Sequence[ThreatLevel] | None, name


@pytest.mark.parametrize("client", [ThreatZone, AsyncThreatZone], ids=lambda c: c.__name__)
def test_yara_level_request_parameter_is_closed(client: type) -> None:
    for name in ("get_yara_rules", "iter_yara_rules"):
        hints = get_type_hints(getattr(client, name))
        assert hints["level"] == ThreatLevel | None, name


def _open_literals(annotation: object) -> list[object]:
    """Literal types in the annotation that are in a union with their base type."""
    origin = get_origin(annotation)
    if origin in _UNION_ORIGINS:
        members = get_args(annotation)
        found = [
            member
            for member in members
            if get_origin(member) is Literal and _base_type(member) in members
        ]
        for member in members:
            if get_origin(member) is not Literal:
                found.extend(_open_literals(member))
        return found
    if origin is Annotated:
        return _open_literals(get_args(annotation)[0])
    return [found for arg in get_args(annotation) for found in _open_literals(arg)]


def _open_request_parameters(client: type) -> list[str]:
    return [
        f"{name}({parameter})"
        for name, method in inspect.getmembers(client, inspect.isfunction)
        if not name.startswith("_")
        for parameter, annotation in get_type_hints(method).items()
        if parameter != "return" and _open_literals(annotation)
    ]


def test_open_literal_walker_sees_open_and_closed_literals() -> None:
    assert _open_literals(Sequence[Literal["a"] | str] | None) != []
    assert _open_literals(Literal["a"] | None) == []


@pytest.mark.parametrize("client", [ThreatZone, AsyncThreatZone], ids=lambda c: c.__name__)
def test_request_parameters_take_closed_literals(client: type) -> None:
    assert _open_request_parameters(client) == []


def test_informative_is_a_valid_indicator_level_filter(sync_client: ThreatZone) -> None:
    sync_client.list_submissions(level=["informative"])

"""List envelopes and the ``iter_*`` methods of both clients."""

from __future__ import annotations

import inspect
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from threatzone import AsyncThreatZone, ThreatZone, ThreatZoneError
from threatzone._lists import envelope_page
from threatzone._pagination import next_params
from threatzone.testing import FakeThreatZoneAPI, _responses
from threatzone.types import DnsQuery, IndicatorsResponse, ListEnvelope

ITER_METHODS = [
    "iter_submissions",
    "iter_indicators",
    "iter_iocs",
    "iter_yara_rules",
    "iter_extracted_configs",
    "iter_artifacts",
    "iter_behaviours",
    "iter_syscalls",
    "iter_processes",
    "iter_dns_queries",
    "iter_http_requests",
    "iter_tcp_connections",
    "iter_udp_connections",
    "iter_network_threats",
    "iter_network_exfil_requests",
    "iter_network_endpoints",
    "iter_network_host_flows",
    "iter_network_configs",
    "iter_typed_credentials",
]


def _fake_rows(fake: FakeThreatZoneAPI, uuid: str) -> list[Any]:
    state = fake._states[uuid]
    page = _responses.build_indicators_response(
        state, level=None, category=None, pid=None, attack_code=None, page=1, page_size=100
    )
    return list(page.items)


def test_next_params_drops_the_path_and_keeps_repeated_keys() -> None:
    assert next_params(
        "/public-api/submissions/u1/indicators?page=2&pageSize=10&level=malicious&level=suspicious"
    ) == {"page": ["2"], "pageSize": ["10"], "level": ["malicious", "suspicious"]}


def test_next_params_keeps_blank_values() -> None:
    assert next_params("/submissions/u1/iocs?page=2&search=") == {"page": ["2"], "search": [""]}


def test_a_flat_array_body_raises() -> None:
    with pytest.raises(ThreatZoneError, match="Expected a list envelope"):
        envelope_page(httpx.Response(200, json=[{"id": 1}]))


def test_an_object_without_the_envelope_keys_raises() -> None:
    with pytest.raises(ThreatZoneError, match="Expected a list envelope"):
        envelope_page(httpx.Response(200, json={"items": [], "total": 0}))


def test_envelope_page_returns_the_body() -> None:
    body = {"items": [1], "total": 1, "page": 1, "pageSize": 10, "next": None}
    assert envelope_page(httpx.Response(200, json=body)) == body


def test_envelope_fields_are_required() -> None:
    with pytest.raises(ValidationError):
        IndicatorsResponse.model_validate({"items": [], "total": 0, "page": 1})


def test_list_envelope_reads_the_page_fields() -> None:
    page = ListEnvelope[DnsQuery].model_validate(
        {"items": [], "total": 0, "page": 1, "pageSize": 20, "next": None}
    )
    assert (page.total, page.page, page.page_size, page.next) == (0, 1, 20, None)


def test_list_envelope_parameter_is_gone() -> None:
    assert "list_envelope" not in inspect.signature(ThreatZone).parameters
    assert "list_envelope" not in inspect.signature(AsyncThreatZone).parameters


@pytest.mark.parametrize("name", ITER_METHODS)
def test_every_iter_method_exists_on_both_clients(name: str) -> None:
    assert callable(getattr(ThreatZone, name))
    assert inspect.isasyncgenfunction(getattr(AsyncThreatZone, name))


class TestIterSync:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
        self.fake, self.client = fake_api, sync_client
        self.uuid = fake_api.paged_uuid
        self.empty_uuid = fake_api.empty_uuid
        self.fake_rows = _fake_rows(fake_api, self.uuid)

    def test_the_paged_scenario_has_23_indicators(self) -> None:
        assert len(self.fake_rows) == 23

    def test_iter_indicators_reads_every_page(self) -> None:
        rows = list(self.client.iter_indicators(self.uuid, page_size=10))
        assert len(rows) == 23
        assert [r.id for r in rows] == [r.id for r in self.fake_rows]
        assert self.fake.requests_for("get_indicators") == 3

    def test_iter_follows_only_the_query_of_next(self) -> None:
        list(self.client.iter_indicators(self.uuid, level="malicious", page_size=10))
        sent = [
            request for request in self.fake.request_log if request.url.path.endswith("/indicators")
        ]
        assert sent[0].url.params["pageSize"] == "10"
        assert all(r.url.path == f"/public-api/submissions/{self.uuid}/indicators" for r in sent)
        assert all(r.url.params["level"] == "malicious" for r in sent)

    def test_iter_does_not_resend_the_original_filters(self) -> None:
        self.fake.force_next(f"/submissions/{self.uuid}/indicators?page=2&pageSize=10")
        with pytest.raises(ThreatZoneError, match="repeated"):
            list(self.client.iter_indicators(self.uuid, level="malicious", page_size=10))
        first, second = self.fake.request_log[-2:]
        assert first.url.params["level"] == "malicious"
        assert "level" not in second.url.params
        assert (second.url.params["page"], second.url.params["pageSize"]) == ("2", "10")

    def test_iter_stops_on_a_repeated_next(self) -> None:
        self.fake.force_next("/submissions/u1/indicators?page=2&pageSize=10")
        with pytest.raises(ThreatZoneError, match="repeated"):
            list(self.client.iter_indicators(self.uuid, page_size=10))

    def test_iter_keeps_the_sdk_path_for_a_next_with_the_server_prefix(self) -> None:
        self.fake.force_next(f"/public-api/submissions/{self.uuid}/indicators?page=2&pageSize=10")
        with pytest.raises(ThreatZoneError, match="repeated"):
            list(self.client.iter_indicators(self.uuid, page_size=10))
        sent = [r for r in self.fake.request_log if r.url.path.endswith("/indicators")]
        assert len(sent) == 2
        assert all(r.url.path == f"/public-api/submissions/{self.uuid}/indicators" for r in sent)
        assert sent[1].url.params["page"] == "2"

    def test_iter_on_an_empty_list_makes_one_request(self) -> None:
        assert list(self.client.iter_iocs(self.empty_uuid)) == []
        assert self.fake.requests_for("get_iocs") == 1

    def test_page_size_is_sent_as_pageSize(self) -> None:
        self.client.get_indicators(self.uuid, page_size=25)
        assert self.fake.last_request.url.params["pageSize"] == "25"
        assert "limit" not in self.fake.last_request.url.params

    def test_get_indicators_reads_the_envelope(self) -> None:
        page = self.client.get_indicators(self.uuid, page_size=10)
        assert (page.total, page.page, page.page_size) == (23, 1, 10)
        assert page.next == f"/public-api/submissions/{self.uuid}/indicators?pageSize=10&page=2"

    def test_network_lists_return_the_envelope(self) -> None:
        page = self.client.get_dns_queries(self.uuid)
        assert isinstance(page, ListEnvelope)
        assert page.total == len(page.items)
        assert page.next is None

    def test_iter_dns_queries_reads_every_row(self) -> None:
        expected = self.client.get_dns_queries(self.uuid).items
        assert list(self.client.iter_dns_queries(self.uuid, page_size=1)) == expected

    def test_iter_network_endpoints_reads_every_page(self) -> None:
        uuid = self.fake.default_uuid
        expected = self.client.get_network_endpoints(uuid).items
        first = self.client.get_network_endpoints(uuid, page_size=1)
        assert first.next is not None and "page=2" in first.next
        assert len(expected) > 1
        assert list(self.client.iter_network_endpoints(uuid, page_size=1)) == expected
        assert self.fake.requests_for("get_network_endpoints") == 2 + len(expected)

    def test_iter_submissions_reads_every_page(self) -> None:
        rows = list(self.client.iter_submissions(page_size=1))
        assert {row.uuid for row in rows} == {self.uuid, self.empty_uuid}
        assert self.fake.requests_for("list_submissions") == 2


class TestIterAsync:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone) -> None:
        self.fake, self.client = fake_api, async_client
        self.uuid = fake_api.paged_uuid
        self.empty_uuid = fake_api.empty_uuid
        self.fake_rows = _fake_rows(fake_api, self.uuid)

    async def test_iter_indicators_reads_every_page(self) -> None:
        rows = [row async for row in self.client.iter_indicators(self.uuid, page_size=10)]
        assert len(rows) == 23
        assert [r.id for r in rows] == [r.id for r in self.fake_rows]
        assert self.fake.requests_for("get_indicators") == 3

    async def test_iter_stops_on_a_repeated_next(self) -> None:
        self.fake.force_next("/submissions/u1/indicators?page=2&pageSize=10")
        with pytest.raises(ThreatZoneError, match="repeated"):
            [row async for row in self.client.iter_indicators(self.uuid, page_size=10)]

    async def test_iter_on_an_empty_list_makes_one_request(self) -> None:
        assert [row async for row in self.client.iter_iocs(self.empty_uuid)] == []
        assert self.fake.requests_for("get_iocs") == 1

    async def test_page_size_is_sent_as_pageSize(self) -> None:
        await self.client.get_indicators(self.uuid, page_size=25)
        assert self.fake.last_request.url.params["pageSize"] == "25"
        assert "limit" not in self.fake.last_request.url.params

    async def test_network_lists_return_the_envelope(self) -> None:
        page = await self.client.get_dns_queries(self.uuid)
        assert isinstance(page, ListEnvelope)
        assert page.total == len(page.items)

    async def test_iter_network_endpoints_reads_every_page(self) -> None:
        uuid = self.fake.default_uuid
        expected = (await self.client.get_network_endpoints(uuid)).items
        assert len(expected) > 1
        rows = [row async for row in self.client.iter_network_endpoints(uuid, page_size=1)]
        assert rows == expected
        assert self.fake.requests_for("get_network_endpoints") == 1 + len(expected)

    async def test_iter_dns_queries_reads_every_row(self) -> None:
        expected = (await self.client.get_dns_queries(self.uuid)).items
        assert [row async for row in self.client.iter_dns_queries(self.uuid, page_size=1)] == (
            expected
        )


class TestFakeHelpers:
    def test_last_request_raises_on_an_empty_log(self) -> None:
        with pytest.raises(LookupError):
            _ = FakeThreatZoneAPI().last_request

    def test_scenario_properties_seed_once_without_http(self) -> None:
        fake = FakeThreatZoneAPI()
        assert fake.default_uuid == fake.default_uuid
        assert fake.url_uuid != fake.default_uuid
        assert fake.paged_uuid != fake.empty_uuid
        assert fake.request_log == []

    def test_reset_clears_the_scenarios(self) -> None:
        fake = FakeThreatZoneAPI()
        first = fake.paged_uuid
        fake.reset()
        assert fake._states == {}
        assert fake.paged_uuid == first

    def test_requests_for_counts_by_route_name(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        sync_client.get_iocs(fake_api.default_uuid)
        sync_client.get_iocs(fake_api.default_uuid)
        assert fake_api.requests_for("get_iocs") == 2
        assert fake_api.requests_for("get_indicators") == 0

    def test_force_next_stays_until_reset(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        fake_api.force_next("/submissions/x/iocs?page=9")
        assert sync_client.get_iocs(fake_api.default_uuid).next == "/submissions/x/iocs?page=9"
        assert sync_client.get_iocs(fake_api.default_uuid).next == "/submissions/x/iocs?page=9"
        fake_api.reset()
        assert sync_client.get_iocs(fake_api.default_uuid).next is None


def _twin(name: str) -> str:
    return {
        "iter_submissions": "list_submissions",
        "iter_network_configs": "list_network_configs",
    }.get(name, name.replace("iter_", "get_", 1))


def _arguments(fake: FakeThreatZoneAPI, client: ThreatZone, name: str) -> tuple[Any, ...]:
    uuid = fake.default_uuid
    if name in ("iter_submissions", "iter_network_configs"):
        return ()
    if name == "iter_network_host_flows":
        return (uuid, client.get_network_endpoints(uuid).items[0].key)
    return (uuid,)


def _page_rows(page: Any) -> list[Any]:
    if isinstance(page, list):
        return page
    return list(page.flows if hasattr(page, "flows") else page.items)


@pytest.mark.parametrize("name", ITER_METHODS)
def test_every_iter_method_yields_the_rows_of_its_twin(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone, name: str
) -> None:
    args = _arguments(fake_api, sync_client, name)
    expected = _page_rows(getattr(sync_client, _twin(name))(*args))
    assert expected
    assert list(getattr(sync_client, name)(*args)) == expected


@pytest.mark.parametrize("name", ITER_METHODS)
async def test_every_async_iter_method_yields_the_rows_of_its_twin(
    fake_api: FakeThreatZoneAPI,
    sync_client: ThreatZone,
    async_client: AsyncThreatZone,
    name: str,
) -> None:
    args = _arguments(fake_api, sync_client, name)
    expected = _page_rows(await getattr(async_client, _twin(name))(*args))
    assert expected
    assert [row async for row in getattr(async_client, name)(*args)] == expected


@pytest.mark.parametrize("value", ["1", "0", "yes"])
def test_the_fake_ignores_the_envelope_parameter(fake_api: FakeThreatZoneAPI, value: str) -> None:
    uuid = fake_api.default_uuid
    with fake_api.as_httpx_client() as http:
        response = http.get(
            f"https://fake.threat.zone/public-api/submissions/{uuid}/iocs",
            params={"envelope": value},
            headers={"Authorization": "Bearer test-key"},
        )
    assert response.status_code == 200
    assert set(response.json()) >= {"items", "total", "page", "pageSize", "next"}

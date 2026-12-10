"""Request names, request types and fake answers of the final API contract."""

from __future__ import annotations

import inspect
import json
from typing import get_args
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from tests.conftest import RequestRecorder
from threatzone import (
    AsyncThreatZone,
    BadRequestError,
    PlanFeatureNotAllowedError,
    ThreatZone,
)
from threatzone.testing import FakeThreatZoneAPI, _responses
from threatzone.types import AiReportStatus, AiReportStatusFilter, ArtifactTypeFilter

_LIST_METHODS = ("list_submissions", "iter_submissions", "get_submission_metrics")


def _query(request: httpx.Request) -> dict[str, list[str]]:
    return parse_qs(request.url.query.decode())


def _form_fields(request: httpx.Request) -> dict[str, str]:
    content_type = request.headers["content-type"]
    boundary = content_type.split("boundary=")[1].encode()
    fields: dict[str, str] = {}
    for part in request.content.split(b"--" + boundary):
        head, _, value = part.partition(b"\r\n\r\n")
        marker = b'name="'
        if marker not in head or b"filename=" in head:
            continue
        name = head.split(marker)[1].split(b'"')[0].decode()
        fields[name] = value.rstrip(b"\r\n").decode()
    return fields


@pytest.mark.parametrize("client_class", [ThreatZone, AsyncThreatZone])
@pytest.mark.parametrize("method", _LIST_METHODS)
def test_list_methods_have_no_filename_keyword(client_class: type, method: str) -> None:
    assert "filename" not in inspect.signature(getattr(client_class, method)).parameters
    assert "search" in inspect.signature(getattr(client_class, method)).parameters


@pytest.mark.parametrize("client_class", [ThreatZone, AsyncThreatZone])
def test_host_flows_keywords(client_class: type) -> None:
    parameters = inspect.signature(client_class.get_network_host_flows).parameters
    assert "first" not in parameters
    assert {"page_size", "after"} <= set(parameters)


@pytest.mark.parametrize("client_class", [ThreatZone, AsyncThreatZone])
@pytest.mark.parametrize("method", ["get_network_endpoints", "search_syscalls"])
def test_page_keyword(client_class: type, method: str) -> None:
    assert inspect.signature(getattr(client_class, method)).parameters["page"].default is None


def test_ai_report_status_filter_is_the_server_list_enum() -> None:
    assert set(get_args(AiReportStatusFilter)) == {"in_progress", "completed", "failed", "stale"}
    assert "skipped_quota" in get_args(get_args(AiReportStatus)[0])


def test_artifact_type_filter_has_no_page_source() -> None:
    values = set(get_args(ArtifactTypeFilter))
    assert "page_source" not in values and "url" not in values
    assert len(values) == 15


class TestSyncRequests:
    def test_list_search_is_sent_as_search(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.client.list_submissions(search="invoice")
        query = _query(recorder.last)
        assert query["search"] == ["invoice"] and "filename" not in query

    def test_host_flows_send_page_size_and_after(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        recorder.client.get_network_host_flows(recorder.uuid, "c2.example", page_size=2)
        assert _query(recorder.last)["pageSize"] == ["2"]
        assert "first" not in _query(recorder.last)
        cursor = _responses.encode_host_flow_cursor(0)
        recorder.client.get_network_host_flows(recorder.uuid, "c2.example", after=cursor)
        assert _query(recorder.last)["after"] == [cursor]

    def test_iter_host_flows_sends_page_size(self, recorder: RequestRecorder[ThreatZone]) -> None:
        list(recorder.client.iter_network_host_flows(recorder.uuid, "c2.example", page_size=7))
        assert _query(recorder.requests[0])["pageSize"] == ["7"]
        assert "first" not in _query(recorder.requests[0])

    def test_disposition_is_one_value(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.client.get_url_analysis_indicators(recorder.url_uuid, disposition="contributing")
        assert _query(recorder.last)["disposition"] == ["contributing"]

    def test_endpoints_page_is_sent(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.client.get_network_endpoints(recorder.uuid, page=2)
        assert _query(recorder.last)["page"] == ["2"]

    def test_syscall_search_page_is_sent(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.client.search_syscalls(recorder.uuid, search="NtCreateFile", page=3)
        assert _query(recorder.last)["page"] == ["3"]

    @pytest.mark.parametrize("method", ["create_static_submission", "create_cdr_submission"])
    def test_static_and_cdr_send_metafields(
        self, method: str, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        getattr(recorder.client, method)(b"MZ", metafields={"extensionCheck": True, "x": None})
        assert json.loads(_form_fields(recorder.last)["metafields"]) == {"extensionCheck": True}

    def test_sandbox_configurations_take_numbers_and_null(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        configurations = {"sessionDurationSeconds": 120, "networkConfig": None, "preScript": "a"}
        recorder.client.create_sandbox_submission(b"MZ", configurations=configurations)
        assert json.loads(_form_fields(recorder.last)["configurations"]) == configurations

    def test_analyze_configurations_take_numbers_and_null(
        self, recorder: RequestRecorder[ThreatZone]
    ) -> None:
        configurations = {"sessionDurationSeconds": 60, "networkConfig": None}
        recorder.client.analyze_artifact(
            recorder.uuid, recorder.artifact_id, configurations=configurations
        )
        assert json.loads(recorder.last.content)["configurations"] == configurations


class TestAsyncRequests:
    async def test_async_list_search_is_sent_as_search(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        await async_recorder.client.list_submissions(search="invoice")
        query = _query(async_recorder.last)
        assert query["search"] == ["invoice"] and "filename" not in query

    async def test_async_host_flows_send_page_size_and_after(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        uuid = async_recorder.uuid
        cursor = _responses.encode_host_flow_cursor(0)
        await async_recorder.client.get_network_host_flows(
            uuid, "c2.example", page_size=2, after=cursor
        )
        query = _query(async_recorder.last)
        assert (query["pageSize"], query["after"]) == (["2"], [cursor])
        assert "first" not in query

    async def test_async_disposition_is_one_value(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        await async_recorder.client.get_url_analysis_indicators(
            async_recorder.url_uuid, disposition="suppressed"
        )
        assert _query(async_recorder.last)["disposition"] == ["suppressed"]

    async def test_async_endpoints_and_syscall_search_send_page(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        await async_recorder.client.get_network_endpoints(async_recorder.uuid, page=2)
        assert _query(async_recorder.last)["page"] == ["2"]
        await async_recorder.client.search_syscalls(
            async_recorder.uuid, search="NtCreateFile", page=3
        )
        assert _query(async_recorder.last)["page"] == ["3"]

    @pytest.mark.parametrize("method", ["create_static_submission", "create_cdr_submission"])
    async def test_async_static_and_cdr_send_metafields(
        self, method: str, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        await getattr(async_recorder.client, method)(b"MZ", metafields=[{"key": "a", "value": 1}])
        assert json.loads(_form_fields(async_recorder.last)["metafields"]) == {"a": 1}

    async def test_async_open_in_browser_configurations_take_numbers_and_null(
        self, async_recorder: RequestRecorder[AsyncThreatZone]
    ) -> None:
        configurations = {"sessionDurationSeconds": 90, "networkConfig": None}
        await async_recorder.client.create_open_in_browser_submission(
            "https://example.org", configurations=configurations
        )
        assert json.loads(async_recorder.last.content)["configurations"] == configurations


class TestFakeAnswers:
    @pytest.fixture(autouse=True)
    def _bind(self, fake_api: FakeThreatZoneAPI) -> None:
        self.fake = fake_api

    def _get(self, path: str) -> httpx.Response:
        with self.fake.as_httpx_client() as http:
            return http.get(path, headers={"Authorization": "Bearer test-key"})

    def _flows_path(self) -> str:
        uuid = self.fake.default_uuid
        state = self.fake._states[uuid]
        host = _responses.build_network_endpoints(state, page_size=1, page=None).items[0].key
        return f"/submissions/{uuid}/network/endpoints/{host}/flows"

    @pytest.mark.parametrize("name", ["pageSize", "first", "limit"])
    def test_host_flows_read_page_size_and_its_aliases(self, name: str) -> None:
        body = self._get(f"{self._flows_path()}?{name}=1").json()
        assert body["pageSize"] == 1

    def test_host_flows_next_carries_page_size_and_after(self) -> None:
        body = self._get(f"{self._flows_path()}?first=1&attribution=sample,sample_child").json()
        if body["next"] is None:
            pytest.skip("the endpoint has one flow")
        query = parse_qs(urlparse(body["next"]).query)
        assert query["pageSize"] == ["1"] and "after" in query
        assert "first" not in query and "limit" not in query
        assert query["attribution"] == ["sample,sample_child"]

    def test_disposition_comma_list_is_invalid_query_param(self) -> None:
        path = f"/submissions/{self.fake.url_uuid}/url-analysis/indicators"
        response = self._get(f"{path}?disposition=contributing,suppressed")
        body = response.json()
        assert (response.status_code, body["code"]) == (400, "INVALID_QUERY_PARAM")
        assert body["details"] == {"field": "disposition"}

    def test_bad_query_param_names_the_field(self) -> None:
        response = self._get(f"/submissions/{self.fake.default_uuid}/indicators?pageSize=x")
        assert response.json()["details"] == {"field": "pageSize"}


class TestScoredAtRoundTrip:
    @pytest.fixture(autouse=True)
    def _stored_form(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def stored(state: object) -> str:
            del state
            return "2026-11-12T09:30:00+00:00"

        monkeypatch.setattr(_responses, "url_analysis_scored_at", stored)

    def _ref(self, client: ThreatZone, uuid: str) -> tuple[str, str]:
        snapshot = client.get_url_analysis_indicators(uuid).snapshot
        assert snapshot is not None
        for indicator in snapshot.indicators:
            for ref in indicator.evidence_refs:
                if ref.available:
                    return indicator.id, ref.id
        raise AssertionError("no available evidence reference")

    def test_snapshot_keeps_the_server_text(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        snapshot = sync_client.get_url_analysis_indicators(fake_api.url_uuid).snapshot
        assert snapshot is not None
        assert snapshot.scored_at_text == "2026-11-12T09:30:00+00:00"
        assert snapshot.scored_at is not None and snapshot.scored_at.tzinfo is not None

    def test_evidence_without_selector_sends_the_server_text(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        indicator_id, ref_id = self._ref(sync_client, fake_api.url_uuid)
        evidence = sync_client.get_url_analysis_indicator_evidence(
            fake_api.url_uuid, indicator_id, ref_id
        )
        assert evidence.state == "available"
        assert _query(fake_api.last_request)["scoredAt"] == ["2026-11-12T09:30:00+00:00"]

    def test_evidence_with_the_snapshot_text_is_available(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.url_uuid
        snapshot = sync_client.get_url_analysis_indicators(uuid).snapshot
        assert snapshot is not None
        indicator_id, ref_id = self._ref(sync_client, uuid)
        evidence = sync_client.get_url_analysis_indicator_evidence(
            uuid,
            indicator_id,
            ref_id,
            revision=snapshot.revision,
            scored_at=snapshot.scored_at_text,
        )
        assert evidence.state == "available"

    async def test_async_evidence_without_selector_sends_the_server_text(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        uuid = fake_api.url_uuid
        snapshot = (await async_client.get_url_analysis_indicators(uuid)).snapshot
        assert snapshot is not None
        indicator_id = snapshot.indicators[0].id
        ref_ids = [ref.id for ref in snapshot.indicators[0].evidence_refs if ref.available]
        if not ref_ids:
            pytest.skip("the first indicator has no available reference")
        evidence = await async_client.get_url_analysis_indicator_evidence(
            uuid, indicator_id, ref_ids[0]
        )
        assert evidence.state == "available"


def test_bad_request_field_of_the_fake(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
) -> None:
    with pytest.raises(BadRequestError) as info:
        sync_client.get_indicators(fake_api.default_uuid, page_size=0)
    assert info.value.field == "pageSize"


def test_fake_plan_permission_refusal_names_the_feature(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
) -> None:
    fake_api.deny_download_report(fake_api.default_uuid)
    with pytest.raises(PlanFeatureNotAllowedError) as info:
        sync_client.download_archive(fake_api.default_uuid, parts=["raw-report"])
    assert (info.value.code, info.value.feature) == ("PLAN_FEATURE_NOT_ALLOWED", "downloadReport")


async def test_async_fake_stix_refusal_names_the_feature_and_field(
    fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
) -> None:
    fake_api.deny_stix_report(fake_api.default_uuid)
    with pytest.raises(PlanFeatureNotAllowedError) as info:
        await async_client.download_iocs(fake_api.default_uuid, format="stix")
    assert (info.value.feature, info.value.field) == ("stixReport", "format")

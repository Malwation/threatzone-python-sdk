"""Pytest fixtures for Threat.Zone Python SDK tests.

These fixtures hold *canonical* JSON payloads matching the Threat.Zone Public API
DTOs as of Phase 3 of the public-api rework. Every payload is what the SDK is
expected to receive on the wire.
"""

from __future__ import annotations

import json
import math
import types
import typing
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import datetime
from types import SimpleNamespace
from typing import Any, Generic, Literal, TypeVar

import httpx
import pytest
from pydantic import BaseModel

from threatzone import AsyncThreatZone, ThreatZone
from threatzone.testing import FakeThreatZoneAPI, _responses, scenarios

# ---------------------------------------------------------------------------
# Core fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_retry_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the waits between transport retries, so retry tests run fast."""

    async def _no_async_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr("threatzone._client._sleep", lambda _seconds: None)
    monkeypatch.setattr("threatzone._client._async_sleep", _no_async_sleep)


@pytest.fixture
def fake_api() -> Iterator[FakeThreatZoneAPI]:
    """Fresh ``FakeThreatZoneAPI`` for each test, reset on teardown."""
    fake = FakeThreatZoneAPI()
    yield fake
    fake.reset()


@pytest.fixture
def pages_of(fake_api: FakeThreatZoneAPI) -> Callable[[str], int]:
    """Return the number of pages that one ``iter_artifacts(uuid)`` call reads from the fake."""

    def count(uuid: str) -> int:
        total = _responses.build_artifacts_response(fake_api._states[uuid]).total
        return max(1, math.ceil(total / 100))

    return count


@pytest.fixture
def sync_client(fake_api: FakeThreatZoneAPI) -> Iterator[ThreatZone]:
    """Sync ``ThreatZone`` client wired to the fake transport."""
    client = ThreatZone(
        api_key="test-key",
        base_url="https://fake.threat.zone/public-api",
        http_client=fake_api.as_httpx_client(),
    )
    try:
        yield client
    finally:
        client.close()


@pytest.fixture
async def async_client(
    fake_api: FakeThreatZoneAPI,
) -> AsyncIterator[AsyncThreatZone]:
    """Async ``AsyncThreatZone`` client wired to the fake transport."""
    client = AsyncThreatZone(
        api_key="test-key",
        base_url="https://fake.threat.zone/public-api",
        http_client=fake_api.as_async_httpx_client(),
    )
    try:
        yield client
    finally:
        await client.close()


@pytest.fixture
def api_key() -> str:
    return "arrakis_2042"


@pytest.fixture
def base_url() -> str:
    return "https://test.threat.zone"


@pytest.fixture
def submission_uuid() -> str:
    return "11111111-2222-3333-4444-555555555555"


ResponseFactory = Callable[..., httpx.Response]


@pytest.fixture
def mock_response() -> ResponseFactory:
    """Helper for building httpx.Response instances in tests."""

    def _create(
        status_code: int = 200,
        json_data: Any = None,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        if json_data is not None:
            content = json.dumps(json_data).encode()
            headers = {**(headers or {}), "content-type": "application/json"}
        return httpx.Response(status_code=status_code, content=content, headers=headers or {})

    return _create


_RECORDER_BASE_URL = "https://test.threat.zone"
_ClientT = TypeVar("_ClientT", ThreatZone, AsyncThreatZone)


class RequestRecorder(Generic[_ClientT]):
    """A client on ``https://test.threat.zone`` whose ``MockTransport`` records every request
    and answers with the bodies of the fake API."""

    def __init__(
        self,
        fake: FakeThreatZoneAPI,
        client: _ClientT,
        requests: list[httpx.Request],
        answers: list[httpx.Response],
    ) -> None:
        self.fake = fake
        self.client = client
        self.requests = requests
        self._answers = answers

    def answer_next(self, status: int, body: dict[str, object]) -> None:
        """Answer the next request only with this status and JSON body."""
        self._answers.append(httpx.Response(status, json=body))

    @property
    def last(self) -> httpx.Request:
        """The last request that the client sent."""
        return self.requests[-1]

    @property
    def uuid(self) -> str:
        """UUID of a completed file submission of the fake."""
        return self.fake.default_uuid

    @property
    def artifact_id(self) -> str:
        """ID of the first artifact of ``uuid``."""
        return self.fake._states[self.uuid].artifact_ids[0]

    @property
    def url_uuid(self) -> str:
        """UUID of a completed URL submission of the fake."""
        return self.fake.url_uuid


def _recording_transport(
    fake: FakeThreatZoneAPI,
) -> tuple[httpx.MockTransport, list[httpx.Request], list[httpx.Response]]:
    requests: list[httpx.Request] = []
    answers: list[httpx.Response] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if answers:
            return answers.pop(0)
        return fake.as_transport().handle_request(request)

    return httpx.MockTransport(handle), requests, answers


@pytest.fixture
def recorder() -> Iterator[RequestRecorder[ThreatZone]]:
    """Sync ``RequestRecorder``."""
    fake = FakeThreatZoneAPI(base_url=_RECORDER_BASE_URL)
    transport, requests, answers = _recording_transport(fake)
    http_client = httpx.Client(transport=transport)
    client = ThreatZone(api_key="test-key", base_url=_RECORDER_BASE_URL, http_client=http_client)
    try:
        yield RequestRecorder(fake, client, requests, answers)
    finally:
        client.close()
        http_client.close()


@pytest.fixture
async def async_recorder() -> AsyncIterator[RequestRecorder[AsyncThreatZone]]:
    """Async ``RequestRecorder``."""
    fake = FakeThreatZoneAPI(base_url=_RECORDER_BASE_URL)
    transport, requests, answers = _recording_transport(fake)
    http_client = httpx.AsyncClient(transport=transport)
    client = AsyncThreatZone(
        api_key="test-key", base_url=_RECORDER_BASE_URL, http_client=http_client
    )
    try:
        yield RequestRecorder(fake, client, requests, answers)
    finally:
        await client.close()
        await http_client.aclose()


def _read_timeout(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("The read timed out.", request=request)


@pytest.fixture
def timeout_client() -> Iterator[ThreatZone]:
    """Sync client whose transport raises ``httpx.ReadTimeout`` on every request."""
    http_client = httpx.Client(transport=httpx.MockTransport(_read_timeout))
    client = ThreatZone(api_key="test-key", base_url=_RECORDER_BASE_URL, http_client=http_client)
    try:
        yield client
    finally:
        client.close()
        http_client.close()


@pytest.fixture
async def async_timeout_client() -> AsyncIterator[AsyncThreatZone]:
    """Async client whose transport raises ``httpx.ReadTimeout`` on every request."""
    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_read_timeout))
    client = AsyncThreatZone(
        api_key="test-key", base_url=_RECORDER_BASE_URL, http_client=http_client
    )
    try:
        yield client
    finally:
        await client.close()
        await http_client.aclose()


# ---------------------------------------------------------------------------
# /me payload (matches src/threatzone/types/me.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_user_info() -> dict[str, Any]:
    return {
        "userInfo": {
            "email": "feyd@harkonnen.com",
            "fullName": "Feyd Rautha",
            "workspace": {
                "name": "Harkonnens",
                "alias": "spice-maniacs",
                "private": False,
                "type": "personal",
            },
            "limitsCount": {
                "apiRequestCount": 50,
                "dailySubmissionCount": 10,
                "concurrentSubmissionCount": 2,
                "aiReportCount": 3,
                "aiReportResetsAt": "2026-10-15T00:00:00.000Z",
            },
        },
        "plan": {
            "planName": "Professional",
            "subsTime": "yearly",
            "fileLimits": {
                "extensions": [".exe", ".dll", ".pdf"],
                "fileSizeBytes": 104857600,
            },
            "submissionLimits": {
                "apiLimit": 1000,
                "dailyLimit": 100,
                "concurrentLimit": 10,
                "aiReportLimit": 20,
            },
            "permissions": {
                "downloadSample": True,
                "htmlReport": True,
                "stixReport": False,
                "pdfReport": True,
                "downloadReport": False,
                "aiReport": True,
            },
        },
        "modules": [
            {
                "moduleName": "cdr",
            }
        ],
    }


# ---------------------------------------------------------------------------
# /config payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_environments() -> list[dict[str, Any]]:
    return [
        {
            "key": "w10_x64",
            "name": "Windows 10 64-bit",
            "platform": "windows",
            "default": True,
            "active": True,
            "accessible": True,
        },
        {
            "key": "w11_x64",
            "name": "Windows 11 64-bit",
            "platform": "windows",
            "default": False,
            "active": True,
            "accessible": True,
        },
        {
            "key": "ubuntu_22",
            "name": "Ubuntu 22.04",
            "platform": "linux",
            "default": False,
            "active": True,
            "accessible": True,
        },
    ]


@pytest.fixture
def sample_network_config() -> dict[str, Any]:
    return {
        "id": "cfg1",
        "name": "Corp Proxy",
        "type": "proxy",
        "protocol": "socks5",
        "host": "1.2.3.4",
        "port": 1080,
        "username": "u",
        "hasConfigFile": False,
        "createdAt": "2026-06-01T00:00:00.000Z",
        "updatedAt": "2026-06-01T00:00:00.000Z",
    }


@pytest.fixture
def sample_metafields() -> dict[str, list[dict[str, Any]]]:
    return {
        "sandbox": [
            {
                "key": "timeout",
                "label": "Timeout",
                "description": "Analysis timeout in seconds",
                "type": "select",
                "default": 120,
                "active": True,
                "accessible": True,
                "options": [
                    {"value": 60, "label": "60 Seconds", "accessible": True},
                    {"value": 120, "label": "120 Seconds", "accessible": True},
                    {"value": 300, "label": "300 Seconds", "accessible": False},
                ],
            }
        ],
        "static": [],
        "cdr": [],
        "url_analysis": [],
        "open_in_browser": [
            {
                "key": "timeout",
                "label": "Browser Timeout",
                "description": "Browser execution timeout in seconds",
                "type": "number",
                "default": 120,
                "active": True,
                "accessible": True,
            }
        ],
    }


# ---------------------------------------------------------------------------
# Submissions payloads (matches src/threatzone/types/submissions.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_submission_created() -> dict[str, Any]:
    return {
        "uuid": "sub-new-123",
        "message": "Submission created successfully",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }


@pytest.fixture
def sample_report_status_completed() -> dict[str, Any]:
    return {
        "type": "dynamic",
        "status": "completed",
        "level": "malicious",
        "score": 95,
        "format": "v2",
        "durationSeconds": 0.2,
        "operatingSystem": {"name": "Windows 10", "platform": "windows"},
    }


@pytest.fixture
def sample_report_status_in_progress() -> dict[str, Any]:
    return {
        "type": "dynamic",
        "status": "in_progress",
        "level": None,
        "score": None,
        "durationSeconds": None,
    }


@pytest.fixture
def sample_submission_overview() -> dict[str, Any]:
    return {
        "status": "completed",
        "jobs": {"total": 3, "succeeded": 2, "failed": 0, "skipped": 1, "finished": 3},
    }


@pytest.fixture
def sample_indicators_rollup() -> dict[str, Any]:
    return {
        "levels": {"malicious": 5, "suspicious": 3, "benign": 2},
        "artifactCount": 7,
    }


@pytest.fixture
def sample_submission_list_item(
    sample_report_status_completed: dict[str, Any],
    sample_submission_overview: dict[str, Any],
    sample_indicators_rollup: dict[str, Any],
) -> dict[str, Any]:
    return {
        "uuid": "sub-789",
        "filename": "test.exe",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "level": "malicious",
        "type": "file",
        "private": False,
        "tags": [{"type": "malware", "value": "trojan"}],
        "reports": [sample_report_status_completed],
        "mimeType": "application/octet-stream",
        "sizeBytes": 1024,
        "overview": sample_submission_overview,
        "indicators": sample_indicators_rollup,
        "createdAt": "2024-01-15T10:30:00Z",
        "lifecycle": "done",
    }


@pytest.fixture
def sample_paginated_submissions(
    sample_submission_list_item: dict[str, Any],
) -> dict[str, Any]:
    return {
        "items": [sample_submission_list_item],
        "total": 1,
        "page": 1,
        "pageSize": 20,
        "next": None,
    }


@pytest.fixture
def sample_submission(
    sample_report_status_completed: dict[str, Any],
    sample_submission_overview: dict[str, Any],
    sample_indicators_rollup: dict[str, Any],
) -> dict[str, Any]:
    static_completed = {
        "type": "static",
        "status": "completed",
        "level": "suspicious",
        "score": 70,
    }
    return {
        "uuid": "sub-789",
        "type": "file",
        "url": None,
        "hashes": {
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
        "file": {
            "name": "test.exe",
            "sizeBytes": 1024,
            "mimeType": "application/octet-stream",
            "isMimetypeChecked": True,
            "entrypoint": None,
            "source": {"type": "upload", "url": None},
        },
        "level": "malicious",
        "score": 78.5,
        "family": "Sheetrat",
        "private": False,
        "tags": [{"type": "malware", "value": "trojan"}],
        "reports": [sample_report_status_completed, static_completed],
        "overview": sample_submission_overview,
        "indicators": sample_indicators_rollup,
        "mitreTechniques": ["T1547.001", "T1071.001"],
        "createdAt": "2024-01-15T10:30:00Z",
        "updatedAt": "2024-01-15T11:00:00Z",
        "lifecycle": "done",
        "finalized": True,
        "finalizedAt": "2024-01-15T11:00:00Z",
    }


@pytest.fixture
def sample_score_breakdown() -> dict[str, Any]:
    return {
        "level": "malicious",
        "score": 78.5,
        "cap": 95,
        "contributors": [
            {
                "source": "dynamic_scan",
                "title": "Deletes volume shadow copies",
                "score": 95,
                "level": "malicious",
            },
            {
                "source": "static_scan",
                "title": "Packed executable",
                "score": 62.5,
                "level": "suspicious",
            },
        ],
    }


@pytest.fixture
def sample_submission_detail(
    sample_submission: dict[str, Any],
    sample_score_breakdown: dict[str, Any],
) -> dict[str, Any]:
    reports = [dict(report) for report in sample_submission["reports"]]
    reports[0]["metafields"] = {
        "work_path": {"value": "desktop", "label": "Desktop"},
        "dump_collector": {"value": True, "label": "Enabled"},
    }
    reports[1]["metafields"] = None
    return {
        **sample_submission,
        "file": {
            **sample_submission["file"],
            "history": {
                "filenames": ["test.exe", "invoice.exe"],
                "lastReceivedAt": "2024-06-15T10:30:00.000Z",
            },
        },
        "tags": [
            {"type": "malware", "value": "trojan", "origins": ["yara"], "author": "system"},
            {"type": "campaign", "value": "q3", "origins": [], "author": "user"},
        ],
        "reports": reports,
        "overview": {**sample_submission["overview"], "durationSeconds": 42.7},
        "scoreBreakdown": sample_score_breakdown,
    }


# ---------------------------------------------------------------------------
# Indicators surface payloads (matches src/threatzone/types/indicators.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_indicator_levels() -> dict[str, int]:
    return {"malicious": 5, "suspicious": 3, "benign": 2}


@pytest.fixture
def sample_indicator() -> dict[str, Any]:
    return {
        "id": "ind-1",
        "name": "Creates persistence",
        "description": "Creates registry key for persistence",
        "category": ["evasion", "persistence"],
        "level": "malicious",
        "score": 80,
        "pids": [1234, 5678],
        "attackCodes": ["T1547.001"],
        "eventIds": [42, 43],
        "syscallLineNumbers": [12, 100],
    }


@pytest.fixture
def sample_indicator_v2(sample_indicator: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_indicator,
        "pidGens": [1, 2],
        "whyThisLevel": "The write and the resume came from the same process.",
        "notObserved": ["No network connection from svchost.exe"],
        "outcome": "svchost.exe ran the injected code.",
        "scoreNote": "Score: base 90 x confidence 1.05 = 95 (cap 95).",
        "related": [
            {
                "eventId": 1024,
                "text": "word.exe wrote C:\\Users\\analyst\\AppData\\Local\\Temp\\a.dll",
            },
            {
                "eventId": None,
                "text": "svchost.exe resumed",
            },
        ],
        "actor": {
            "image": "word.exe",
            "pid": 3448,
            "pidGen": 1,
            "lineage": "explorer.exe > word.exe",
        },
        "target": {"kind": "process", "value": "svchost.exe"},
        "tOffsetSeconds": 4.2,
        "spanSeconds": 1.5,
        "occurrences": 3,
    }


@pytest.fixture
def sample_overview_indicator(sample_indicator: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_indicator,
        "id": "",
        "category": ["dynamic_scan"],
        "artifacts": ["507f1f77bcf86cd799439015"],
        "dynamicIndicatorId": "507f1f77bcf86cd799439011",
    }


@pytest.fixture
def sample_indicators_response(
    sample_indicator: dict[str, Any],
    sample_indicator_levels: dict[str, int],
) -> dict[str, Any]:
    return {
        "items": [sample_indicator],
        "total": 1,
        "page": 1,
        "pageSize": 20,
        "next": None,
        "levels": sample_indicator_levels,
    }


@pytest.fixture
def sample_ioc() -> dict[str, Any]:
    return {
        "type": "domain",
        "value": "malware.example.com",
        "artifacts": ["art-1"],
    }


@pytest.fixture
def sample_iocs_response(sample_ioc: dict[str, Any]) -> dict[str, Any]:
    return {"items": [sample_ioc], "total": 1, "page": 1, "pageSize": 20, "next": None}


@pytest.fixture
def sample_yara_rule() -> dict[str, Any]:
    return {
        "rule": "Trojan_Generic",
        "level": "malicious",
        "tag": "malicious",
        "family": None,
        "artifacts": ["art-1", "art-2"],
    }


@pytest.fixture
def sample_yara_rules_response(sample_yara_rule: dict[str, Any]) -> dict[str, Any]:
    return {"items": [sample_yara_rule], "total": 1, "page": 1, "pageSize": 20, "next": None}


@pytest.fixture
def sample_extracted_config() -> dict[str, Any]:
    return {
        "family": "AgentTesla",
        "configHash": "b14a0d48c182116e877a7449f81afd6328b23a3832053c554e040c962e31fffb",
        "config": {"c2": "http://evil.com", "version": "1.0"},
        "c2s": ["http://evil.com"],
        "c2Details": [
            {"raw": "http://evil.com", "host": "evil.com", "port": None, "url": "http://evil.com"}
        ],
        "artifacts": ["art-1"],
    }


@pytest.fixture
def sample_extracted_configs_response(
    sample_extracted_config: dict[str, Any],
) -> dict[str, Any]:
    return {"items": [sample_extracted_config], "total": 1, "page": 1, "pageSize": 1, "next": None}


@pytest.fixture
def sample_artifact() -> dict[str, Any]:
    return {
        "id": "art-1",
        "filename": "dropped.dll",
        "sizeBytes": 2048,
        "type": "sample",
        "source": "memory",
        "hashes": {
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        },
        "tags": ["dropper"],
    }


@pytest.fixture
def sample_artifacts_response(sample_artifact: dict[str, Any]) -> dict[str, Any]:
    return {"items": [sample_artifact], "total": 1, "page": 1, "pageSize": 1, "next": None}


@pytest.fixture
def sample_artifact_v2(sample_artifact: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_artifact,
        "id": "507f1f77bcf86cd799439015",
        "source": "dynamic_report",
        "analysisStatus": "skipped",
        "analysisTrigger": "auto",
        "analysisReason": "Artifact exceeds the maximum file size supported for engine analysis.",
        "downloadLink": (
            "/public-api/submissions/a1b2c3d4-e5f6-7890-abcd-ef1234567890"
            "/download/artifact/507f1f77bcf86cd799439015"
        ),
    }


@pytest.fixture
def sample_artifact_jobs_response() -> dict[str, Any]:
    return {
        "items": [
            {"engineType": "static_scan", "status": "success", "errorCode": None},
            {"engineType": "ioc_extractor", "status": "failed", "errorCode": "JOB_DEAD_LETTERED"},
            {"engineType": "config_extractor", "status": "skipped", "errorCode": "JOB_SKIPPED"},
        ],
        "total": 3,
        "page": 1,
        "pageSize": 3,
        "next": None,
    }


@pytest.fixture
def all_artifact_types() -> list[str]:
    return [
        "sample",
        "compressed_file_entry",
        "malware_config",
        "memory_dump",
        "file_dump",
        "pcap",
        "deobfuscated_code",
        "process_dump",
        "unpacked_file",
        "yara_rule",
        "unknown",
        "downloaded_file",
        "page_source",
    ]


@pytest.fixture
def sample_overview_summary() -> dict[str, Any]:
    return {
        "score": 84.0,
        "family": "Sheetrat",
        "indicators": {
            "total": 10,
            "levels": {"malicious": 5, "suspicious": 3, "benign": 2},
        },
        "behaviorEventCount": 200,
        "syscallCount": 1500,
        "iocCount": 25,
        "yaraRuleCount": 5,
        "configCount": 2,
        "artifactCount": 7,
        "mitreTechniqueCount": 4,
        "network": {
            "dnsCount": 15,
            "httpCount": 42,
            "tcpCount": 30,
            "udpCount": 5,
            "threatCount": 3,
        },
    }


# ---------------------------------------------------------------------------
# Network payloads (matches src/threatzone/types/network.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_network_summary() -> dict[str, Any]:
    return {
        "dnsCount": 15,
        "httpCount": 42,
        "tcpCount": 30,
        "udpCount": 5,
        "threatCount": 3,
        "pcapAvailable": True,
    }


@pytest.fixture
def sample_dns_query() -> dict[str, Any]:
    return {
        "id": "dns-1",
        "host": "malware.example.com",
        "type": "A",
        "rcode": "NOERROR",
        "records": ["192.168.1.100"],
        "timeshiftSeconds": 1.234,
    }


@pytest.fixture
def sample_dns_queries(sample_dns_query: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_dns_query, {**sample_dns_query, "id": "dns-2", "host": "c2.example.com"}]


@pytest.fixture
def sample_http_request() -> dict[str, Any]:
    return {
        "id": "http-1",
        "host": "malware.example.com",
        "ip": "192.168.1.100",
        "port": 80,
        "country": "US",
    }


@pytest.fixture
def sample_http_requests(sample_http_request: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_http_request]


@pytest.fixture
def sample_tcp_connection() -> dict[str, Any]:
    return {
        "id": "tcp-1",
        "protocol": "tcp",
        "destinationIp": "8.8.8.8",
        "destinationPort": 443,
        "domain": "dns.google",
        "asn": "AS15169",
        "country": "US",
        "packets": {"sent": 10, "received": 12, "empty": False},
        "timeshiftSeconds": 0.5,
    }


@pytest.fixture
def sample_tcp_connections(sample_tcp_connection: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_tcp_connection]


@pytest.fixture
def sample_udp_connection() -> dict[str, Any]:
    return {
        "id": "udp-1",
        "protocol": "udp",
        "destinationIp": "8.8.4.4",
        "destinationPort": 53,
        "domain": "dns.google",
        "asn": "AS15169",
        "country": "US",
        "packets": {"sent": 1, "received": 1, "empty": False},
        "timeshiftSeconds": 0.1,
    }


@pytest.fixture
def sample_udp_connections(sample_udp_connection: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_udp_connection]


@pytest.fixture
def sample_network_threat() -> dict[str, Any]:
    return {
        "signature": "ET MALWARE Trojan Communication",
        "description": "Suricata alert",
        "severity": "high",
        "protocol": "tcp",
        "appProto": "TLS",
        "destinationIp": "1.2.3.4",
        "destinationPort": 443,
        "timeshiftSeconds": 2.5,
        "details": {"sid": 2024001, "rev": 3},
        "tls": {
            "version": "TLS 1.2",
            "sni": "evil.com",
            "ja3Hash": "abc123",
            "ja3sHash": "def456",
            "ja3String": "771,4865-4866-4867",
            "ja3sString": "771,4865",
        },
    }


@pytest.fixture
def sample_network_threats(sample_network_threat: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_network_threat]


def _source_counts(sample: int) -> dict[str, int]:
    return {"sample": sample, "sampleChild": 1, "sensorOnly": 0, "windowsBackground": 2}


@pytest.fixture
def sample_network_summary_full(sample_network_summary: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_network_summary,
        "httpsPcapAvailable": True,
        "hasHttpsInspection": True,
        "unattributedPcapAvailable": False,
        "attributionCounts": {
            "dns": _source_counts(15),
            "http": _source_counts(42),
            "tcp": _source_counts(30),
            "udp": _source_counts(5),
            "threats": _source_counts(3),
        },
        "unattributedCounts": {"dns": 2, "http": 1, "tcp": 3, "udp": 0, "threats": 1},
        "submissionOnlyAlerts": {
            "scope": "These alerts are not linked to a process of the run.",
            "source": "A scan of the full network capture made these alerts after the run ended.",
            "total": 3,
            "omitted": 2,
            "rows": [
                {
                    "lineNumber": 812,
                    "sid": 2034567,
                    "signature": "ET MALWARE Cobalt Strike Beacon",
                    "severity": 1,
                    "protocol": "tcp",
                    "sourceIp": "192.0.2.86",
                    "destinationIp": "192.0.2.10",
                }
            ],
        },
    }


@pytest.fixture
def sample_tcp_connection_full(sample_tcp_connection: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_tcp_connection,
        "sourceIp": "192.0.2.86",
        "sourcePort": 49712,
        "ptrDomain": "server-10.hosting.example.net",
        "appProto": "tls",
        "hostname": "dns.google",
        "pktsToServer": 14,
        "pktsToClient": 11,
        "bytesToServer": 1832,
        "bytesToClient": 6120,
        "packetsTotal": 25,
        "packetsOmitted": 0,
    }


@pytest.fixture
def sample_network_threat_full(sample_network_threat: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_network_threat,
        "priority": 1,
        "sourceIp": "192.0.2.86",
        "sourcePort": 49712,
    }


@pytest.fixture
def sample_http_request_packets() -> dict[str, Any]:
    return {
        "items": [
            {
                "timeshiftSeconds": 3.21,
                "url": "http://malware-c2.example.com/gate.php",
                "method": "POST",
                "destinationIp": "192.0.2.10",
                "destinationPort": 80,
                "portKnown": True,
                "headers": {"Host": "malware-c2.example.com"},
                "body": {
                    "trimmed": False,
                    "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    "md5": None,
                    "sha1": None,
                    "ssdeep": None,
                    "data": "dGVzdA==",
                },
                "response": {
                    "timeshiftSeconds": 3.42,
                    "destinationIp": "192.0.2.86",
                    "destinationPort": 49712,
                    "headers": {"Content-Type": "text/html"},
                    "statusCode": 200,
                    "body": None,
                },
            }
        ],
        "truncated": False,
        "sourceScope": None,
        "total": 1,
        "page": 1,
        "pageSize": 1,
        "next": None,
    }


@pytest.fixture
def sample_tcp_connection_packets() -> dict[str, Any]:
    return {
        "protocol": "tcp",
        "sourceIp": "192.0.2.86",
        "sourcePort": 49712,
        "destinationIp": "192.0.2.10",
        "destinationPort": 443,
        "items": [
            {
                "type": "send",
                "data": {
                    "trimmed": True,
                    "sha256": None,
                    "md5": None,
                    "sha1": None,
                    "ssdeep": None,
                    "data": "FgMBAAE=",
                },
            },
            {"type": "receive", "data": None},
        ],
        "truncated": True,
        "sourceScope": "sample_attributed",
        "total": 2,
        "page": 1,
        "pageSize": 2,
        "next": None,
    }


@pytest.fixture
def sample_network_endpoints() -> dict[str, Any]:
    return {
        "items": [
            {
                "key": "malware-c2.example.com",
                "host": "malware-c2.example.com",
                "ips": ["192.0.2.10"],
                "ports": [443],
                "protocols": ["DNS", "TLS"],
                "source": "sample",
                "firstTimeshiftMs": 1.25,
                "lastTimeshiftMs": 12.5,
                "requestCount": 14,
                "alertCount": 1,
                "processIds": [1924],
                "attributionNote": None,
            }
        ],
        "total": 42,
        "page": 1,
        "pageSize": 1,
        "next": None,
        "truncated": False,
    }


@pytest.fixture
def sample_network_host_flows() -> dict[str, Any]:
    return {
        "totals": {"dnsQueries": 2, "httpRequests": 3, "tcpFlows": 2, "udpFlows": 0},
        "alerts": [
            {
                "signature": "ET MALWARE Test beacon",
                "severity": 1,
                "count": 3,
                "firstTimeshiftMs": 2.5,
            }
        ],
        "truncated": False,
        "items": [
            {
                "protocol": "http",
                "remoteIp": "192.0.2.10",
                "remotePort": 80,
                "localPort": None,
                "count": 3,
                "bytesSent": None,
                "bytesReceived": None,
                "firstTimeshiftMs": 3.21,
                "lastTimeshiftMs": 9.5,
                "processIds": [1924],
                "methods": [{"method": "POST", "count": 3}],
                "samplePaths": ["http://malware-c2.example.com/gate.php"],
            }
        ],
        "total": None,
        "page": 1,
        "pageSize": 1,
        "next": "/public-api/submissions/sub-789/network/endpoints/malware-c2.example.com/flows?first=1&after=aGYxOjI",
    }


# ---------------------------------------------------------------------------
# Processes payloads (matches src/threatzone/types/processes.py)
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_process() -> dict[str, Any]:
    return {
        "pid": 1234,
        "ppid": 1,
        "name": "evil.exe",
        "cmd": "C:\\evil.exe --bad",
        "cwd": "C:\\Users\\victim",
        "network": {
            "items": [{"ip": "1.2.3.4", "port": 443, "protocol": "tcp"}],
            "count": 1,
        },
        "events": {
            "items": [{"type": "file", "path": "C:\\evil.dll", "mode": "create"}],
            "count": 1,
        },
    }


@pytest.fixture
def sample_processes_response(sample_process: dict[str, Any]) -> dict[str, Any]:
    return {"items": [sample_process], "total": 1, "page": 1, "pageSize": 1, "next": None}


@pytest.fixture
def sample_process_tree_response() -> dict[str, Any]:
    return {
        "nodes": [
            {
                "pid": 1234,
                "ppid": 1,
                "name": "evil.exe",
                "cmd": "C:\\evil.exe",
                "children": [
                    {
                        "pid": 5678,
                        "ppid": 1234,
                        "name": "child.exe",
                        "cmd": "child.exe arg",
                        "children": [],
                    }
                ],
            }
        ]
    }


# ---------------------------------------------------------------------------
# Kill chain payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_killchain() -> dict[str, Any]:
    """A Windows V2 kill chain, as in the public API docs."""
    return {
        "dumpCollectorEnabled": True,
        "artifactInventoryCoverage": {
            "sourceStatus": "available",
            "sourceError": None,
            "unretainedRowsOmitted": 0,
        },
        "createdProcesses": [
            {
                "pid": 1508,
                "pidGen": 4,
                "origin": "sample",
                "ppid": 800,
                "name": "payload.exe",
                "image": "C:\\Users\\analyst\\Desktop\\payload.exe",
                "cmd": "payload.exe --install",
                "method": "NtCreateUserProcess",
                "cwd": "C:\\Users\\Public",
                "startedAt": "2026-09-25T22:44:39.550Z",
                "exitedAt": "2026-09-25T22:44:44.100Z",
                "events": {
                    "items": [
                        {
                            "type": "file",
                            "path": "C:\\Users\\analyst\\AppData\\Local\\Temp\\payload.dll",
                            "mode": "create",
                        }
                    ],
                    "count": 87,
                },
                "network": {
                    "items": [{"ip": "192.0.2.10", "port": 443, "protocol": "tcp"}],
                    "count": 12,
                },
            }
        ],
        "droppedFiles": [
            {
                "process": {
                    "pid": 1508,
                    "pidGen": 4,
                    "name": "payload.exe",
                    "image": "C:\\Users\\analyst\\Desktop\\payload.exe",
                    "cwd": None,
                },
                "files": [
                    {
                        "path": "C:\\Users\\analyst\\AppData\\Local\\Temp\\payload.dll",
                        "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                        "sizeBytes": 24576,
                        "droppedAt": "2026-09-25T22:44:40.200Z",
                        "artifactId": "65f0aa000000000000000001",
                        "analysisStatus": "analyzed",
                        "analysisReason": None,
                        "retention": "retained",
                        "retentionDetail": None,
                        "pidGen": 4,
                        "eventSeq": 1182,
                    }
                ],
            }
        ],
        "memDumps": [
            {
                "process": {
                    "pid": 2244,
                    "pidGen": None,
                    "name": "rundll32.exe",
                    "image": "C:\\Windows\\System32\\rundll32.exe",
                    "cwd": None,
                },
                "regions": [
                    {
                        "offsetStart": "0x400000",
                        "offsetEnd": "0x401000",
                        "dumps": [
                            {
                                "fileName": "C:\\dumps\\2244_0x400000.dmp",
                                "sha256": (
                                    "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752"
                                ),
                                "sizeBytes": 4096,
                                "dumpedAt": "2026-09-25T22:44:41.000Z",
                                "artifactId": "65f0aa000000000000000002",
                                "analysisStatus": "not_analyzed",
                                "analysisReason": None,
                            }
                        ],
                    }
                ],
            }
        ],
    }


@pytest.fixture
def sample_killchain_v1() -> dict[str, Any]:
    """A kill chain of an old V1 report: no times, no V2 file fields, no inventory."""
    return {
        "dumpCollectorEnabled": False,
        "createdProcesses": [
            {
                "pid": 1234,
                "ppid": 1,
                "events": {"items": [], "count": 0},
                "network": {"items": [], "count": 0},
            }
        ],
        "droppedFiles": [
            {
                "process": {
                    "pid": 1234,
                    "pidGen": None,
                    "name": "evil.exe",
                    "image": "C:\\evil.exe",
                    "cwd": None,
                },
                "files": [{"path": "C:\\evil.dll", "analysisStatus": "not_applicable"}],
            }
        ],
        "memDumps": [],
    }


# ---------------------------------------------------------------------------
# Behaviours / syscalls payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_behaviour_event() -> dict[str, Any]:
    return {
        "type": "file",
        "process": {"pid": 1234, "pidGen": None, "name": "evil.exe", "image": None, "cwd": None},
        "ppid": 1,
        "operation": "create",
        "eventId": 42,
        "eventCount": 1,
        "syscallLineNumber": 100,
        "timestamp": 1700000000,
        "details": {"path": "C:\\evil.dll", "size": 4096},
    }


@pytest.fixture
def sample_behaviours_response(
    sample_behaviour_event: dict[str, Any],
) -> dict[str, Any]:
    return {
        "items": [sample_behaviour_event],
        "total": 1,
        "page": 1,
        "pageSize": 100,
        "next": None,
    }


@pytest.fixture
def sample_syscalls_response() -> dict[str, Any]:
    return {
        "items": ["00:00:01 NtCreateFile()", "00:00:02 NtWriteFile()"],
        "total": 2,
        "page": 1,
        "pageSize": 500,
        "next": None,
    }


@pytest.fixture
def sample_windows_v2_process(sample_process: dict[str, Any]) -> dict[str, Any]:
    return {
        **sample_process,
        "pidGen": 4,
        "origin": "sample",
        "image": "C:\\Users\\victim\\evil.exe",
        "method": "NtCreateUserProcess",
        "startedAt": "2026-09-25T22:44:39.550Z",
        "exitedAt": "2026-09-25T22:44:44.100Z",
    }


@pytest.fixture
def sample_indexed_behaviours_response(
    sample_behaviour_event: dict[str, Any],
) -> dict[str, Any]:
    return {
        "items": [
            {
                **sample_behaviour_event,
                "process": {**sample_behaviour_event["process"], "pidGen": 0},
                "subject": "C:\\evil.dll",
                "details": {"path": "C:\\evil.dll", "status": "success"},
            }
        ],
        "total": 1,
        "page": 1,
        "pageSize": 100,
        "next": None,
        "sortedBy": "time",
        "manyProcessesMatch": False,
    }


@pytest.fixture
def sample_behaviour_summary_response() -> dict[str, Any]:
    return {
        "total": 1337,
        "firstTimestamp": 1712345678.901,
        "lastTimestamp": 1712345790.5,
        "byType": [{"value": "registry", "count": 900}, {"value": "file", "count": 437}],
        "byOperation": [{"value": "RegSetValue", "count": 42}],
        "byProcess": [
            {
                "process": {
                    "pid": 1508,
                    "pidGen": None,
                    "name": "payload.exe",
                    "image": None,
                    "cwd": None,
                },
                "count": 420,
                "firstTimestamp": 1712345678.901,
                "lastTimestamp": None,
            }
        ],
        "exits": [{"pid": 1508, "eventId": 2048, "status": None}],
    }


@pytest.fixture
def sample_behaviour_facets_response() -> dict[str, Any]:
    return {
        "items": [{"value": "RegSetValue", "count": 42}, {"value": "WriteFile", "count": 7}],
        "complete": False,
        "scannedRows": 250000,
        "total": 2,
        "page": 1,
        "pageSize": 2,
        "next": None,
    }


@pytest.fixture
def sample_syscall_search_response() -> dict[str, Any]:
    return {
        "scannedTo": 3000,
        "totalCount": 1500000,
        "done": False,
        "truncated": False,
        "busy": False,
        "retryAfterSeconds": None,
        "items": [
            {
                "line": 3000,
                "raw": "ntdll!NtCreateFile(FileHandle=0x0, Status=0xC0000034) "
                "// Process Name:a.exe PID:3568 TID:4100",
            }
        ],
        "total": None,
        "page": 1,
        "pageSize": 200,
        "next": "/public-api/submissions/sub-789/syscalls/search?search=NtCreateFile&afterLine=3000&page=2&pageSize=200",
    }


# ---------------------------------------------------------------------------
# CDR / static-scan / signature-check payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_cdr_response() -> dict[str, Any]:
    return {
        "submission": "uuid-1",
        "status": "completed",
        "sanitized": ["doc.pdf"],
        "removed": ["macro1"],
        "sanitizedFileInfo": {
            "description": "Sanitized",
            "fileType": "PDF",
            "sizeBytes": 1024,
            "sha256": "ab" * 32,
            "name": "doc.pdf",
            "details": [{"name": "macro", "action": "removed", "data": None}],
        },
        "elapsedSeconds": 43.0,
    }


@pytest.fixture
def sample_static_scan_response() -> dict[str, Any]:
    return {
        "submission": "uuid-1",
        "status": "completed",
        "format": "exe",
        "level": "malicious",
        "score": 92.0,
        "fileInfo": {
            "md5": "a" * 32,
            "sha1": "b" * 40,
            "sha256": "c" * 64,
            "ssdeep": "x",
            "mimeType": "application/x-dosexec",
            "fileType": "PE32",
            "entropy": 7.1,
            "sizeBytes": 1048576,
        },
        "strings": {"totalCount": 1234},
        "dieResults": [{"name": "PE", "string": "PE32", "type": "exe", "version": None}],
        "analysisTimeSeconds": 2.0,
        "imports": {
            "files": ["kernel32.dll"],
            "entries": [
                {
                    "address": "0x402000",
                    "name": "VirtualAlloc",
                    "blacklist": True,
                    "filename": "kernel32.dll",
                }
            ],
        },
        "peExeSections": [{"name": ".text", "entropy": 6.5}],
    }


@pytest.fixture
def sample_cdr_nested_response(sample_cdr_response: dict[str, Any]) -> dict[str, Any]:
    sample_cdr_response["sanitizedFileInfo"]["details"] = [
        {
            "name": "Archive member",
            "action": "sanitized",
            "data": None,
            "count": 2,
            "sha256": ["cd" * 32],
            "description": "Inner document",
            "fileName": "invoice.docx",
            "details": [
                {
                    "name": "Macros",
                    "action": "removed",
                    "data": ["AutoOpen"],
                    "count": 1,
                    "sha256": None,
                    "description": "VBA macros",
                    "fileName": None,
                    "details": [],
                }
            ],
        }
    ]
    return sample_cdr_response


@pytest.fixture
def sample_static_scan_onenote_response() -> dict[str, Any]:
    return {
        "submission": "uuid-1",
        "status": "completed",
        "format": "onenote",
        "level": "malicious",
        "score": 88.0,
        "fileInfo": {
            "md5": "a" * 32,
            "sha1": "b" * 40,
            "sha256": "c" * 64,
            "ssdeep": "x",
            "mimeType": "application/onenote",
            "fileType": "OneNote",
            "entropy": 5.2,
            "sizeBytes": 204800,
            "realFilename": "notepad.exe",
            "realSha256": "d" * 64,
        },
        "strings": {"totalCount": 12},
        "dieResults": [],
        "analysisTimeSeconds": 3.0,
        "oneNoteEmbeddedFiles": [
            {
                "name": "click_me.exe",
                "sizeBytes": 204800,
                "type": "PE32",
                "md5": "1" * 32,
                "sha1": "2" * 40,
                "sha256": "3" * 64,
                "artifactId": "art-9",
                "downloadLink": "/public-api/submissions/uuid-1/download/artifact/art-9",
                "displayName": "click_me.exe",
                "mimeType": "application/x-dosexec",
                "extension": ".exe",
                "identity": "{3F5A2B10-6C1D-4E7A-9B8C-0D1E2F3A4B5C}",
                "entropy": 7.42,
                "lastModifiedTime": "2024-01-01T00:00:00Z",
                "embeddedFileName": "click_me.exe",
                "sourceFilepath": "C:\\Users\\analyst\\Desktop\\click_me.exe",
            }
        ],
        "oneNoteMetadata": {"author": "analyst"},
    }


_SAMPLE_BOT_TOKEN_URL = (
    "https://api.telegram.org/bot123456789:AAFabcdefghijklmnopqrstuvwxyz012345/sendMessage"
)


@pytest.fixture
def sample_string_facts() -> dict[str, Any]:
    return {
        "observables": [
            {
                "kind": "bot-token",
                "value": _SAMPLE_BOT_TOKEN_URL,
                "count": 2,
                "host": "api.telegram.org",
                "detail": "Telegram",
                "source": f'url = "{_SAMPLE_BOT_TOKEN_URL}"',
                "secret": True,
            },
            {
                "kind": "ip",
                "value": "192.0.2.10",
                "count": 1,
                "host": "192.0.2.10",
                "detail": None,
                "source": "connect 192.0.2.10",
                "secret": False,
            },
        ],
        "facts": [
            {
                "code": "anti-debug",
                "value": "Debugger checks",
                "capability": "anti-analysis",
                "matches": ["return kernel32.IsDebuggerPresent() != 0"],
                "count": 1,
                "names": [],
            }
        ],
        "total": 1423,
        "truncated": False,
    }


@pytest.fixture
def sample_strings_page() -> dict[str, Any]:
    return {
        "items": [
            {
                "value": "IsDebuggerPresent",
                "fromSource": "ascii",
                "blacklist": True,
                "hint": "anti-debug",
            },
            {"value": "kernel32.dll", "fromSource": "utf16", "blacklist": False, "hint": None},
        ],
        "total": 1423,
        "page": 1,
        "pageSize": 2,
        "next": "/submissions/uuid-1/static-scan/strings/items?start=2&end=4",
        "start": 0,
        "end": 2,
        "downloadLink": "/public-api/submissions/uuid-1/static-scan/strings",
    }


@pytest.fixture
def sample_signature_check_response() -> dict[str, Any]:
    return {
        "items": [
            {
                "artifactId": "art-1",
                "data": {"signed": True, "verified": True, "publisher": "Microsoft Corporation"},
            }
        ],
        "total": 1,
        "page": 1,
        "pageSize": 1,
        "next": None,
    }


# ---------------------------------------------------------------------------
# EML / MITRE / URL analysis payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_eml_analysis() -> dict[str, Any]:
    return {
        "headers": {
            "messageId": "<msg@example>",
            "subject": "Hello",
            "date": "2024-01-15",
            "fromEmail": "alice@example.com",
            "toEmails": ["bob@example.com"],
            "ccEmails": [],
            "bccEmails": [],
        },
        "otherHeaders": {"X-Mailer": "Outlook"},
        "attachments": [
            {
                "filename": "doc.pdf",
                "sizeBytes": 1024,
                "extension": ".pdf",
                "mimeType": "application/pdf",
                "hash": {"md5": "abcd", "sha1": "efgh", "sha256": "ijkl"},
            }
        ],
        "qrResults": [{"data": "https://qr.example.com", "filename": "qr.png"}],
        "artifact": "art-1",
    }


@pytest.fixture
def sample_eml_analysis_list(sample_eml_analysis: dict[str, Any]) -> list[dict[str, Any]]:
    return [sample_eml_analysis]


@pytest.fixture
def sample_mitre_response() -> dict[str, Any]:
    return {
        "total": 2,
        "page": 1,
        "pageSize": 100,
        "next": None,
        "items": [
            {
                "techniqueId": technique_id,
                "name": name,
                "tacticIds": ["TA0003"],
                "score": 40,
                "inVerdictChain": False,
                "indicatorIds": [],
            }
            for technique_id, name in (
                ("T1547.001", "Registry Run Keys / Startup Folder"),
                ("T1071.001", "Web Protocols"),
            )
        ],
    }


@pytest.fixture
def sample_mitre_response_with_items() -> dict[str, Any]:
    return {
        "total": 3,
        "page": 1,
        "pageSize": 2,
        "next": None,
        "items": [
            {
                "techniqueId": "T1055",
                "name": "Process Injection",
                "tacticIds": ["TA0004", "TA0005"],
                "score": 85,
                "inVerdictChain": True,
                "indicatorIds": ["665f1c2e9b1d4a0012ab34cd", "665f1c2e9b1d4a0012ab34ce"],
            },
            {
                "techniqueId": "T1547.001",
                "name": "Registry Run Keys / Startup Folder",
                "tacticIds": ["TA0003", "TA0004"],
                "score": 40.5,
                "inVerdictChain": False,
                "indicatorIds": ["665f1c2e9b1d4a0012ab34cf"],
            },
        ],
    }


@pytest.fixture
def sample_url_analysis_response() -> dict[str, Any]:
    return {
        "level": "malicious",
        "status": "completed",
        "generalInfo": {
            "url": "https://evil.com/login",
            "domain": "evil.com",
            "websiteTitle": "Login",
        },
        "screenshot": {"available": True},
        "ipInfo": {
            "ip": "1.2.3.4",
            "asn": "AS12345",
            "city": "Atlantis",
            "country": "US",
            "isp": "EvilNet",
            "organization": "Evil Inc",
        },
        "dnsRecords": [{"type": "A", "records": ["1.2.3.4"]}],
        "whois": {
            "domainName": "evil.com",
            "domainId": "EVIL_42",
            "nameServers": ["ns1.evil.com"],
            "creationDate": "2020-01-01",
            "updatedDate": "2024-01-01",
            "expirationDate": "2030-01-01",
            "registrar": "EvilRegistrar",
            "registrarIanaId": "9999",
            "email": "abuse@evil.com",
            "phone": "+1-555-0100",
        },
        "sslCertificate": {
            "subject": "CN=evil.com",
            "issuer": "Evil CA",
            "validFrom": "2023-11-14T22:13:20.000Z",
            "validTo": "2030-03-17T17:46:40.000Z",
            "serialNumber": "01:02:03",
            "fingerprint": "ab:cd:ef",
        },
        "responseHeaders": {"Server": "nginx"},
        "threatAnalysis": {
            "urlResults": [
                {
                    "id": "3f1a9c0d5e7b2a64",
                    "parentId": None,
                    "hop": 0,
                    "via": "submitted",
                    "redirectStatus": None,
                    "url": "https://evil.com/login",
                    "overview": [
                        {
                            "source": "intel-1",
                            "title": "Phishing kit",
                            "description": "matched",
                            "verdict": "malicious",
                        }
                    ],
                    "blacklist": True,
                    "threatDetails": [{"source": "intel-1", "details": {"family": "EvilKit"}}],
                    "navigationContext": None,
                }
            ],
        },
        "sitemapUrls": ["https://evil.com/login"],
        "threatScore": 72,
        "riskBand": "high",
        "privacyScore": 35,
        "privacyRiskBand": "medium",
        "privacyBreakdown": [
            {
                "factor": "trackers",
                "label": "Third-party trackers",
                "delta": 20,
                "detail": "5 trackers",
            }
        ],
        "impersonationTarget": {
            "brandName": "PayPal",
            "canonicalDomain": "paypal.com",
            "signals": ["favicon_match"],
            "confidence": "high",
        },
        "completeness": {
            "measuredSources": ["dns", "tls", "intel"],
            "skippedSources": ["browser"],
            "unavailableSources": [],
            "browserCollection": "partial",
        },
        "intelDetections": [
            {
                "source": "urlhaus",
                "detectionType": "malware_url",
                "level": "malicious",
                "details": "listed",
            }
        ],
        "metafields": {
            "timeout": {"value": 240, "label": "240 Seconds"},
            "record_session": {"value": True, "label": None},
        },
        "scoredAt": "2026-08-27T10:00:00.000Z",
    }


@pytest.fixture
def url_analysis_session_payload() -> dict[str, Any]:
    return {
        "state": "running",
        "collectionStatus": "collecting",
        "recordingStatus": "recording",
        "queuePosition": None,
        "vncAvailable": True,
        "reportAvailable": False,
        "startedAt": "2025-08-27T10:00:00.000Z",
        "readyAt": "2025-08-27T10:00:05.000Z",
        "expiresAt": "2025-08-27T10:02:00.000Z",
        "finishedAt": None,
        "failureCode": None,
        "extensionsUsed": 0,
        "extensionsMax": 3,
        "metafields": {
            "timeout": {"value": 240, "label": "240 Seconds"},
            "device_preset": {"value": "68b0000000000000000000a1", "label": "iPhone 15 Pro"},
        },
        "link": "wss://gateway.example/?token=abc",
        "expired": False,
    }


@pytest.fixture
def url_analysis_indicators_payload() -> dict[str, Any]:
    return {
        "state": "available",
        "unavailableReason": None,
        "snapshot": {
            "revision": "5399f1191fe095d5a431c9606018bb3d",
            "scoredAt": "2026-10-01T09:30:00.000Z",
            "browserSnapshot": {
                "manifestHash": "9f2c4a6e8b0d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a",
            },
            "threatScore": 20,
            "verdict": "suspicious",
            "indicators": [
                {
                    "id": "domain-age",
                    "source": "whois",
                    "family": "reputation",
                    "title": "Domain registered recently",
                    "reason": "The domain was registered 3 days before the analysis.",
                    "availability": "measured",
                    "confidence": "high",
                    "disposition": "contributing",
                    "evidenceRefs": [{"kind": "report", "id": "whois", "available": True}],
                }
            ],
            "aggregation": {
                "highScore": 20,
                "heuristicScore": 0,
                "reputationCredits": [
                    {
                        "ruleId": "tranco.top_rank",
                        "eligible": False,
                        "nominalScore": 10,
                        "reason": "The domain is not in a top-ranked list.",
                    }
                ],
                "creditScope": "heuristic",
                "effectiveCredit": 0,
                "scoreBeforeClamp": 20,
                "scoreAfterClamp": 20,
                "roundingAdjustment": 0,
                "impersonationFloorAdjustment": 0,
            },
            "verdictAdjustments": [
                {
                    "ruleId": "quorum",
                    "from": "malicious",
                    "to": "suspicious",
                    "reason": "Only one source reported the URL.",
                }
            ],
        },
    }


@pytest.fixture
def url_analysis_evidence_payload() -> dict[str, Any]:
    return {
        "state": "available",
        "text": '{\n  "domainName": "example.com"\n}',
        "truncated": False,
    }


@pytest.fixture
def url_analysis_browser_section_payload() -> dict[str, Any]:
    return {
        "section": "tls",
        "manifestHash": "9f2c4a6e8b0d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a",
        "updatedAt": "2025-10-09T08:53:20.000Z",
        "data": {
            "tls": {"protocol": "TLS 1.3", "issuer": "Example CA", "sanList": ["example.com"]}
        },
    }


@pytest.fixture
def device_presets_payload() -> list[dict[str, Any]]:
    return [
        {
            "value": "68b0000000000000000000a2",
            "name": "Desktop",
            "category": "desktop",
            "baseKey": "desktop-chrome",
            "default": True,
            "accessible": True,
        },
        {
            "value": "68b0000000000000000000a1",
            "name": "iPhone 15 Pro",
            "category": "mobile",
            "baseKey": "iphone-15-pro",
            "default": False,
            "accessible": True,
        },
    ]


# ---------------------------------------------------------------------------
# Misc payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_media_files() -> list[dict[str, Any]]:
    return [
        {
            "id": "media-1",
            "name": "screenshot_001.png",
            "sizeBytes": 50000,
            "kind": "screenshot",
        },
        {
            "id": "media-2",
            "name": "video.mp4",
            "sizeBytes": 5000000,
            "kind": "video",
        },
    ]


@pytest.fixture
def report_unavailable_409_body() -> dict[str, Any]:
    return {
        "statusCode": 409,
        "error": "Conflict",
        "message": "Dynamic report is not available",
        "code": "DYNAMIC_REPORT_UNAVAILABLE",
        "details": {
            "submissionUuid": "11111111-2222-3333-4444-555555555555",
            "requiredReport": "dynamic",
            "currentStatus": "in_progress",
            "availableReports": ["static"],
        },
    }


# ---------------------------------------------------------------------------
# Network exfil requests, PDF report status, and AI report payloads
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_network_exfil_request() -> dict[str, Any]:
    return {
        "api": "telegram_bot",
        "kind": "send_file",
        "host": "api.telegram.org",
        "method": "POST",
        "apiMethod": "sendDocument",
        "targetId": "123456789",
        "target": "/bot123456789:FAKE-TOKEN-FOR-TESTS/sendDocument",
        "requestBytes": 1051,
        "replyStatus": None,
        "requestCount": 1,
        "capture": "decrypted_https",
        "firstSeenAt": "2026-10-08T15:12:46.875Z",
        "score": 80,
        "level": "malicious",
        "process": {
            "pid": 1508,
            "pidGen": None,
            "name": None,
            "image": "C:\\Users\\analyst\\AppData\\Local\\Temp\\sample.exe",
            "cwd": None,
        },
        "text": "A file was uploaded to the Telegram bot 123456789.",
    }


@pytest.fixture
def sample_pdf_report_status_queued() -> dict[str, Any]:
    return {"status": "queued", "retryAfterSeconds": 3}


@pytest.fixture
def sample_ai_report_evidence() -> dict[str, Any]:
    return {"source": "network_dns", "ref": "c2.example.com", "label": "DNS query"}


@pytest.fixture
def sample_ai_report(sample_ai_report_evidence: dict[str, Any]) -> dict[str, Any]:
    evidence = sample_ai_report_evidence
    return {
        "status": "completed",
        "level": "malicious",
        "confidence": "high",
        "agreesWithEngine": True,
        "family": "AgentTesla",
        "familyStatus": "confirmed",
        "report": {
            "summary": {
                "level": "malicious",
                "confidence": "high",
                "text": "The sample drops a stealer payload and contacts a C2 host.",
                "engineVerdict": "malicious",
                "agreesWithEngine": True,
                "disagreementReason": None,
            },
            "classification": {
                "family": {"name": "AgentTesla", "status": "confirmed", "evidence": [evidence]},
                "category": "stealer",
                "impersonatedBrand": None,
            },
            "iocs": [
                {
                    "value": "c2.example.com",
                    "kind": "domain",
                    "status": "confirmed",
                    "reason": "Contacted over HTTP right after execution.",
                    "evidence": [evidence],
                }
            ],
            "techniques": [
                {
                    "id": "T1055",
                    "name": "Process Injection",
                    "tactic": "Defense Evasion",
                    "origin": "engine",
                    "confidence": "high",
                    "evidence": [evidence],
                }
            ],
            "attackFlow": {
                "nodes": [
                    {
                        "id": "n1",
                        "kind": "process",
                        "label": "sample.exe",
                        "phase": "execution",
                        "evidence": evidence,
                    },
                    {
                        "id": "n2",
                        "kind": "network",
                        "label": "c2.example.com",
                        "phase": "c2",
                        "evidence": evidence,
                    },
                ],
                "edges": [{"from": "n1", "to": "n2", "label": "connects to"}],
            },
            "narrative": [
                {
                    "phase": "execution",
                    "text": "The sample starts and injects code into explorer.exe.",
                    "evidence": [evidence],
                }
            ],
            "screenshots": [
                {
                    "ordinal": 1,
                    "observation": "A fake invoice window is shown.",
                    "kind": "document",
                    "threatRelevant": True,
                }
            ],
            "engineAgreement": [
                {"engine": "dynamic", "reported": "malicious", "agrees": True, "note": None}
            ],
            "recommendations": [
                {"kind": "containment", "text": "Block c2.example.com at the proxy."}
            ],
            "iocReview": {
                "candidates": [
                    {
                        "value": "c2.example.com",
                        "kind": "domain",
                        "verdict": "valid",
                        "decidedBy": "rule",
                        "ruleId": "corroborated",
                        "reason": "Engine evidence shows this value in network traffic.",
                        "evidence": [evidence],
                    }
                ],
                "summary": {
                    "total": 1,
                    "valid": 1,
                    "invalid": 0,
                    "benign": 0,
                    "unverified": 0,
                    "reviewedByModel": 0,
                    "truncated": False,
                },
            },
        },
        "updatedAt": "2026-09-28T10:00:00.000Z",
        "reason": "finalized",
        "error": None,
        "analysisFinalized": True,
    }


@pytest.fixture
def sample_ai_report_failed() -> dict[str, Any]:
    return {
        "status": "failed",
        "verdict": None,
        "confidence": None,
        "agreesWithEngine": None,
        "family": None,
        "familyStatus": None,
        "report": None,
        "updatedAt": "2026-09-28T10:00:00.000Z",
        "reason": "regenerate",
        "error": {"code": "PIPELINE_TIMEOUT"},
        "analysisFinalized": True,
    }


@pytest.fixture
def sample_ai_report_in_progress() -> dict[str, Any]:
    return {"status": "in_progress", "stage": "writing"}


@pytest.fixture
def sample_ai_report_regenerate() -> dict[str, Any]:
    return {"status": "queued", "message": "AI report regeneration queued"}


@pytest.fixture
def sample_verdict() -> dict[str, Any]:
    """A Windows V2 schema 2.1 verdict, as in the public API docs."""
    return {
        "score": 45,
        "level": "suspicious",
        "summary": "Suspicious (45/100): the sample read the clipboard.",
        "narrative": {
            "sequence": [
                {
                    "seq": 3,
                    "tOffsetSeconds": 1.2,
                    "process": {
                        "pid": 1924,
                        "pidGen": None,
                        "name": "invoice.exe",
                        "image": None,
                        "cwd": None,
                    },
                    "text": "Read the clipboard.",
                }
            ],
            "decisive": [{"text": "Clipboard read."}],
            "notObserved": ["no persistence request"],
            "wouldRaise": ["an upload of the clipboard data"],
            "wouldLower": [],
            "coverageNote": None,
        },
        "story": {
            "summary": ["invoice.exe connected to 203.0.113.7:5552 41 times."],
            "truncated": False,
            "headline": {
                "text": "invoice.exe connected to a remote host",
                "parts": [{"type": "process", "value": "invoice.exe"}],
            },
            "steps": [
                {
                    "tOffsetSeconds": 1.5,
                    "process": {
                        "image": None,
                        "pid": 1924,
                        "pidGen": None,
                        "name": "invoice.exe",
                        "cwd": None,
                    },
                    "category": "network",
                    "text": "Connected to 203.0.113.7:5552.",
                    "count": 41,
                    "evidenceSeqs": [12, 13],
                    "key": True,
                    "parts": [
                        {"type": "text", "value": "Connected to "},
                        {"type": "constant", "value": "203.0.113.7:5552"},
                    ],
                    "command": "C:\\Users\\analyst\\AppData\\Local\\Temp\\invoice.exe --connect",
                }
            ],
        },
    }


@pytest.fixture
def sample_verdict_legacy() -> dict[str, Any]:
    """The verdict of a legacy report: every field is null."""
    return {
        "score": None,
        "level": None,
        "summary": None,
        "narrative": None,
        "story": None,
    }


@pytest.fixture
def sample_run_notes() -> dict[str, Any]:
    """Run notes of a Windows V2 JAR run, as in the public API docs."""
    return {
        "javaOutput": {
            "summary": "The Java program stopped with an uncaught exception: no config",
            "error": "java.lang.IllegalStateException: no config",
            "cause": "java.io.FileNotFoundException: C:\\Users\\analyst\\config.bin",
            "text": (
                "Starting loader\nbot token 123456:AAH-secret-value\n"
                'Exception in thread "main" java.lang.IllegalStateException: no config\n'
            ),
            "sizeBytes": 120,
            "truncated": False,
        },
        "analysisCutShort": {
            "basis": "unfinished_download",
            "endedAtSeconds": 540,
            "requestedWindowSeconds": 540,
            "text": "The analysis window ended while the sample was still downloading.",
            "transfer": {
                "url": "cdn.example.com/payload.bin",
                "receivedBytes": 1048576,
                "declaredBytes": 4194304,
            },
        },
        "networkNotes": [
            {
                "code": "outgoing_mail_refused",
                "text": "The sandbox network refused 3 outgoing mail connections.",
            }
        ],
        "submissionHints": [],
        "runNotes": [
            {
                "code": "sample_exited_early",
                "text": "The submitted program exited on its own 1.1 s after it started.",
            }
        ],
        "dumpCollectorEnabled": True,
    }


@pytest.fixture
def sample_run_notes_legacy() -> dict[str, Any]:
    """Run notes of a legacy report."""
    return {
        "javaOutput": None,
        "analysisCutShort": None,
        "networkNotes": [],
        "submissionHints": [],
        "runNotes": [],
        "dumpCollectorEnabled": False,
    }


def _completed_fake_payload(path: str) -> Any:
    fake = FakeThreatZoneAPI()
    sha256 = scenarios.seed_malicious_pe(fake)
    client = fake.as_httpx_client()
    client.headers["Authorization"] = "Bearer test-key"
    uuid = client.get(f"/submissions/search/sha256/{sha256}").json()["items"][0]["uuid"]
    for _ in range(4):
        client.get(f"/submissions/{uuid}")
    return client.get(f"/submissions/{uuid}{path}").json()


def dynamic_verdict_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``Submission.dynamic_verdict``, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("")["dynamicVerdict"]
    return {**payload, **overrides}


def verdict_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}/verdict``, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/verdict")
    return {**payload, **overrides}


def run_notes_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}/run``, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/run")
    return {**payload, **overrides}


def summary_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}/summary``, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/summary")
    return {**payload, **overrides}


def ioc_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/iocs`` item, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/iocs")["items"][0]
    return {**payload, **overrides}


def reason_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one IoC reason, read from the fake."""
    payload: dict[str, Any] = ioc_payload()["reasons"][0]
    return {**payload, **overrides}


def artifact_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/artifacts`` item, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/artifacts")["items"][0]
    return {**payload, **overrides}


def report_row_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``reports[]`` row of ``GET /submissions/{uuid}``, read from the
    fake."""
    payload: dict[str, Any] = _completed_fake_payload("")["reports"][0]
    return {**payload, **overrides}


def environment_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /config/environments`` item, read from the fake."""
    fake = FakeThreatZoneAPI()
    client = fake.as_httpx_client()
    client.headers["Authorization"] = "Bearer test-key"
    payload: dict[str, Any] = client.get("/config/environments").json()["items"][0]
    return {**payload, **overrides}


def submission_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}``, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("")
    return {**payload, **overrides}


def exfil_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/network/exfil-requests`` item, read from
    the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/network/exfil-requests")["items"][0]
    return {**payload, **overrides}


def threat_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/network/threats`` item, read from the
    fake."""
    payload: dict[str, Any] = _completed_fake_payload("/network/threats")["items"][0]
    return {**payload, **overrides}


def dns_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/network/dns`` item, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/network/dns")["items"][0]
    return {**payload, **overrides}


def connection_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of one ``GET /submissions/{uuid}/network/tcp`` item, read from the fake."""
    payload: dict[str, Any] = _completed_fake_payload("/network/tcp")["items"][0]
    return {**payload, **overrides}


def _completed_url_fake_payload(path: str) -> Any:
    fake = FakeThreatZoneAPI()
    client = fake.as_httpx_client()
    client.headers["Authorization"] = "Bearer test-key"
    return client.get(f"/submissions/{fake.url_uuid}/url-analysis{path}").json()


def url_analysis_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}/url-analysis``, read from the fake."""
    payload: dict[str, Any] = _completed_url_fake_payload("")
    return {**payload, **overrides}


def session_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``GET /submissions/{uuid}/url-analysis/session``, read from the fake."""
    payload: dict[str, Any] = _completed_url_fake_payload("/session")
    return {**payload, **overrides}


def ssl_payload(**overrides: Any) -> dict[str, Any]:
    """Wire payload of ``UrlAnalysisResponse.sslCertificate``, read from the fake."""
    payload: dict[str, Any] = url_analysis_payload()["sslCertificate"]
    return {**payload, **overrides}


class FakeClock:
    """Monotonic clock for the wait loops. A sleep moves the clock forward and returns at once."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    async def async_sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """Give the clients a ``FakeClock``. Only the client modules see it; the event loop keeps
    the real clock."""
    fake = FakeClock()
    fake_time = SimpleNamespace(monotonic=fake.monotonic, sleep=fake.sleep)
    monkeypatch.setattr("threatzone._sync_client.time", fake_time)
    monkeypatch.setattr("threatzone._async_client.time", fake_time)
    monkeypatch.setattr("threatzone._async_client.asyncio", SimpleNamespace(sleep=fake.async_sleep))
    return fake


def _minimum_value(annotation: Any) -> Any:
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _minimum_value(typing.get_args(annotation)[0])
    if origin is Literal:
        return typing.get_args(annotation)[0]
    if origin in (typing.Union, types.UnionType):
        arms = [arm for arm in typing.get_args(annotation) if arm is not type(None)]
        return _minimum_value(arms[0])
    if origin in (list, set, frozenset, tuple):
        return []
    if origin is dict:
        return {}
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return required_minimum(annotation)
    scalars: dict[Any, Any] = {
        str: "x",
        int: 0,
        float: 0.0,
        bool: False,
        datetime: "2026-01-01T00:00:00Z",
    }
    if annotation in scalars:
        return scalars[annotation]
    raise TypeError(f"no minimum value for {annotation!r}")


def required_minimum(model: type[BaseModel]) -> dict[str, Any]:
    """Build the smallest wire payload of ``model``: one value for each required field, keyed
    by its alias."""
    return {
        field.alias or name: _minimum_value(field.annotation)
        for name, field in model.model_fields.items()
        if field.is_required()
    }

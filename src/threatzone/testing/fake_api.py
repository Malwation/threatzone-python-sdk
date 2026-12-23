"""In-process fake of the Threat.Zone Public API for SDK testing.

Builds an httpx ``MockTransport`` that the SDK clients can use through their
``http_client=`` constructor argument. Tests seed scenarios via
``register_sample`` / ``register_url_analysis`` and the fake hands back
Pydantic-validated JSON responses that exactly mirror the real API contract.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import uuid
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, get_args
from urllib.parse import parse_qs, quote, urlparse

import httpx
from pydantic import BaseModel

from threatzone.types import (
    AiReportPending,
    RetentionAvailability,
    UrlAnalysisIndicators,
    UrlScoreIndicatorDispositionFilter,
)

from . import _responses
from .routes import LIST_ROUTES, RouteMatch, match_route
from .state import (
    IndicatorSeed,
    IocSeed,
    NetworkThreatSeed,
    SubmissionState,
    YaraRuleSeed,
)

ThreatLevelStr = Literal["unknown", "benign", "suspicious", "malicious"]
ReportTypeStr = Literal["dynamic", "static", "cdr", "url_analysis"]

_MEDIA_SOURCES: frozenset[str] = frozenset({"dynamic", "url_analysis"})

_NETWORK_ATTRIBUTIONS: frozenset[str] = frozenset(
    {"sample", "sample_child", "sensor_only", "windows_background"}
)
_NETWORK_LIST_MAX_LIMIT = 1000
_SIMILAR_DEFAULT_PAGE_SIZE = 20
_SIMILAR_MAX_PAGE_SIZE = 50
_ARCHIVE_PART_FILES: dict[str, str] = {
    "raw-report": "report_v2.json",
    "raw-eve": "eve.json",
    "raw-network": "network_data.json",
}
_NETWORK_ENDPOINT_LIMIT = 300
_NETWORK_ENDPOINT_MAX_LIMIT = 500
_NETWORK_HOST_FLOW_LIMIT = 50
_NETWORK_HOST_FLOW_MAX_LIMIT = 200
_NEVER = 10**9

_BEHAVIOUR_INDEX_KEYS: frozenset[str] = frozenset(
    {
        "pids",
        "parentPids",
        "types",
        "operations",
        "statuses",
        "processNameContains",
        "fromTimestamp",
        "toTimestamp",
        "syscallLineFrom",
        "syscallLineTo",
        "search",
        "text",
        "sort",
    }
)

_CALLER_WORKSPACE = "test-workspace"
_USER_TAG_LIMIT = 3
_USER_TAG_MAX_LENGTH = 24
_RESERVED_TAG_VALUES = frozenset({"blazekit"})
_URL_SCORE_DISPOSITIONS = frozenset(get_args(UrlScoreIndicatorDispositionFilter))

_QUOTA_CHECKED_ROUTES: frozenset[str] = frozenset(
    {
        "create_sandbox",
        "create_static",
        "create_cdr",
        "create_url_analysis",
        "create_open_in_browser",
        "restart_url_analysis",
        "analyze_artifact",
    }
)

_IDEMPOTENT_CREATE_ROUTES: frozenset[str] = frozenset(
    {"create_url_analysis", "create_open_in_browser", "url_download", "analyze_artifact"}
)

_URL_DOWNLOAD_MODES: frozenset[str] = frozenset({"submit", "return"})
_URL_DOWNLOAD_SUBMIT_ONLY_FIELDS: tuple[str, ...] = (
    "password",
    "archivePassword",
    "environment",
    "autoSelectEnvironment",
    "metafields",
    "private",
    "entrypoint",
    "configurations",
)

_BEHAVIOUR_MATCH_TEXTS_MAX = 200

_BEHAVIOUR_FACET_FIELDS: frozenset[str] = frozenset(
    {"operation", "type", "processName", "function", "subject"}
)


_MIN_PNG = (
    b"\x89PNG\r\n\x1a\n"
    + b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
    + b"\x00\x00\x00\rIDATx\x9cc\xfa\xcf\x00\x00\x00\x02\x00\x01\xe5\x27\xde\xfc"
    + b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _build_minimal_zip(filename: str, payload: bytes) -> bytes:
    """Build a tiny in-memory ZIP archive containing a single file."""
    name_bytes = filename.encode("utf-8")
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    compressed = payload
    local_header = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        20,
        0,
        0,
        0,
        0,
        crc,
        len(compressed),
        len(payload),
        len(name_bytes),
        0,
    )
    local_entry = local_header + name_bytes + compressed
    central_header = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        20,
        20,
        0,
        0,
        0,
        0,
        crc,
        len(compressed),
        len(payload),
        len(name_bytes),
        0,
        0,
        0,
        0,
        0,
        0,
    )
    central_entry = central_header + name_bytes
    end_record = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        len(central_entry),
        len(local_entry),
        0,
    )
    return local_entry + central_entry + end_record


def _build_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in files.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def _deterministic_uuid(seed: str) -> str:
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _deterministic_sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _serialize(model: BaseModel) -> bytes:
    payload = model.model_dump(mode="json", by_alias=True)
    return json.dumps(payload).encode("utf-8")


def _serialize_list(models: list[BaseModel]) -> bytes:
    payload = [m.model_dump(mode="json", by_alias=True) for m in models]
    return json.dumps(payload).encode("utf-8")


def _next_link(request: httpx.Request, name: str, value: int | str) -> str:
    url = request.url.copy_set_param(name, str(value))
    return f"{url.path}?{url.query.decode()}"


def _host_flow_next_link(request: httpx.Request, cursor: str, page_size: int) -> str:
    url = (
        request.url.copy_remove_param("first")
        .copy_remove_param("limit")
        .copy_set_param("pageSize", str(page_size))
        .copy_set_param("after", cursor)
    )
    return f"{url.path}?{url.query.decode()}"


def _syscall_search_next_link(
    request: httpx.Request, *, after_line: int, page: int, page_size: int
) -> str:
    url = (
        request.url.copy_set_param("afterLine", str(after_line))
        .copy_set_param("page", str(page))
        .copy_set_param("pageSize", str(page_size))
    )
    return f"{url.path}?{url.query.decode()}"


def _response_body(response: httpx.Response) -> Any:
    return json.loads(response.content)


def _with_body(response: httpx.Response, body: Any) -> httpx.Response:
    headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
    return httpx.Response(
        response.status_code, content=json.dumps(body).encode("utf-8"), headers=headers
    )


def _array_envelope(response: httpx.Response) -> httpx.Response:
    """Wrap a plain array in ``{items, total, page, pageSize, next}``, as the API does."""
    body = _response_body(response)
    if not isinstance(body, list):
        return response
    return _with_body(
        response,
        {"items": body, "total": len(body), "page": 1, "pageSize": len(body), "next": None},
    )


def _paged(request: httpx.Request, page: BaseModel | dict[str, Any]) -> httpx.Response:
    """Answer one page of a paged route. ``next`` links the next page when rows are left."""
    body = page.model_dump(mode="json", by_alias=True) if isinstance(page, BaseModel) else page
    more = body["page"] * body["pageSize"] < body["total"]
    body["next"] = _next_link(request, "page", body["page"] + 1) if more else None
    return _json_payload(body)


def _request_fingerprint(request: httpx.Request, match: RouteMatch) -> str:
    """The digest of the path parameters and the JSON body of a create request."""
    try:
        body: Any = json.loads(request.content.decode("utf-8") or "null")
    except (UnicodeDecodeError, json.JSONDecodeError):
        body = request.content.hex()
    canonical = json.dumps({"params": match.params, "body": body}, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _replay(stored: tuple[str, httpx.Response], fingerprint: str) -> httpx.Response:
    """The stored response of a key, or ``422 IDEMPOTENCY_KEY_REUSED`` for another request."""
    stored_fingerprint, response = stored
    if stored_fingerprint != fingerprint:
        return _error(
            422,
            "Unprocessable Entity",
            "The Idempotency-Key was sent before with a different request.",
            "IDEMPOTENCY_KEY_REUSED",
        )
    return httpx.Response(response.status_code, content=response.content, headers=response.headers)


def _error(
    status_code: int,
    error: str,
    message: str,
    code: str,
    details: dict[str, Any] | None = None,
) -> httpx.Response:
    body: dict[str, Any] = {
        "statusCode": status_code,
        "error": error,
        "message": message,
        "code": code,
    }
    if details is not None:
        body["details"] = details
    return httpx.Response(
        status_code,
        content=json.dumps(body).encode("utf-8"),
        headers={"content-type": "application/json"},
    )


def _json(model: BaseModel, *, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code,
        content=_serialize(model),
        headers={"content-type": "application/json"},
    )


def _json_list(models: list[BaseModel], *, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code,
        content=_serialize_list(models),
        headers={"content-type": "application/json"},
    )


def _json_payload(payload: dict[str, Any], *, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code,
        content=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
    )


def _binary(payload: bytes, content_type: str) -> httpx.Response:
    return httpx.Response(
        200,
        content=payload,
        headers={"content-type": content_type},
    )


class FakeThreatZoneAPI:
    """In-process fake of the Threat.Zone Public API for SDK testing.

    Usage::

        fake = FakeThreatZoneAPI()
        fake.register_sample(sha256="a" * 64, verdict="malicious")

        from threatzone import ThreatZone

        client = ThreatZone(
            api_key="test-key",
            base_url="https://fake.threat.zone/public-api",
            http_client=fake.as_httpx_client(),
        )
        submission = client.create_sandbox_submission("dummy.exe")
        completed = client.wait_for_completion(
            submission.uuid, poll_interval=0.001, timeout=5
        )
        assert completed.level == "malicious"
    """

    def __init__(self, *, base_url: str = "https://fake.threat.zone/public-api") -> None:
        self._base_url = base_url.rstrip("/")
        parsed = urlparse(self._base_url)
        self._host: str = parsed.hostname or "fake.threat.zone"
        self._path_prefix: str = parsed.path or ""
        self._states: dict[str, SubmissionState] = {}
        self._sha_to_uuid: dict[str, str] = {}
        self._url_to_uuid: dict[str, str] = {}
        self._pending_seeds: dict[str, SubmissionState] = {}
        self._request_log: list[httpx.Request] = []
        self._poll_counts: Counter[str] = Counter()
        self._heavy_route_retry_after: int | None = None
        self._quota_retry_after: int | None = None
        self._session_service_retry_after: int | None = None
        self._forced_next: dict[str, str] = {}
        self._scenario_uuids: dict[str, str] = {}
        self._idempotency: dict[tuple[str, str], tuple[str, httpx.Response]] = {}
        self._deleted_uuids: set[str] = set()
        self._transport = httpx.MockTransport(self._handle)

    @property
    def request_log(self) -> list[httpx.Request]:
        """Every request that went through the transport, in order."""
        return list(self._request_log)

    def poll_count(self, submission_uuid: str) -> int:
        """How many times the given submission's detail endpoint was polled."""
        return self._poll_counts[submission_uuid]

    def as_transport(self) -> httpx.MockTransport:
        """Return the underlying ``MockTransport`` for callers building their own client."""
        return self._transport

    def as_httpx_client(self) -> httpx.Client:
        """Return a sync ``httpx.Client`` whose transport routes into this fake."""
        return httpx.Client(transport=self._transport, base_url=self._base_url)

    def as_async_httpx_client(self) -> httpx.AsyncClient:
        """Return an async ``httpx.AsyncClient`` whose transport routes into this fake."""
        return httpx.AsyncClient(transport=self._transport, base_url=self._base_url)

    def reset(self) -> None:
        """Clear all seeded scenarios, submissions, and request history."""
        self._states.clear()
        self._sha_to_uuid.clear()
        self._url_to_uuid.clear()
        self._pending_seeds.clear()
        self._request_log.clear()
        self._poll_counts.clear()
        self._heavy_route_retry_after = None
        self._quota_retry_after = None
        self._session_service_retry_after = None
        self._forced_next.clear()
        self._scenario_uuids.clear()
        self._idempotency.clear()
        self._deleted_uuids.clear()

    @property
    def last_request(self) -> httpx.Request:
        """The last request that went through the transport.

        Raises:
            LookupError: When no request went through the transport.
        """
        if not self._request_log:
            raise LookupError("The fake received no request.")
        return self._request_log[-1]

    def requests_for(self, route: str) -> int:
        """How many logged requests matched the route with this name, for example
        ``"get_indicators"``. The names are those of ``threatzone.testing.routes``."""
        matched = (
            match_route(request.method, self._route_path(request)) for request in self._request_log
        )
        return sum(1 for match in matched if match is not None and match.name == route)

    def force_next(self, path_and_query: str) -> None:
        """Send ``path_and_query`` as ``next`` in every later list response of its route,
        until ``reset()``. The route is found from the path, so any UUID selects it. The path
        can start with the server prefix (``/public-api``), as a server ``next`` does."""
        match = match_route("GET", self._strip_prefix(urlparse(path_and_query).path))
        if match is None or match.name not in LIST_ROUTES:
            raise ValueError(f"Not a list route of the fake: {path_and_query}")
        self._forced_next[match.name] = path_and_query

    @property
    def default_uuid(self) -> str:
        """UUID of a completed malicious PE submission (``scenarios.seed_malicious_pe``).
        The first read seeds it."""
        return self._scenario("default", self._seed_default)

    @property
    def url_uuid(self) -> str:
        """UUID of a completed URL submission (``scenarios.seed_phishing_url``). The first
        read seeds it."""
        return self._scenario("url", self._seed_url)

    @property
    def paged_uuid(self) -> str:
        """UUID of a completed file submission with 23 indicators. The first read seeds it."""
        return self._scenario("paged", self._seed_paged)

    @property
    def empty_uuid(self) -> str:
        """UUID of a completed file submission with no indicators, IoCs, YARA rules or MITRE
        techniques. The first read seeds it."""
        return self._scenario("empty", self._seed_empty)

    @property
    def coper_octo_uuid(self) -> str:
        """UUID of a completed Android APK with two configurations, Coper and Octo
        (``scenarios.seed_coper_octo_apk``). The first read seeds it."""
        return self._scenario("coper_octo", self._seed_coper_octo)

    @property
    def finalizing_uuid(self) -> str:
        """UUID of a file submission whose reports are all done and whose final score is not
        stamped yet. The first poll answers ``lifecycle: finalizing``, the next poll ``done``.
        The first read seeds it."""
        return self._scenario("finalizing", self._seed_finalizing, settle=False)

    @property
    def failed_uuid(self) -> str:
        """UUID of a file submission whose only report ended in ``error``. It answers
        ``lifecycle: failed`` and ``finalized: true``. The first read seeds it."""
        return self._scenario("failed", self._seed_failed)

    @property
    def stuck_uuid_timeout_300(self) -> str:
        """UUID of a file submission with a dynamic report that requested a 300-second
        analysis and never ends. The first read seeds it."""
        return self._scenario("stuck_timeout_300", self._seed_stuck_timeout_300, settle=False)

    @property
    def stuck_static_uuid(self) -> str:
        """UUID of a file submission with only a static report that never ends. The first
        read seeds it."""
        return self._scenario("stuck_static", self._seed_stuck_static, settle=False)

    @property
    def future_lifecycle_uuid(self) -> str:
        """UUID of a file submission whose ``lifecycle`` is ``archived``, a value that this
        SDK does not know, and whose final score is never stamped. The first read seeds it."""
        return self._scenario("future_lifecycle", self._seed_future_lifecycle, settle=False)

    @property
    def no_reports_uuid(self) -> str:
        """UUID of a file submission with ``reports: []``. It stays ``lifecycle: queued``.
        The first read seeds it."""
        return self._scenario("no_reports", self._seed_no_reports, settle=False)

    @property
    def running_dynamic_uuid(self) -> str:
        """UUID of a file submission with a live sandbox VM: ``extensionsUsed`` 0,
        ``extensionsMax`` 3. The first read seeds it."""
        return self._scenario("running_dynamic", self._seed_running_dynamic, settle=False)

    @property
    def running_url_session_uuid(self) -> str:
        """UUID of a URL submission with a running interactive browser session. The first
        read seeds it."""
        return self._scenario("running_url_session", self._seed_running_url_session, settle=False)

    @property
    def finished_url_session_uuid(self) -> str:
        """UUID of a URL submission whose interactive browser session is ``finished``: the
        session ended, so a stop or an extend answers 409 ``SESSION_NOT_RUNNING``. The first
        read seeds it."""
        return self._scenario("finished_url_session", self._seed_finished_url_session, settle=False)

    def _scenario(self, key: str, seed: Callable[[], str], *, settle: bool = True) -> str:
        if key not in self._scenario_uuids:
            submission_uuid = seed()
            if settle:
                self._states[submission_uuid].settle()
            self._scenario_uuids[key] = submission_uuid
        return self._scenario_uuids[key]

    def _seed_lifecycle_sample(self, name: str, *, advance_after_polls: int) -> SubmissionState:
        sha256 = _deterministic_sha256(f"scenario::{name}")
        self.register_sample(
            sha256=sha256, filename=f"{name}.exe", advance_after_polls=advance_after_polls
        )
        return self._activate_pending_seed(sha256)

    def _seed_finalizing(self) -> str:
        state = self._seed_lifecycle_sample("finalizing", advance_after_polls=1)
        state.finalize_after_polls = 2
        state.polls_seen = state.advance_after_polls
        return state.uuid

    def _seed_failed(self) -> str:
        state = self._seed_lifecycle_sample("failed", advance_after_polls=1)
        state.report_status_overrides = {"dynamic": "error"}
        return state.uuid

    def _seed_stuck_timeout_300(self) -> str:
        state = self._seed_lifecycle_sample("stuck-timeout-300", advance_after_polls=_NEVER)
        state.report_metafields = {"dynamic": {"timeout": {"value": 300, "label": "5 minutes"}}}
        return state.uuid

    def _seed_running_dynamic(self) -> str:
        state = self._seed_lifecycle_sample("running-dynamic", advance_after_polls=_NEVER)
        state.polls_seen = 1
        return state.uuid

    def _seed_running_url_session(self) -> str:
        from . import scenarios

        url = scenarios.seed_interactive_url_session(
            self, url="https://running-session.example.com"
        )
        return self._url_to_uuid[url]

    def _seed_finished_url_session(self) -> str:
        from . import scenarios

        url = scenarios.seed_interactive_url_session(
            self, url="https://finished-session.example.com"
        )
        submission_uuid = self._url_to_uuid[url]
        state = self._states[submission_uuid]
        state.session_stop_requested_at = datetime.now(timezone.utc)
        state.session_ended = True
        return submission_uuid

    def _seed_stuck_static(self) -> str:
        state = self._seed_lifecycle_sample("stuck-static", advance_after_polls=_NEVER)
        state.has_dynamic_report = False
        state.has_static_report = True
        return state.uuid

    def _seed_future_lifecycle(self) -> str:
        state = self._seed_lifecycle_sample("future-lifecycle", advance_after_polls=1)
        state.finalize_after_polls = _NEVER
        state.lifecycle_override = "archived"
        state.polls_seen = state.advance_after_polls
        return state.uuid

    def _seed_no_reports(self) -> str:
        state = self._seed_lifecycle_sample("no-reports", advance_after_polls=1)
        state.has_dynamic_report = False
        return state.uuid

    def _seed_default(self) -> str:
        from . import scenarios

        return self._activate_pending_seed(scenarios.seed_malicious_pe(self)).uuid

    def _seed_url(self) -> str:
        from . import scenarios

        return self._url_to_uuid[scenarios.seed_phishing_url(self)]

    def _seed_coper_octo(self) -> str:
        from . import scenarios

        return self._activate_pending_seed(scenarios.seed_coper_octo_apk(self)).uuid

    def _seed_paged(self) -> str:
        levels: tuple[Literal["malicious", "suspicious", "benign"], ...] = (
            "malicious",
            "suspicious",
            "benign",
        )
        sha256 = _deterministic_sha256("scenario::paged")
        self.register_sample(
            sha256=sha256,
            filename="paged.exe",
            indicators=[
                (f"T{1001 + index}", levels[index % 3], [2000 + index]) for index in range(23)
            ],
        )
        return self._activate_pending_seed(sha256).uuid

    def _seed_empty(self) -> str:
        sha256 = _deterministic_sha256("scenario::empty")
        self.register_sample(sha256=sha256, filename="empty.exe", verdict="benign")
        return self._activate_pending_seed(sha256).uuid

    def register_sample(
        self,
        *,
        sha256: str,
        filename: str = "sample.exe",
        verdict: ThreatLevelStr = "malicious",
        advance_after_polls: int = 2,
        indicators: list[tuple[str, str, list[int]]] | None = None,
        network_threats: list[
            tuple[str, Literal["high", "medium", "low", "info"], Literal["http", "tls", "dns"]]
        ]
        | None = None,
        yara_rules: list[tuple[str, Literal["malicious", "suspicious", "benign"]]] | None = None,
        iocs: list[tuple[str, str]] | None = None,
        mitre_techniques: list[str] | None = None,
        include_static_report: bool = False,
        include_cdr_report: bool = False,
    ) -> None:
        """Seed a file-submission scenario keyed by its SHA-256.

        The next ``POST /submissions/sandbox|static|cdr`` will pick this seed up
        and use it as the response shape for that submission. Tests can also
        directly look it up via ``GET /submissions/search/sha256/<sha>``.
        """
        seed = self._build_state(
            sha256=sha256,
            filename=filename,
            kind="file",
            verdict=verdict,
            advance_after_polls=advance_after_polls,
            indicators=indicators,
            network_threats=network_threats,
            yara_rules=yara_rules,
            iocs=iocs,
            mitre_techniques=mitre_techniques,
            include_static_report=include_static_report,
            include_cdr_report=include_cdr_report,
        )
        self._pending_seeds[sha256] = seed

    def register_url_analysis(
        self,
        *,
        url: str,
        verdict: ThreatLevelStr = "suspicious",
        advance_after_polls: int = 2,
        final_url: str | None = None,
        screenshot_available: bool = True,
        threat_analysis_summary: str = "Phishing kit detected",
        session_started: bool = False,
        device_preset_id: str | None = None,
        session_duration_seconds: int | None = None,
    ) -> None:
        """Seed a URL-submission scenario keyed by its URL string. ``session_started`` seeds a
        running browser session; a URL created through the API always starts one."""
        submission_uuid = _deterministic_uuid(f"url::{url}")
        sha = _deterministic_sha256(f"url::{url}")
        state = SubmissionState(
            uuid=submission_uuid,
            sha256=sha,
            type="url",
            filename=url,
            level=verdict,
            advance_after_polls=advance_after_polls,
            has_dynamic_report=False,
            has_url_analysis_report=True,
            url=url,
            final_url=final_url,
            screenshot_available=screenshot_available,
            threat_analysis_summary=threat_analysis_summary,
            artifact_ids=[f"art-{submission_uuid[:8]}-1"],
            media_ids=[f"media-{submission_uuid[:8]}-1"],
            session_started=session_started,
            session_device_preset_id=device_preset_id,
            session_device_preset_name=_responses.device_preset_name_for(device_preset_id),
            session_duration_seconds=session_duration_seconds,
        )
        self._url_to_uuid[url] = submission_uuid
        self._states[submission_uuid] = state

    def mark_report_unavailable(self, submission_uuid: str, report_type: str) -> None:
        """Force a report to appear unavailable when the SDK queries it."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        if report_type == "dynamic":
            state.has_dynamic_report = False
        elif report_type == "static":
            state.has_static_report = False
        elif report_type == "cdr":
            state.has_cdr_report = False
        elif report_type == "url_analysis":
            state.has_url_analysis_report = False

    def mark_behaviour_index_missing(self, submission_uuid: str) -> None:
        """Answer the behaviour index routes with 503 ``BEHAVIOUR_INDEX_BUILDING``."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.behaviour_index_ready = False

    def set_availability(
        self, submission_uuid: str, availability: Sequence[RetentionAvailability] | None
    ) -> None:
        """Set the retention ``availability`` of the submission detail. The default is an empty
        list. ``None`` is the answer of a server that cannot read the retention state."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.availability = None if availability is None else list(availability)

    def rate_limit_heavy_routes(self, retry_after: int = 60) -> None:
        """Answer the heavy routes with 429 ``RATE_LIMIT_EXCEEDED``, as a token above the
        heavy-route limit does. The response has a ``Retry-After`` header. ``reset()`` ends it."""
        self._heavy_route_retry_after = retry_after

    def mark_quota_unavailable(self, retry_after: int = 30) -> None:
        """Answer the create routes and the URL analysis restart with 503
        ``QUOTA_UNAVAILABLE``, as a server that cannot check the submission quota does.
        ``reset()`` ends it."""
        self._quota_retry_after = retry_after

    def mark_session_service_unavailable(self, retry_after: int = 30) -> None:
        """Answer the session commands (dynamic extend and stop, URL session start, restart,
        stop and extend) with 503 ``SESSION_SERVICE_UNAVAILABLE``, as a server whose session
        service does not answer does. ``reset()`` ends it."""
        self._session_service_retry_after = retry_after

    def deny_download_report(self, submission_uuid: str) -> None:
        """Answer the raw behaviour, syscall, HTTPS capture and archive downloads with 403
        ``PLAN_FEATURE_NOT_ALLOWED``, as a plan without the ``downloadReport`` permission
        does."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.download_report_allowed = False

    def deny_stix_report(self, submission_uuid: str) -> None:
        """Answer the ``stix`` and ``misp`` IoC exports with 403 ``PLAN_FEATURE_NOT_ALLOWED``,
        as a plan without the ``stixReport`` permission does."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.stix_report_allowed = False

    def register_previous_run(
        self,
        submission_uuid: str,
        *,
        private: bool = False,
        owning_workspace: str | None = None,
        indicators: list[tuple[str, Literal["malicious", "suspicious", "benign"], list[int]]]
        | None = None,
        iocs: list[tuple[str, str]] | None = None,
        mitre_techniques: list[str] | None = None,
        dropped_files: list[tuple[str, str | None]] | None = None,
    ) -> str:
        """Seed an earlier run of the same sample and return its UUID.

        The earlier run has the same SHA256 and type, was created one hour before the
        given submission, and is completed. Fields left as ``None`` copy the values of the
        given submission.
        """
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        index = sum(1 for other in self._states.values() if other.sha256 == state.sha256)
        previous_uuid = _deterministic_uuid(f"previous::{state.uuid}::{index}")
        previous = SubmissionState(
            uuid=previous_uuid,
            sha256=state.sha256,
            type=state.type,
            filename=state.filename,
            level=state.level,
            polls_seen=state.advance_after_polls + state.finalize_after_polls,
            advance_after_polls=state.advance_after_polls,
            finalize_after_polls=state.finalize_after_polls,
            private=private,
            owning_workspace=owning_workspace or state.owning_workspace,
            indicators=(
                [
                    IndicatorSeed(attack_code=ac, level=lvl, pids=list(p))
                    for ac, lvl, p in indicators
                ]
                if indicators is not None
                else list(state.indicators)
            ),
            iocs=(
                [IocSeed(type=t, value=v) for t, v in iocs]
                if iocs is not None
                else list(state.iocs)
            ),
            mitre_techniques=(
                list(mitre_techniques)
                if mitre_techniques is not None
                else list(state.mitre_techniques)
            ),
            dropped_files=(
                list(dropped_files) if dropped_files is not None else list(state.dropped_files)
            ),
            has_static_report=state.has_static_report,
            has_cdr_report=state.has_cdr_report,
            has_dynamic_report=state.has_dynamic_report,
            has_url_analysis_report=state.has_url_analysis_report,
            created_at=state.created_at - timedelta(hours=1),
            updated_at=state.created_at - timedelta(hours=1),
        )
        self._states[previous_uuid] = previous
        return previous_uuid

    def mark_https_pcap_missing(self, submission_uuid: str) -> None:
        """Answer the HTTPS inspection capture download with 404, as a report without the
        capture does."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.https_pcap_available = False

    def mark_private(
        self,
        submission_uuid: str,
        owning_workspace: str = "other-workspace",
    ) -> None:
        """Mark a submission as private and owned by a different workspace."""
        state = self._states.get(submission_uuid)
        if state is None:
            raise KeyError(f"Unknown submission uuid: {submission_uuid}")
        state.private = True
        state.owning_workspace = owning_workspace

    def delete_submission(self, submission_uuid: str) -> None:
        """Remove a seeded submission from the fake."""
        state = self._states.pop(submission_uuid, None)
        if state is None:
            return
        if state.type == "file" and state.sha256 in self._sha_to_uuid:
            del self._sha_to_uuid[state.sha256]
        if state.type == "url" and state.url and state.url in self._url_to_uuid:
            del self._url_to_uuid[state.url]

    def _build_state(
        self,
        *,
        sha256: str,
        filename: str,
        kind: Literal["file", "url"],
        verdict: ThreatLevelStr,
        advance_after_polls: int,
        indicators: list[tuple[str, str, list[int]]] | None,
        network_threats: list[
            tuple[str, Literal["high", "medium", "low", "info"], Literal["http", "tls", "dns"]]
        ]
        | None,
        yara_rules: list[tuple[str, Literal["malicious", "suspicious", "benign"]]] | None,
        iocs: list[tuple[str, str]] | None,
        mitre_techniques: list[str] | None,
        include_static_report: bool,
        include_cdr_report: bool,
    ) -> SubmissionState:
        submission_uuid = _deterministic_uuid(f"sample::{sha256}")
        seeds_indicators = [
            IndicatorSeed(attack_code=ac, level=lvl, pids=list(pids))  # type: ignore[arg-type]
            for (ac, lvl, pids) in (indicators or [])
        ]
        seeds_threats = [
            NetworkThreatSeed(signature=sig, severity=sev, app_proto=ap)
            for (sig, sev, ap) in (network_threats or [])
        ]
        seeds_yara = [YaraRuleSeed(rule=r, level=lvl) for (r, lvl) in (yara_rules or [])]
        seeds_iocs = [IocSeed(type=t, value=v) for (t, v) in (iocs or [])]
        return SubmissionState(
            uuid=submission_uuid,
            sha256=sha256,
            type=kind,
            filename=filename,
            level=verdict,
            advance_after_polls=advance_after_polls,
            indicators=seeds_indicators,
            network_threats=seeds_threats,
            yara_rules=seeds_yara,
            iocs=seeds_iocs,
            mitre_techniques=list(mitre_techniques or []),
            has_static_report=include_static_report,
            has_cdr_report=include_cdr_report,
            artifact_ids=[f"art-{submission_uuid[:8]}-1"],
            media_ids=[f"media-{submission_uuid[:8]}-1"],
        )

    def _activate_pending_seed(self, sha256: str) -> SubmissionState:
        seed = self._pending_seeds.pop(sha256)
        self._states[seed.uuid] = seed
        self._sha_to_uuid[sha256] = seed.uuid
        return seed

    def _route_path(self, request: httpx.Request) -> str:
        return self._strip_prefix(request.url.path)

    def _strip_prefix(self, path: str) -> str:
        if self._path_prefix and path.startswith(self._path_prefix):
            return path[len(self._path_prefix) :] or "/"
        return path

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self._request_log.append(request)
        path = self._route_path(request)

        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer ") or not auth[len("bearer ") :].strip():
            return _error(
                401,
                "Unauthorized",
                "Authentication required",
                "UNAUTHORIZED",
            )

        match = match_route(request.method, path)
        if match is None:
            return _error(
                404,
                "Not Found",
                f"Route not handled by fake: {request.method} {path}",
                "NOT_FOUND",
            )

        if match.params.get("uuid") in self._deleted_uuids:
            return _error(404, "Not Found", "Submission not found", "NOT_FOUND")
        handler = self._handlers().get(match.name)
        if handler is None:
            return _error(
                404,
                "Not Found",
                f"No handler for route: {match.name}",
                "NOT_FOUND",
            )
        store_key = self._idempotency_store_key(request, match)
        fingerprint = "" if store_key is None else _request_fingerprint(request, match)
        if store_key is not None:
            stored = self._idempotency.get(store_key)
            if stored is not None:
                return _replay(stored, fingerprint)
        if match.name in _QUOTA_CHECKED_ROUTES:
            quota_error = self._quota_check()
            if quota_error is not None:
                return quota_error
        response = handler(request, match)
        if store_key is not None and response.is_success:
            self._idempotency[store_key] = (fingerprint, response)
        if not response.is_success or match.name not in LIST_ROUTES:
            return response
        response = _array_envelope(response)
        forced = self._forced_next.get(match.name)
        if forced is not None:
            response = _with_body(response, {**_response_body(response), "next": forced})
        return response

    def _idempotency_store_key(
        self, request: httpx.Request, match: RouteMatch
    ) -> tuple[str, str] | None:
        """The store key of a create request with an ``Idempotency-Key``. A URL download in
        return mode creates no submission, so it has none."""
        key = request.headers.get("idempotency-key")
        if not key or match.name not in _IDEMPOTENT_CREATE_ROUTES:
            return None
        if (
            match.name == "url_download"
            and (self._json_body(request) or {}).get("mode") == "return"
        ):
            return None
        return match.name, key

    def _handlers(self) -> dict[str, Callable[[httpx.Request, RouteMatch], httpx.Response]]:
        return {
            "get_version": self._handle_get_version,
            "get_user_info": self._handle_get_user_info,
            "get_quota": self._handle_get_quota,
            "get_metafields_all": self._handle_metafields_all,
            "get_metafields_by_type": self._handle_metafields_by_type,
            "get_environments": self._handle_environments,
            "get_device_presets": self._handle_device_presets,
            "list_network_configs": self._handle_list_network_configs,
            "list_submissions": self._handle_list_submissions,
            "get_submission_metrics": self._handle_get_submission_metrics,
            "get_submission": self._handle_get_submission,
            "add_submission_tag": self._handle_add_submission_tag,
            "remove_submission_tag": self._handle_remove_submission_tag,
            "set_submission_private": self._handle_set_submission_private,
            "delete_submission": self._handle_delete_submission,
            "search_by_sha256": self._handle_search_by_sha256,
            "create_sandbox": self._handle_create_file,
            "create_static": self._handle_create_static,
            "create_cdr": self._handle_create_cdr,
            "create_url_analysis": self._handle_create_url,
            "create_open_in_browser": self._handle_create_open_in_browser,
            "analyze_artifact": self._handle_analyze_artifact,
            "url_download": self._handle_url_download,
            "get_summary": self._handle_get_summary,
            "get_indicators": self._handle_get_indicators,
            "get_iocs": self._handle_get_iocs,
            "get_yara_rules": self._handle_get_yara_rules,
            "get_extracted_configs": self._handle_get_extracted_configs,
            "get_artifacts": self._handle_get_artifacts,
            "get_artifact": self._handle_get_artifact,
            "get_artifact_jobs": self._handle_get_artifact_jobs,
            "get_eml_analysis": self._handle_get_eml,
            "get_mitre": self._handle_get_mitre,
            "get_static_scan": self._handle_get_static_scan,
            "get_static_scan_strings": self._handle_get_static_scan_strings,
            "get_static_scan_strings_items": self._handle_get_static_scan_strings_items,
            "get_static_scan_string_facts": self._handle_get_static_scan_string_facts,
            "get_cdr": self._handle_get_cdr_report,
            "get_signature_check": self._handle_get_signature_check,
            "get_dynamic_session": self._handle_get_dynamic_session,
            "get_processes": self._handle_get_processes,
            "get_process_tree": self._handle_get_process_tree,
            "get_killchain": self._handle_get_killchain,
            "get_behaviours": self._handle_get_behaviours,
            "get_syscalls": self._handle_get_syscalls,
            "get_behaviour_summary": self._handle_get_behaviour_summary,
            "get_behaviour_facets": self._handle_get_behaviour_facets,
            "get_behaviour_matches": self._handle_get_behaviour_matches,
            "search_syscalls": self._handle_search_syscalls,
            "download_behaviour": self._handle_download_behaviour,
            "download_syscalls": self._handle_download_syscalls,
            "get_network_summary": self._handle_get_network_summary,
            "get_network_dns": self._handle_get_dns,
            "get_network_http": self._handle_get_http,
            "get_network_tcp": self._handle_get_tcp,
            "get_network_udp": self._handle_get_udp,
            "get_network_threats": self._handle_get_network_threats,
            "get_network_exfil_requests": self._handle_get_network_exfil_requests,
            "get_typed_credentials": self._handle_get_typed_credentials,
            "get_http_request_packets": self._handle_get_http_request_packets,
            "get_tcp_connection_packets": self._handle_get_tcp_connection_packets,
            "get_udp_connection_packets": self._handle_get_udp_connection_packets,
            "get_network_endpoints": self._handle_get_network_endpoints,
            "get_network_host_flows": self._handle_get_network_host_flows,
            "get_ai_report": self._handle_get_ai_report,
            "regenerate_ai_report": self._handle_regenerate_ai_report,
            "get_verdict": self._handle_get_verdict,
            "get_run": self._handle_get_run,
            "download_iocs": self._handle_download_iocs,
            "download_pcap": self._handle_download_pcap,
            "download_archive": self._handle_download_archive,
            "download_https_pcap": self._handle_download_https_pcap,
            "download_sample": self._handle_download_sample,
            "download_artifact": self._handle_download_artifact,
            "download_yara_rule": self._handle_download_yara_rule,
            "download_artifact_yara_rule": self._handle_download_artifact_yara_rule,
            "download_html_report": self._handle_download_html,
            "download_stix_report": self._handle_download_stix,
            "get_pdf_report_status": self._handle_get_pdf_report_status,
            "download_pdf_report": self._handle_download_pdf,
            "download_cdr": self._handle_download_cdr,
            "get_url_analysis": self._handle_get_url_analysis,
            "get_url_analysis_session": self._handle_get_url_analysis_session,
            "get_url_analysis_indicators": self._handle_get_url_analysis_indicators,
            "get_similar_url_analyses": self._handle_get_similar_url_analyses,
            "get_url_analysis_indicator_evidence": (
                self._handle_get_url_analysis_indicator_evidence
            ),
            "get_url_analysis_browser_section": self._handle_get_url_analysis_browser_section,
            "start_url_analysis_session": self._handle_start_url_analysis_session,
            "restart_url_analysis_session": self._handle_restart_url_analysis_session,
            "stop_url_analysis_session": self._handle_stop_url_analysis_session,
            "extend_url_analysis_session": self._handle_extend_url_analysis_session,
            "extend_dynamic_session": self._handle_extend_dynamic_session,
            "stop_dynamic_session": self._handle_stop_dynamic_session,
            "restart_url_analysis": self._handle_restart_url_analysis,
            "get_screenshot": self._handle_get_screenshot,
            "list_media": self._handle_list_media,
            "get_media_file": self._handle_get_media_file,
        }

    @staticmethod
    def _query(request: httpx.Request) -> dict[str, list[str]]:
        return parse_qs(
            request.url.query.decode("ascii")
            if isinstance(request.url.query, bytes)
            else request.url.query
        )

    @staticmethod
    def _split(query: dict[str, list[str]], key: str) -> set[str] | None:
        """Read a multi-value filter sent as a comma list, as repeated keys, or both."""
        if key not in query:
            return None
        return {part for raw in query[key] for part in raw.split(",") if part}

    @staticmethod
    def _first(query: dict[str, list[str]], key: str) -> str | None:
        values = query.get(key)
        if not values:
            return None
        return values[0]

    @staticmethod
    def _int(query: dict[str, list[str]], key: str) -> int | None:
        raw = FakeThreatZoneAPI._first(query, key)
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError as exc:
            raise _BadQueryParam(key) from exc

    @staticmethod
    def _page_size(query: dict[str, list[str]]) -> int | None:
        """Read ``pageSize``, or its silent alias ``limit``."""
        key = "pageSize" if "pageSize" in query else "limit"
        try:
            return FakeThreatZoneAPI._int(query, key)
        except _BadQueryParam as exc:
            raise _BadQueryParam("pageSize") from exc

    @staticmethod
    def _host_flow_page_size(query: dict[str, list[str]]) -> int | None:
        """Read ``pageSize``, or its silent aliases ``first`` and ``limit``."""
        key = next((name for name in ("pageSize", "first", "limit") if name in query), "pageSize")
        try:
            return FakeThreatZoneAPI._int(query, key)
        except _BadQueryParam as exc:
            raise _BadQueryParam("pageSize") from exc

    @staticmethod
    def _float(query: dict[str, list[str]], key: str) -> float | None:
        raw = FakeThreatZoneAPI._first(query, key)
        if raw is None:
            return None
        try:
            return float(raw)
        except ValueError as exc:
            raise _BadQueryParam(key) from exc

    @staticmethod
    def _strict_bool(query: dict[str, list[str]], key: str) -> bool | None:
        raw = FakeThreatZoneAPI._first(query, key)
        if raw is None:
            return None
        if raw not in ("true", "false"):
            raise _BadQueryParam(key)
        return raw == "true"

    @staticmethod
    def _text_list(query: dict[str, list[str]], key: str) -> list[str] | None:
        raw = FakeThreatZoneAPI._first(query, key)
        if raw is None:
            return None
        return [part.strip() for part in raw.split(",") if part.strip()]

    @staticmethod
    def _int_list(query: dict[str, list[str]], key: str) -> list[int] | None:
        parts = FakeThreatZoneAPI._text_list(query, key)
        if parts is None:
            return None
        if not all(part.isdigit() for part in parts):
            raise _BadQueryParam(key)
        return [int(part) for part in parts]

    @staticmethod
    def _search_text(query: dict[str, list[str]], alias: str) -> str | None:
        """The ``search`` value, or the value of its old name ``alias``."""
        return FakeThreatZoneAPI._first(query, "search") or FakeThreatZoneAPI._first(query, alias)

    @staticmethod
    def _repeated(query: dict[str, list[str]], key: str) -> list[str] | None:
        """Read a multi-value filter sent as repeated keys, as a comma list, or both."""
        if key not in query:
            return None
        return [part for raw in query[key] for part in raw.split(",") if part]

    def _behaviour_filter(
        self, query: dict[str, list[str]], *, free_text: bool = True
    ) -> _responses.BehaviourFilter:
        return _responses.BehaviourFilter(
            event_type=self._first(query, "type"),
            pid=self._int(query, "pid"),
            operation=self._first(query, "operation"),
            process_name=self._first(query, "processName"),
            event_ids=self._int_list(query, "eventIds"),
            pids=self._int_list(query, "pids"),
            parent_pids=self._int_list(query, "parentPids"),
            types=self._text_list(query, "types"),
            operations=self._text_list(query, "operations"),
            statuses=self._text_list(query, "statuses"),
            process_name_contains=self._first(query, "processNameContains"),
            from_timestamp=self._float(query, "fromTimestamp"),
            to_timestamp=self._float(query, "toTimestamp"),
            syscall_line_from=self._int(query, "syscallLineFrom"),
            syscall_line_to=self._int(query, "syscallLineTo"),
            text=self._search_text(query, "text") if free_text else None,
            fields={
                key[len("field.") :]: values
                for key, values in query.items()
                if key.startswith("field.")
            },
        )

    @staticmethod
    def _behaviour_indexing_error() -> httpx.Response:
        return _error(
            503,
            "Service Unavailable",
            "The behaviour index of this submission is being built. Retry after 90 seconds.",
            "BEHAVIOUR_INDEX_BUILDING",
            {"retryAfterSeconds": 90},
        )

    @staticmethod
    def _bad_query_param(param: str, message: str | None = None) -> httpx.Response:
        return _error(
            400,
            "Bad Request",
            message or f"Invalid query parameter: {param}",
            "INVALID_QUERY_PARAM",
            {"field": param},
        )

    def _require_state(
        self, uuid_param: str
    ) -> tuple[SubmissionState | None, httpx.Response | None]:
        """A private submission of another workspace returns the same 404 as a missing one, so
        the caller cannot tell that the submission exists."""
        state = self._states.get(uuid_param)
        if state is None or (state.private and state.owning_workspace != _CALLER_WORKSPACE):
            return None, _error(404, "Not Found", "Submission not found", "NOT_FOUND")
        return state, None

    @staticmethod
    def _limit_response(
        status_code: int,
        error: str,
        message: str,
        code: str,
        retry_after: int,
        limit: str | None = None,
    ) -> httpx.Response:
        details: dict[str, object] = {"retryAfterSeconds": retry_after}
        if limit is not None:
            details["limit"] = limit
        response = _json_payload(
            {
                "statusCode": status_code,
                "error": error,
                "message": message,
                "code": code,
                "details": details,
            },
            status_code=status_code,
        )
        response.headers["Retry-After"] = str(retry_after)
        return response

    def _heavy_route_limit(self) -> httpx.Response | None:
        if self._heavy_route_retry_after is None:
            return None
        return self._limit_response(
            429,
            "Too Many Requests",
            "Heavy route rate limit exceeded: 30 requests per minute for each API token. "
            f"Retry after {self._heavy_route_retry_after} seconds.",
            "RATE_LIMIT_EXCEEDED",
            self._heavy_route_retry_after,
            limit="heavy_route",
        )

    def _session_service_check(self) -> httpx.Response | None:
        if self._session_service_retry_after is None:
            return None
        return self._session_service_unavailable(self._session_service_retry_after)

    def _session_service_unavailable(self, retry_after: int = 30) -> httpx.Response:
        return self._limit_response(
            503,
            "Service Unavailable",
            "The session service did not accept the command. Retry shortly.",
            "SESSION_SERVICE_UNAVAILABLE",
            retry_after,
        )

    def _quota_check(self) -> httpx.Response | None:
        if self._quota_retry_after is None:
            return None
        return self._limit_response(
            503,
            "Service Unavailable",
            "Submission quota cannot be checked right now. Retry shortly.",
            "QUOTA_UNAVAILABLE",
            self._quota_retry_after,
        )

    def _require_dynamic(self, state: SubmissionState) -> httpx.Response | None:
        if not state.has_dynamic_report:
            return _error(
                409,
                "Conflict",
                "Dynamic report is not available",
                "DYNAMIC_REPORT_UNAVAILABLE",
                {
                    "submissionUuid": state.uuid,
                    "requiredReport": "dynamic",
                    "currentStatus": "not_started",
                    "availableReports": state.available_reports(),
                },
            )
        return None

    def _require_static(self, state: SubmissionState) -> httpx.Response | None:
        if not state.has_static_report:
            return _error(
                409,
                "Conflict",
                "Static report is not available",
                "STATIC_REPORT_UNAVAILABLE",
                {
                    "submissionUuid": state.uuid,
                    "requiredReport": "static",
                    "currentStatus": "not_started",
                    "availableReports": state.available_reports(),
                },
            )
        return None

    def _require_cdr(self, state: SubmissionState) -> httpx.Response | None:
        if not state.has_cdr_report:
            return _error(
                409,
                "Conflict",
                "CDR report is not available",
                "CDR_REPORT_UNAVAILABLE",
                {
                    "submissionUuid": state.uuid,
                    "requiredReport": "cdr",
                    "currentStatus": "not_started",
                    "availableReports": state.available_reports(),
                },
            )
        return None

    def _require_url_submission(self, state: SubmissionState) -> httpx.Response | None:
        """Interactive sessions exist only on URL submissions, report or not."""
        if state.type != "url":
            return _error(
                409,
                "Conflict",
                "This submission is not a URL submission, so it has no interactive session.",
                "URL_ANALYSIS_REPORT_UNAVAILABLE",
                {
                    "submissionUuid": state.uuid,
                    "requiredReport": "url_analysis",
                    "currentStatus": "not_started",
                    "availableReports": state.available_reports(),
                },
            )
        return None

    def _require_url_analysis(self, state: SubmissionState) -> httpx.Response | None:
        if not state.has_url_analysis_report:
            return _error(
                409,
                "Conflict",
                "URL analysis report is not available",
                "URL_ANALYSIS_REPORT_UNAVAILABLE",
                {
                    "submissionUuid": state.uuid,
                    "requiredReport": "url_analysis",
                    "currentStatus": "not_started",
                    "availableReports": state.available_reports(),
                },
            )
        return None

    def _handle_get_version(self, _request: httpx.Request, _match: RouteMatch) -> httpx.Response:
        return _json(_responses.build_api_version())

    def _handle_get_user_info(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del request, match
        return _json(_responses.build_user_info())

    def _handle_get_quota(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del request, match
        return _json(_responses.build_quota())

    def _handle_metafields_all(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del request, match
        return _json(_responses.build_metafields())

    def _handle_metafields_by_type(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        del request
        scan_type = (
            "url_analysis" if match.params["scan_type"] == "url" else match.params["scan_type"]
        )
        if scan_type not in {"sandbox", "static", "cdr", "url_analysis", "open_in_browser"}:
            return _error(
                400,
                "Bad Request",
                f"Unknown scan type: {scan_type}",
                "INVALID_QUERY_PARAM",
                {"field": "scan_type"},
            )
        items = _responses.build_metafields_for(scan_type)
        return _json_list(list(items))

    def _handle_environments(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del request, match
        return _json_list(list(_responses.build_environments()))

    def _handle_device_presets(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del request, match
        return _json_list(list(_responses.build_device_presets()))

    def _handle_list_network_configs(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        del request, match
        return _json(_responses.build_network_configs())

    def _handle_list_submissions(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        try:
            query = self._query(request)
            page = self._int(query, "page") or 1
            page_size = self._page_size(query) or 20
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        if page_size < 1 or page_size > 100:
            return _error(
                400,
                "Bad Request",
                "pageSize must be between 1 and 100",
                "INVALID_QUERY_PARAM",
                {"field": "pageSize"},
            )
        if page < 1:
            return _error(
                400,
                "Bad Request",
                "page must be >= 1",
                "INVALID_QUERY_PARAM",
                {"field": "page"},
            )
        items = self._filtered_submissions(query)
        return _paged(
            request, _responses.build_paginated_submissions(items, page=page, page_size=page_size)
        )

    def _filtered_submissions(self, query: dict[str, list[str]]) -> list[SubmissionState]:
        items = list(self._states.values())
        sha_filter = self._first(query, "sha256")
        if sha_filter:
            items = [s for s in items if s.sha256 == sha_filter]
        type_filter = self._first(query, "type")
        if type_filter:
            items = [s for s in items if s.type == type_filter]
        family_filter = {name.lower() for name in query.get("family", [])}
        if family_filter:
            items = [s for s in items if family_filter & {f.name.lower() for f in s.families}]
        config_filter = self._first(query, "configExtracted")
        if config_filter is not None:
            wanted = config_filter == "true"
            items = [s for s in items if (s.config_count > 0) == wanted]
        return items

    def _handle_get_submission_metrics(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        del match
        items = self._filtered_submissions(self._query(request))
        return _json(_responses.build_submission_metrics(items))

    def _handle_get_submission(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        uuid_param = match.params["uuid"]
        state, err = self._require_state(uuid_param)
        if err is not None or state is None:
            assert err is not None
            return err
        self._poll_counts[state.uuid] += 1
        state.bump_poll()
        return _json(_responses.build_submission(state))

    def _handle_add_submission_tag(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        value = (self._json_body(request) or {}).get("value")
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= _USER_TAG_MAX_LENGTH
            or value in _RESERVED_TAG_VALUES
        ):
            return _error(
                400,
                "Bad Request",
                "value must be a string of 1 to 24 characters and not a reserved value",
                "INVALID_REQUEST_BODY",
                {"field": "value"},
            )
        if len(state.user_tags) >= _USER_TAG_LIMIT:
            return _error(
                409,
                "Conflict",
                "A submission has at most 3 user tags. Remove a tag first.",
                "TAG_LIMIT_REACHED",
            )
        if value in state.user_tags:
            return _error(409, "Conflict", "This tag already exists on the submission.", "CONFLICT")
        state.user_tags.append(value)
        return _json_payload(_responses.build_tag_list(state), status_code=201)

    def _handle_remove_submission_tag(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        value = match.params["value"]
        if value not in state.user_tags:
            return _error(
                404, "Not Found", "The submission has no user tag with this value.", "NOT_FOUND"
            )
        state.user_tags.remove(value)
        return _json_payload(_responses.build_tag_list(state))

    def _handle_set_submission_private(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        private = (self._json_body(request) or {}).get("private")
        if not isinstance(private, bool):
            return _error(
                400,
                "Bad Request",
                "private must be a boolean value",
                "INVALID_REQUEST_BODY",
                {"field": "private"},
            )
        state.private = private
        return _json(_responses.build_submission(state))

    def _handle_delete_submission(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        self.delete_submission(state.uuid)
        self._deleted_uuids.add(state.uuid)
        return httpx.Response(204)

    def _handle_search_by_sha256(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        sha = match.params["sha256"]
        try:
            query = self._query(request)
            page = self._int(query, "page") or 1
            page_size = self._page_size(query) or 20
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        scope = self._first(query, "scope") or "workspace"
        if scope not in {"workspace", "public"}:
            return self._bad_query_param("scope", "scope must be workspace or public.")
        if sha in self._pending_seeds:
            self._activate_pending_seed(sha)
        results = sorted(
            (s for s in self._states.values() if s.sha256 == sha and _in_search_scope(s, scope)),
            key=lambda s: s.created_at,
            reverse=True,
        )
        rows = [
            _responses.build_submission_search_row(s).model_dump(mode="json", by_alias=True)
            for s in results
        ]
        return _paged(
            request, _responses.page_rows(rows, page=page, page_size=page_size, default_size=20)
        )

    def _create_submission(
        self,
        request: httpx.Request,
        *,
        kind: Literal["file"],
        seed_filename: str,
        ensure_dynamic: bool,
        ensure_static: bool,
        ensure_cdr: bool,
    ) -> httpx.Response:
        del request
        sha = next(iter(self._pending_seeds.keys()), None)
        if sha is not None:
            state = self._activate_pending_seed(sha)
        else:
            generated_sha = _deterministic_sha256(f"auto::{uuid.uuid4()}")
            state = self._build_state(
                sha256=generated_sha,
                filename=seed_filename,
                kind=kind,
                verdict="unknown",
                advance_after_polls=2,
                indicators=None,
                network_threats=None,
                yara_rules=None,
                iocs=None,
                mitre_techniques=None,
                include_static_report=False,
                include_cdr_report=False,
            )
            self._states[state.uuid] = state
            self._sha_to_uuid[generated_sha] = state.uuid
        if ensure_dynamic:
            state.has_dynamic_report = True
        if ensure_static:
            state.has_static_report = True
        if ensure_cdr:
            state.has_cdr_report = True
        return _json(_responses.build_submission_created(state), status_code=200)

    def _handle_create_file(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        return self._create_submission(
            request,
            kind="file",
            seed_filename="sample.exe",
            ensure_dynamic=True,
            ensure_static=False,
            ensure_cdr=False,
        )

    def _handle_create_static(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        return self._create_submission(
            request,
            kind="file",
            seed_filename="sample.bin",
            ensure_dynamic=False,
            ensure_static=True,
            ensure_cdr=False,
        )

    def _handle_create_cdr(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        return self._create_submission(
            request,
            kind="file",
            seed_filename="sample.docx",
            ensure_dynamic=False,
            ensure_static=False,
            ensure_cdr=True,
        )

    def _handle_create_url(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        try:
            payload = json.loads(request.content.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            payload = {}
        target_url = str(payload.get("url") or "https://auto.example.com")
        existing_uuid = self._url_to_uuid.get(target_url)
        if existing_uuid:
            state = self._states[existing_uuid]
        else:
            self.register_url_analysis(url=target_url, verdict="unknown")
            state = self._states[self._url_to_uuid[target_url]]
        self._apply_url_options(state, payload)
        return _json(_responses.build_submission_created(state), status_code=200)

    @staticmethod
    def _apply_url_options(state: SubmissionState, payload: dict[str, Any]) -> None:
        """Start the browser session and record the create-time session options the SDK
        sent. Every URL analysis starts the browser session."""
        state.session_started = True
        metafields = payload.get("metafields")
        if isinstance(metafields, dict):
            state.metafields = dict(metafields)
            preset_id = metafields.get("device_preset")
            if isinstance(preset_id, str):
                state.session_device_preset_id = preset_id
                state.session_device_preset_name = _responses.device_preset_name_for(preset_id)
            timeout = metafields.get("timeout")
            if isinstance(timeout, int):
                state.session_duration_seconds = timeout

        configurations = payload.get("configurations")
        if isinstance(configurations, dict):
            network_config = configurations.get("networkConfig")
            if isinstance(network_config, str):
                state.session_network_config_id = network_config
            duration = configurations.get("sessionDurationSeconds")
            if isinstance(duration, int):
                state.session_duration_seconds = duration

    def _handle_create_open_in_browser(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        del match
        try:
            payload = json.loads(request.content.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            payload = {}
        target_url = str(payload.get("url") or "https://auto.example.com")
        existing_uuid = self._url_to_uuid.get(target_url)
        if existing_uuid:
            state = self._states[existing_uuid]
        else:
            self.register_url_analysis(url=target_url, verdict="unknown")
            state = self._states[self._url_to_uuid[target_url]]
        state.has_dynamic_report = True
        return _json(_responses.build_submission_created(state), status_code=200)

    def _handle_analyze_artifact(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        parent, err = self._require_state(match.params["uuid"])
        if err is not None or parent is None:
            assert err is not None
            return err
        artifact_id = match.params["artifact_id"]
        if artifact_id not in parent.artifact_ids:
            return _error(
                404,
                "Not Found",
                "Artifact not found",
                "ARTIFACT_NOT_FOUND",
                {"submissionUuid": parent.uuid, "artifactId": artifact_id},
            )
        response = self._create_submission(
            request,
            kind="file",
            seed_filename=f"{artifact_id}.bin",
            ensure_dynamic=True,
            ensure_static=False,
            ensure_cdr=False,
        )
        return httpx.Response(201, content=response.content, headers=response.headers)

    def _handle_url_download(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        del match
        payload = self._json_body(request) or {}
        target_url = payload.get("url")
        if not isinstance(target_url, str) or urlparse(target_url).scheme not in ("http", "https"):
            return _error(
                400,
                "Bad Request",
                "url must be an http or https URL",
                "INVALID_QUERY_PARAM",
                {"field": "url"},
            )
        mode = payload.get("mode", "submit")
        if mode not in _URL_DOWNLOAD_MODES:
            return _error(
                400,
                "Bad Request",
                "mode must be one of the following values: submit, return",
                "INVALID_QUERY_PARAM",
                {"field": "mode"},
            )
        filename = urlparse(target_url).path.rstrip("/").rsplit("/", 1)[-1] or "download.bin"
        if mode == "return":
            return self._url_download_return(payload, target_url, filename)

        quota_error = self._quota_check()
        if quota_error is not None:
            return quota_error
        sha = _deterministic_sha256(f"url_download::{target_url}")
        state = self._build_state(
            sha256=sha,
            filename=filename,
            kind="file",
            verdict="unknown",
            advance_after_polls=2,
            indicators=None,
            network_threats=None,
            yara_rules=None,
            iocs=None,
            mitre_techniques=None,
            include_static_report=False,
            include_cdr_report=False,
        )
        state.private = payload.get("private") is True
        self._states[state.uuid] = state
        self._sha_to_uuid[sha] = state.uuid
        return _json(
            _responses.build_url_download_submission(
                state, final_url=target_url, mimetype="application/octet-stream"
            ),
            status_code=201,
        )

    @staticmethod
    def _url_download_return(
        payload: dict[str, Any], target_url: str, filename: str
    ) -> httpx.Response:
        for field_name in _URL_DOWNLOAD_SUBMIT_ONLY_FIELDS:
            if field_name in payload:
                return _error(
                    400,
                    "Bad Request",
                    f"{field_name} is accepted only when mode is submit",
                    "INVALID_QUERY_PARAM",
                    {"field": field_name},
                )
        content = _responses.FAKE_URL_DOWNLOAD_BYTES
        encoded_name = quote(filename, safe="")
        return httpx.Response(
            200,
            content=_build_minimal_zip(filename, content),
            headers={
                "content-type": "application/zip",
                "content-disposition": f"attachment; filename*=UTF-8''{encoded_name}.zip",
                "x-file-name": encoded_name,
                "x-file-mimetype": "application/octet-stream",
                "x-file-size": str(len(content)),
                "x-file-sha256": hashlib.sha256(content).hexdigest(),
                "x-final-url": target_url,
            },
        )

    def _handle_get_summary(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        return _json(_responses.build_overview_summary(state))

    def _handle_get_indicators(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        try:
            query = self._query(request)
            page = self._int(query, "page")
            page_size = self._page_size(query)
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        if page_size is not None and (page_size < 1 or page_size > 100):
            return _error(
                400,
                "Bad Request",
                "pageSize must be between 1 and 100",
                "INVALID_QUERY_PARAM",
                {"field": "pageSize"},
            )
        raw_pid = self._first(query, "pid")
        pid_value: int | None = int(raw_pid) if raw_pid is not None else None
        view = self._first(query, "view")
        if view not in (None, "full", "compact"):
            return self._bad_query_param("view")
        try:
            in_verdict_chain = self._strict_bool(query, "inVerdictChain")
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        return _paged(
            request,
            _responses.build_indicators_response(
                state,
                level=self._first(query, "level"),
                category=self._first(query, "category"),
                pid=pid_value,
                attack_code=self._first(query, "attackCode"),
                page=page,
                page_size=page_size,
                in_verdict_chain=in_verdict_chain,
                compact=view == "compact",
            ),
        )

    def _handle_get_iocs(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        try:
            query = self._query(request)
            page = self._int(query, "page")
            page_size = self._page_size(query)
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        try:
            ioc_query = self._ioc_query(query)
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        return _paged(
            request,
            _responses.build_iocs_response(state, page=page, page_size=page_size, query=ioc_query),
        )

    def _ioc_query(self, query: dict[str, list[str]]) -> _responses.IocQuery:
        closed = {
            "labelled": _responses.IOC_LABELLED_FILTERS,
            "group": _responses.IOC_GROUPS,
            "sort": _responses.IOC_SORTS,
        }
        for key, allowed in closed.items():
            value = self._first(query, key)
            if value is not None and value not in allowed:
                raise _BadQueryParam(key)
        source = self._text_list(query, "source")
        if source is not None and not set(source) <= _responses.IOC_SOURCES:
            raise _BadQueryParam("source")
        grade = self._text_list(query, "grade")
        if grade is not None and not set(grade) <= _responses.IOC_GRADE_FILTERS:
            raise _BadQueryParam("grade")
        return _responses.IocQuery(
            types=self._repeated(query, "types") or self._repeated(query, "type"),
            tier=self._first(query, "tier"),
            source=source,
            grade=grade,
            exported=self._strict_bool(query, "exported"),
            labelled=self._first(query, "labelled"),
            group=self._first(query, "group"),
            sort=self._first(query, "sort"),
            artifacts=[part for raw in query["artifacts"] for part in raw.split(",") if part]
            if "artifacts" in query
            else None,
            pid=self._int(query, "pid"),
            search=self._first(query, "search"),
        )

    def _handle_get_yara_rules(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        try:
            query = self._query(request)
            page = self._int(query, "page")
            page_size = self._page_size(query)
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        return _paged(
            request,
            _responses.build_yara_rules_response(
                state,
                level=self._first(query, "level"),
                page=page,
                page_size=page_size,
            ),
        )

    def _handle_get_extracted_configs(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        return _json(_responses.build_extracted_configs_response(state))

    def _handle_get_artifacts(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        query = self._query(request)
        source = self._first(query, "source")
        if source is not None and source not in _responses.ARTIFACT_SOURCES:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: source={source}",
                "INVALID_QUERY_PARAM",
                {"field": "source"},
            )
        try:
            page = self._int(query, "page")
            page_size = self._page_size(query)
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page is not None and page < 1:
            return self._bad_query_param("page")
        if page_size is not None and not 1 <= page_size <= 100:
            return self._bad_query_param("pageSize")
        return _paged(
            request,
            _responses.build_artifacts_response(
                state,
                source=source,
                types=self._split(query, "type"),
                analysis_statuses=self._split(query, "analysisStatus"),
                page=page,
                page_size=page_size,
            ),
        )

    def _handle_get_artifact(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        artifact = _responses.build_artifact(state, match.params["artifact_id"])
        if artifact is None:
            return _error(
                404,
                "Not Found",
                "Artifact not found for the given submission.",
                "ARTIFACT_NOT_FOUND",
                {"submissionUuid": state.uuid, "artifactId": match.params["artifact_id"]},
            )
        return _json(artifact)

    def _handle_get_artifact_jobs(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        artifact_id = match.params["artifact_id"]
        if artifact_id not in state.artifact_ids:
            return _error(
                404,
                "Not Found",
                "Artifact not found for the given submission.",
                "ARTIFACT_NOT_FOUND",
                {"submissionUuid": state.uuid, "artifactId": artifact_id},
            )
        jobs = _responses.build_artifact_jobs()
        return _json_payload(
            _responses.all_rows([job.model_dump(mode="json", by_alias=True) for job in jobs])
        )

    def _handle_get_eml(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        return _json_list(list(_responses.build_eml_analysis(state)))

    def _handle_get_mitre(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        return _json(_responses.build_mitre_response(state))

    def _handle_get_static_scan(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_static(state)
        if guard is not None:
            return guard
        return _json(_responses.build_static_scan_response(state))

    def _handle_get_static_scan_strings(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_static(state)
        if guard is not None:
            return guard
        payload = _responses.build_static_scan_strings(state)
        return _binary(json.dumps(payload).encode("utf-8"), "application/json")

    def _handle_get_static_scan_strings_items(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_static(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        try:
            query = self._query(request)
            start = self._int(query, "start")
            end = self._int(query, "end")
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if start is not None and start < 0:
            return self._bad_query_param("start", "start must not be less than 0")
        if end is not None and end < 0:
            return self._bad_query_param("end", "end must not be less than 0")
        if (
            start is not None
            and end is not None
            and end - start > _responses.STRINGS_WINDOW_MAX_SPAN
        ):
            return self._bad_query_param(
                "end", f"end - start must not exceed {_responses.STRINGS_WINDOW_MAX_SPAN}"
            )
        search = self._first(query, "search")
        if search is not None and len(search) > _responses.STRINGS_SEARCH_MAX_LENGTH:
            return self._bad_query_param(
                "search",
                f"search must be {_responses.STRINGS_SEARCH_MAX_LENGTH} characters or less",
            )
        return _json(
            _responses.build_static_scan_strings_page(state, start=start, end=end, search=search)
        )

    def _handle_get_static_scan_string_facts(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_static(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        return _json(_responses.build_static_scan_string_facts(state))

    def _handle_get_cdr_report(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_cdr(state)
        if guard is not None:
            return guard
        return _json(_responses.build_cdr_response(state))

    def _handle_get_signature_check(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_static(state)
        if guard is not None:
            return guard
        return _json(_responses.build_signature_check_response(state))

    def _handle_get_dynamic_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        """Any file submission answers 200, ``unavailable`` unless its run is in progress. A
        URL submission answers 409 without details, as the real route does. The fake has one
        caller, so the workspace of a submission decides whether the link is sent; the real
        API sends it to the submitter and the workspace admins."""
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        if state.type == "url":
            return _error(
                409,
                "Conflict",
                "This is a URL submission, so it has no sandbox VM. "
                "Use GET /submissions/{uuid}/url-analysis/session.",
                "DYNAMIC_REPORT_UNAVAILABLE",
            )
        return _json(
            _responses.build_dynamic_session(
                state, can_open_live_view=state.owning_workspace == _CALLER_WORKSPACE
            )
        )

    def _handle_get_processes(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _json(_responses.build_processes_response(state))

    def _handle_get_process_tree(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _json(_responses.build_process_tree_response(state))

    def _handle_get_killchain(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        return _json(_responses.build_killchain_response(state))

    def _handle_get_behaviours(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        query = self._query(request)
        uses_index = any(key in _BEHAVIOUR_INDEX_KEYS or key.startswith("field.") for key in query)
        if uses_index:
            limited = self._heavy_route_limit()
            if limited is not None:
                return limited
        try:
            page = self._int(query, "page")
            page_size = self._page_size(query)
            behaviour_filter = self._behaviour_filter(query)
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page_size is not None and (page_size < 1 or page_size > 500):
            return self._bad_query_param("pageSize", "pageSize must be between 1 and 500")
        if uses_index and not state.behaviour_index_ready:
            return self._behaviour_indexing_error()
        return _paged(
            request,
            _responses.build_behaviours_response(
                state,
                behaviour_filter=behaviour_filter,
                uses_index=uses_index,
                sort=self._first(query, "sort"),
                page=page,
                page_size=page_size,
            ),
        )

    def _handle_get_behaviour_summary(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        if not state.behaviour_index_ready:
            return self._behaviour_indexing_error()
        return _json(_responses.build_behaviour_summary(state))

    def _handle_get_behaviour_facets(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        try:
            query = self._query(request)
            first = self._int(query, "first")
            behaviour_filter = self._behaviour_filter(query, free_text=False)
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        facet_field = self._first(query, "field")
        if facet_field not in _BEHAVIOUR_FACET_FIELDS:
            return self._bad_query_param("field")
        if "text" in query:
            return self._bad_query_param("text", "text is not allowed on this route")
        if first is not None and (first < 1 or first > 2000):
            return self._bad_query_param("first", "first must be between 1 and 2000")
        if not state.behaviour_index_ready:
            return self._behaviour_indexing_error()
        return _json(
            _responses.build_behaviour_facets(
                state,
                facet_field=facet_field,
                behaviour_filter=behaviour_filter,
                contains=self._search_text(query, "contains"),
                first=first,
            )
        )

    def _handle_get_behaviour_matches(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        query = self._query(request)
        texts = query.get("search") or query.get("text", [])
        if not 1 <= len(texts) <= _BEHAVIOUR_MATCH_TEXTS_MAX:
            return self._bad_query_param(
                "search", f"search must have 1 to {_BEHAVIOUR_MATCH_TEXTS_MAX} values"
            )
        if any(not 2 <= len(text) <= 260 for text in texts):
            return self._bad_query_param("search", "each search must have 2 to 260 characters")
        if not state.behaviour_index_ready:
            return self._behaviour_indexing_error()
        return _json(_responses.build_behaviour_matches(state, texts))

    def _handle_get_syscalls(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        try:
            query = self._query(request)
            page = self._int(query, "page")
            page_size = self._page_size(query)
        except _BadQueryParam as exc:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {exc.param}",
                "INVALID_QUERY_PARAM",
                {"field": exc.param},
            )
        if page_size is not None and (page_size < 1 or page_size > 2000):
            return _error(
                400,
                "Bad Request",
                "pageSize must be between 1 and 2000",
                "INVALID_QUERY_PARAM",
                {"field": "pageSize"},
            )
        return _paged(
            request, _responses.build_syscalls_response(state, page=page, page_size=page_size)
        )

    def _handle_search_syscalls(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        try:
            query = self._query(request)
            pids = self._int_list(query, "pids")
            after_line = self._int(query, "afterLine")
            page_size = self._page_size(query)
            page = self._int(query, "page")
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        text = (self._search_text(query, "query") or "").strip()
        if not 3 <= len(text) <= 200:
            return self._bad_query_param("search", "search must be 3 to 200 characters")
        failed_only = self._first(query, "failedOnly")
        if failed_only not in (None, "true", "false"):
            return self._bad_query_param("failedOnly", "failedOnly must be true or false")
        if after_line is not None and after_line < 0:
            return self._bad_query_param("afterLine", "afterLine must not be below 0")
        if page_size is not None and (page_size < 1 or page_size > 500):
            return self._bad_query_param("pageSize", "pageSize must be between 1 and 500")
        return _json(
            _responses.build_syscall_search_result(
                state,
                query=text,
                pids=pids,
                failed_only=failed_only == "true",
                apis=self._text_list(query, "apis"),
                after_line=after_line or 0,
                page=page or 1,
                page_size=page_size if page_size is not None else 200,
                next_link=lambda next_after: _syscall_search_next_link(
                    request,
                    after_line=next_after,
                    page=(page or 1) + 1,
                    page_size=page_size if page_size is not None else 200,
                ),
            )
        )

    def _handle_get_network_summary(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _json(_responses.build_network_summary(state))

    def _handle_get_dns(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_dns_queries(state)))

    def _handle_get_http(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_http_requests(state)))

    def _handle_get_tcp(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_tcp_connections(state)))

    def _handle_get_udp(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_udp_connections(state)))

    def _handle_get_network_threats(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_network_threats(state)))

    def _handle_get_network_exfil_requests(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(
            request,
            list(_responses.build_network_exfil_requests(state, page_size=None, skip=None)),
        )

    def _handle_get_typed_credentials(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return self._network_page(request, list(_responses.build_typed_credentials(state)))

    def _network_page(self, request: httpx.Request, rows: list[BaseModel]) -> httpx.Response:
        try:
            query = self._query(request)
            page_size = self._page_size(query)
            skip = self._int(query, "skip")
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page_size is not None and not 1 <= page_size <= _NETWORK_LIST_MAX_LIMIT:
            return self._bad_query_param("pageSize")
        if skip is not None and skip < 0:
            return self._bad_query_param("skip")
        start = skip or 0
        size = page_size or _NETWORK_LIST_MAX_LIMIT
        items = [row.model_dump(mode="json", by_alias=True) for row in rows[start : start + size]]
        more = bool(items) and start + len(items) < len(rows)
        return _json_payload(
            {
                "items": items,
                "total": len(rows),
                "page": start // size + 1,
                "pageSize": size,
                "next": _next_link(request, "skip", start + size) if more else None,
            }
        )

    def _require_dynamic_state(
        self, match: RouteMatch
    ) -> tuple[SubmissionState | None, httpx.Response | None]:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            return None, err
        guard = self._require_dynamic(state)
        if guard is not None:
            return None, guard
        return state, None

    @staticmethod
    def _network_row_not_found(row_id: str) -> httpx.Response:
        return _error(
            404,
            "Not Found",
            "No network row with this ID exists on this submission",
            "NETWORK_ROW_NOT_FOUND",
            {"rowId": row_id},
        )

    def _handle_get_http_request_packets(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_dynamic_state(match)
        if state is None:
            assert err is not None
            return err
        packets = _responses.build_http_request_packets(state, match.params["row_id"])
        if packets is None:
            return self._network_row_not_found(match.params["row_id"])
        return _json(packets)

    def _connection_packets(self, match: RouteMatch, protocol: str) -> httpx.Response:
        state, err = self._require_dynamic_state(match)
        if state is None:
            assert err is not None
            return err
        packets = _responses.build_connection_packets(state, protocol, match.params["row_id"])
        if packets is None:
            return self._network_row_not_found(match.params["row_id"])
        return _json(packets)

    def _handle_get_tcp_connection_packets(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        return self._connection_packets(match, "tcp")

    def _handle_get_udp_connection_packets(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        return self._connection_packets(match, "udp")

    def _network_attribution_error(self, query: dict[str, list[str]]) -> httpx.Response | None:
        attribution = self._text_list(query, "attribution")
        if attribution is not None and not set(attribution) <= _NETWORK_ATTRIBUTIONS:
            return self._bad_query_param("attribution")
        return None

    def _handle_get_network_endpoints(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_dynamic_state(match)
        if state is None:
            assert err is not None
            return err
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        query = self._query(request)
        try:
            page_size = self._page_size(query)
            page = self._int(query, "page")
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page_size is not None and not 1 <= page_size <= _NETWORK_ENDPOINT_MAX_LIMIT:
            return self._bad_query_param("pageSize")
        if page is not None and page < 1:
            return self._bad_query_param("page")
        attribution_error = self._network_attribution_error(query)
        if attribution_error is not None:
            return attribution_error
        sort = self._first(query, "sort")
        if sort is not None and sort not in _responses.NETWORK_ENDPOINT_SORTS:
            return self._bad_query_param("sort")
        groups = self._text_list(query, "group")
        if groups is not None and not set(groups) <= _responses.NETWORK_HOST_GROUPS:
            return self._bad_query_param("group")
        return _paged(
            request,
            _responses.build_network_endpoints(
                state,
                page_size=page_size or _NETWORK_ENDPOINT_LIMIT,
                page=page,
                sort=sort,
                groups=groups,
            ),
        )

    def _handle_get_network_host_flows(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_dynamic_state(match)
        if state is None:
            assert err is not None
            return err
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        query = self._query(request)
        try:
            page_size = self._host_flow_page_size(query)
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page_size is not None and not 1 <= page_size <= _NETWORK_HOST_FLOW_MAX_LIMIT:
            return self._bad_query_param("pageSize")
        after = self._first(query, "after")
        offset = 0 if after is None else _responses.decode_host_flow_cursor(after)
        if offset is None:
            return self._bad_query_param(
                "after", "after must be the cursor of the next link of a previous page"
            )
        attribution_error = self._network_attribution_error(query)
        if attribution_error is not None:
            return attribution_error
        return _json(
            _responses.build_network_host_flows(
                state,
                match.params["host"],
                first=page_size or _NETWORK_HOST_FLOW_LIMIT,
                offset=offset,
                next_link=lambda cursor: _host_flow_next_link(
                    request, cursor, page_size or _NETWORK_HOST_FLOW_LIMIT
                ),
            )
        )

    @staticmethod
    def _json_body(request: httpx.Request) -> dict[str, Any] | None:
        try:
            body = json.loads(request.content.decode("utf-8") or "null")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return body if isinstance(body, dict) else None

    def _handle_get_ai_report(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        report = _responses.build_ai_report(state)
        if isinstance(report, AiReportPending):
            return _json(report, status_code=202)
        return _json(report)

    def _handle_regenerate_ai_report(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        if state.current_status() != "completed":
            return _error(
                409,
                "Conflict",
                "The analysis score is not final. Try again after the analysis finishes.",
                "AI_REPORT_NOT_FINALIZED",
                {"submissionUuid": state.uuid},
            )
        state.ai_report_queued = True
        state.ai_report_reason = "regenerate"
        return _json(_responses.build_ai_report_regenerate_result(), status_code=202)

    def _handle_get_verdict(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _json(_responses.build_verdict(state))

    def _handle_get_run(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _json(_responses.build_run_notes(state))

    def _handle_download_iocs(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        query = self._query(request)
        export_format = self._first(query, "format")
        if export_format not in _responses.IOC_EXPORT_FORMATS:
            return self._bad_query_param("format", "format must be csv, text, stix or misp.")
        if export_format in {"stix", "misp"} and not state.stix_report_allowed:
            return _error(
                403,
                "Forbidden",
                "Your plan does not include STIX and MISP exports.",
                "PLAN_FEATURE_NOT_ALLOWED",
                {"feature": "stixReport", "field": "format"},
            )
        types = self._text_list(query, "types")
        if types is not None and not set(types) <= _responses.IOC_EXPORT_ROW_TYPES:
            return self._bad_query_param("types")
        export_filter = _responses.IocExportFilter(
            types=types,
            artifacts=self._text_list(query, "artifacts"),
            search=self._first(query, "search"),
        )
        export = _responses.build_ioc_export(state, export_format, export_filter)
        return httpx.Response(
            200,
            content=export.content,
            headers={
                "content-type": export.content_type,
                "content-disposition": f'attachment; filename="{export.filename}"',
            },
        )

    def _handle_download_pcap(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        return _binary(b"FAKE-PCAP-BYTES", "application/vnd.tcpdump.pcap")

    def _handle_download_archive(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_download_report(state)
        if guard is not None:
            return guard
        parts = self._text_list(self._query(request), "parts")
        if not parts or not set(parts) <= set(_ARCHIVE_PART_FILES):
            return self._bad_query_param(
                "parts", "parts must list raw-report, raw-eve or raw-network."
            )
        return _binary(
            _build_zip({_ARCHIVE_PART_FILES[part]: b"{}" for part in parts}), "application/zip"
        )

    def _handle_download_https_pcap(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_download_report(state)
        if guard is not None:
            return guard
        if not state.https_pcap_available:
            return _error(
                404,
                "Not Found",
                "The latest analysis attempt has no HTTPS inspection capture.",
                "NOT_FOUND",
            )
        return _binary(b"FAKE-HTTPS-PCAP-BYTES", "application/vnd.tcpdump.pcap")

    def _require_download_report(self, state: SubmissionState) -> httpx.Response | None:
        guard = self._require_dynamic(state)
        if guard is not None:
            return guard
        if not state.download_report_allowed:
            return _error(
                403,
                "Forbidden",
                "Your plan does not include the downloadReport permission.",
                "PLAN_FEATURE_NOT_ALLOWED",
                {"feature": "downloadReport"},
            )
        return None

    def _handle_download_behaviour(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_download_report(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        return _binary(_responses.build_raw_behaviour_file(state), "application/json")

    def _handle_download_syscalls(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_download_report(state)
        if guard is not None:
            return guard
        limited = self._heavy_route_limit()
        if limited is not None:
            return limited
        return _binary(_responses.build_raw_syscall_log(state), "text/plain; charset=utf-8")

    def _handle_download_sample(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        archive = _build_minimal_zip(state.filename, b"FAKE-SAMPLE")
        return _binary(archive, "application/zip")

    def _handle_download_artifact(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        artifact_id = match.params["artifact_id"]
        if artifact_id not in state.artifact_ids:
            return _error(
                404,
                "Not Found",
                "Artifact not found",
                "ARTIFACT_NOT_FOUND",
                {"submissionUuid": state.uuid, "artifactId": artifact_id},
            )
        return _binary(b"FAKE-ARTIFACT-BYTES", "application/octet-stream")

    def _handle_download_yara_rule(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        if not state.yara_rules:
            return self._yara_rule_pending()
        rule_text = "\n".join(f"rule {seed.rule} {{ }}" for seed in state.yara_rules)
        return _binary(rule_text.encode("utf-8"), "text/plain")

    @staticmethod
    def _yara_rule_pending() -> httpx.Response:
        return _json_payload(
            {
                "status": "accepted",
                "message": "YARA rule generation is in progress. Retry shortly.",
                "retryAfter": 10,
            },
            status_code=202,
        )

    def _handle_download_artifact_yara_rule(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        """The first request starts the generation and returns 202. Later requests return the
        rule, as the API does after the generation job completes."""
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        artifact_id = match.params["artifact_id"]
        if artifact_id not in state.artifact_ids:
            # Seeded artifact IDs are not Mongo IDs, so the format check skips them.
            if not _MONGO_ID.match(artifact_id):
                return _error(
                    400,
                    "Bad Request",
                    "Invalid artifact ID format.",
                    "INVALID_QUERY_PARAM",
                    {"artifactId": artifact_id},
                )
            return _error(
                404,
                "Not Found",
                "Artifact not found for the given submission.",
                "ARTIFACT_NOT_FOUND",
                {"submissionUuid": state.uuid, "artifactId": artifact_id},
            )
        if artifact_id not in state.artifact_yara_rules_started:
            state.artifact_yara_rules_started.add(artifact_id)
            return self._yara_rule_pending()
        response = _binary(_responses.build_artifact_yara_rule(state, artifact_id), "text/plain")
        response.headers["content-disposition"] = (
            f'attachment; filename="{state.uuid}_{artifact_id}.yar"'
        )
        return response

    def _handle_download_html(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        html = f"<html><body>Fake report for {state.uuid}</body></html>"
        return _binary(html.encode("utf-8"), "text/html")

    def _handle_download_stix(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        bundle = {"type": "bundle", "id": f"bundle--{state.uuid}", "objects": []}
        return _binary(json.dumps(bundle).encode("utf-8"), "application/json")

    def _handle_get_pdf_report_status(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        status = _responses.build_pdf_report_status(state)
        if state.current_status() == "completed":
            state.pdf_report_ready = True
        return _json(status)

    def _handle_download_pdf(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        if state.current_status() != "completed":
            return _error(
                409,
                "Conflict",
                "Please wait for the analysis to finish before generating the PDF report.",
                "CONFLICT",
            )
        if not state.pdf_report_ready:
            state.pdf_report_ready = True
            return httpx.Response(
                202,
                content=json.dumps(
                    {
                        "status": "accepted",
                        "message": "PDF report generation is in progress.",
                        "retryAfter": 3,
                    }
                ).encode("utf-8"),
                headers={"content-type": "application/json"},
            )
        return _binary(b"%PDF-1.4 FAKE-PDF-REPORT", "application/pdf")

    def _handle_download_cdr(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_cdr(state)
        if guard is not None:
            return guard
        return _binary(b"FAKE-SANITIZED-BYTES", "application/octet-stream")

    def _handle_get_url_analysis(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        return _json(_responses.build_url_analysis_response(state))

    def _handle_get_url_analysis_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_submission(state)
        if guard is not None:
            return guard
        return _json(_responses.build_url_analysis_session(state))

    def _handle_get_url_analysis_indicators(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        disposition = self._first(self._query(request), "disposition")
        if disposition is not None and disposition not in _URL_SCORE_DISPOSITIONS:
            return self._bad_query_param(
                "disposition", "disposition must be one of the indicator dispositions"
            )
        dispositions = frozenset({disposition}) if disposition else None
        payload = _responses.url_analysis_indicators_payload(state, dispositions)
        body = UrlAnalysisIndicators.model_validate(payload).model_dump(mode="json", by_alias=True)
        if body["snapshot"] is not None:
            body["snapshot"]["scoredAt"] = payload["snapshot"]["scoredAt"]
        return _json_payload(body)

    def _handle_get_similar_url_analyses(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        try:
            page_size = self._page_size(self._query(request))
        except _BadQueryParam as exc:
            return self._bad_query_param(exc.param)
        if page_size is not None and not 1 <= page_size <= _SIMILAR_MAX_PAGE_SIZE:
            return self._bad_query_param("pageSize")
        rows = [
            row.model_dump(mode="json", by_alias=True)
            for row in _responses.build_similar_url_analyses(state)
        ]
        return _json_payload(
            _responses.page_rows(
                rows, page=1, page_size=page_size, default_size=_SIMILAR_DEFAULT_PAGE_SIZE
            )
        )

    def _handle_get_url_analysis_indicator_evidence(
        self, request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        indicator_id = match.params["indicator_id"]
        reference_id = match.params["reference_id"]
        query = self._query(request)
        revision = self._first(query, "revision")
        scored_at = self._first(query, "scoredAt")
        invalid_param = _invalid_url_evidence_param(indicator_id, reference_id, revision, scored_at)
        if invalid_param is not None:
            return _error(
                400,
                "Bad Request",
                f"Invalid query parameter: {invalid_param}",
                "INVALID_QUERY_PARAM",
                {"field": invalid_param},
            )
        snapshot = _responses.build_url_analysis_indicators(state).snapshot
        ref_available = (
            _responses.url_score_evidence_ref_available(state, indicator_id, reference_id)
            if snapshot is not None
            else None
        )
        if snapshot is None or ref_available is None:
            return _error(
                404,
                "Not Found",
                "The indicator or the evidence reference does not exist in the current score "
                "explanation of this submission.",
                "URL_SCORE_EVIDENCE_NOT_FOUND",
            )
        current = (snapshot.revision, _responses.url_analysis_scored_at(state))
        if not ref_available or (revision, scored_at) != current:
            return _json_payload({"state": "unavailable", "text": None, "truncated": False})
        return _json(
            _responses.build_url_analysis_indicator_evidence(state, indicator_id, reference_id)
        )

    def _handle_get_url_analysis_browser_section(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        section = match.params["section"]
        if section not in _responses.URL_BROWSER_PUBLIC_SECTIONS:
            return _error(
                404,
                "Not Found",
                "Unknown browser section. Use one of: "
                + ", ".join(_responses.URL_BROWSER_PUBLIC_SECTIONS)
                + ".",
                "URL_BROWSER_SECTION_NOT_FOUND",
            )
        if state.current_status() != "completed":
            return _error(
                404,
                "Not Found",
                "The browser section is not available for the current run.",
                "URL_BROWSER_SECTION_UNAVAILABLE",
                {"submissionUuid": state.uuid, "section": section},
            )
        return _json(_responses.build_url_analysis_browser_section(state, section))

    def _handle_start_url_analysis_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_submission(state)
        if guard is not None:
            return guard
        unavailable = self._session_service_check()
        if unavailable is not None:
            return unavailable
        state.session_started = True
        state.session_stop_requested_at = None
        state.session_ended = False
        return _json(_responses.build_message("Interactive browser session start initiated"))

    def _handle_restart_url_analysis_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_submission(state)
        if guard is not None:
            return guard
        unavailable = self._session_service_check()
        if unavailable is not None:
            return unavailable
        state.session_started = True
        state.session_restarts += 1
        state.session_stop_requested_at = None
        state.session_ended = False
        return _json(_responses.build_message("Interactive browser session restart initiated"))

    def _handle_stop_url_analysis_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_submission(state)
        if guard is not None:
            return guard
        unavailable = self._session_service_check()
        if unavailable is not None:
            return unavailable
        if not state.session_active():
            return _error(
                404,
                "Not Found",
                "No interactive session exists for this submission.",
                "SESSION_NOT_FOUND",
            )
        if state.session_ended:
            return self._session_conflict("SESSION_NOT_RUNNING")
        stopped_at = state.session_stop_requested_at
        already_ending = stopped_at is not None
        if stopped_at is None:
            stopped_at = datetime.now(timezone.utc)
            state.session_stop_requested_at = stopped_at
        return _json(
            _responses.build_url_analysis_session_stop(
                expires_at=stopped_at, already_ending=already_ending
            )
        )

    def _session_conflict(self, code: str) -> httpx.Response:
        messages = {
            "SESSION_NOT_RUNNING": "The session is not running.",
            "SESSION_EXTENSION_LIMIT_REACHED": "All extensions of the session are used.",
        }
        return _error(409, "Conflict", messages[code], code)

    def _handle_extend_url_analysis_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_submission(state)
        if guard is not None:
            return guard
        if not state.session_active():
            return _error(
                404,
                "Not Found",
                "No interactive session is recorded for this submission.",
                "SESSION_NOT_FOUND",
            )
        if state.session_stop_requested_at is not None:
            return self._session_conflict("SESSION_NOT_RUNNING")
        unavailable = self._session_service_check()
        if unavailable is not None:
            return unavailable
        if state.session_extensions_used >= _responses.FAKE_EXTENSIONS_MAX:
            return self._session_conflict("SESSION_EXTENSION_LIMIT_REACHED")
        state.session_extensions_used += 1
        return _json(_responses.build_url_session_state(state))

    def _handle_extend_dynamic_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_dynamic_session_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        refused = self._dynamic_session_refusal(state)
        if refused is not None:
            return refused
        if state.dynamic_extensions_used >= _responses.FAKE_EXTENSIONS_MAX:
            return self._session_conflict("SESSION_EXTENSION_LIMIT_REACHED")
        state.dynamic_extensions_used += 1
        return _json(_responses.build_dynamic_session_state(state))

    def _handle_stop_dynamic_session(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_dynamic_session_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        refused = self._dynamic_session_refusal(state)
        if refused is not None:
            return refused
        state.dynamic_session_stopped_at = datetime.now(timezone.utc)
        return _json(_responses.build_dynamic_session_state(state))

    def _dynamic_session_refusal(self, state: SubmissionState) -> httpx.Response | None:
        """The server checks only the dynamic report status. A stopped VM whose report is
        still ``in_progress`` reaches the sandbox, which refuses the command with a 503."""
        if not _responses.dynamic_report_in_progress(state):
            return self._session_conflict("SESSION_NOT_RUNNING")
        unavailable = self._session_service_check()
        if unavailable is not None:
            return unavailable
        if state.dynamic_session_stopped_at is not None:
            return self._session_service_unavailable()
        return None

    def _require_dynamic_session_state(
        self, submission_uuid: str
    ) -> tuple[SubmissionState | None, httpx.Response | None]:
        state, err = self._require_state(submission_uuid)
        if err is not None or state is None:
            return None, err
        if state.type == "url":
            return None, _error(
                409,
                "Conflict",
                "This is a URL submission, so it has no sandbox VM. "
                "Use the url-analysis session routes.",
                "DYNAMIC_REPORT_UNAVAILABLE",
            )
        return state, None

    def _handle_restart_url_analysis(
        self, _request: httpx.Request, match: RouteMatch
    ) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        state.report_restarts += 1
        state.polls_seen = 0
        return _json(_responses.build_message("URL report restart initiated successfully"))

    def _handle_get_screenshot(self, _request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        guard = self._require_url_analysis(state)
        if guard is not None:
            return guard
        return _binary(_MIN_PNG, "image/png")

    def _handle_list_media(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        source, source_err = self._resolve_media_source(request, state)
        if source_err is not None:
            return source_err
        return _json_list(list(_responses.build_media_files(state, source)))

    def _resolve_media_source(
        self, request: httpx.Request, state: SubmissionState
    ) -> tuple[str | None, httpx.Response | None]:
        """Validate the `source` query param against the submission's reports."""
        requested = self._first(self._query(request), "source")
        if requested is not None and requested not in _MEDIA_SOURCES:
            return None, _error(
                400,
                "Bad Request",
                "source is neither dynamic nor url_analysis",
                "INVALID_QUERY_PARAM",
                {"field": "source"},
            )

        has_report = {
            "dynamic": state.has_dynamic_report,
            "url_analysis": state.has_url_analysis_report,
        }
        if requested is not None:
            if not has_report[requested]:
                return None, self._media_report_unavailable(state, requested)
            return requested, None
        if state.has_dynamic_report:
            return "dynamic", None
        if state.has_url_analysis_report:
            return "url_analysis", None
        return None, self._media_report_unavailable(state, "dynamic")

    @staticmethod
    def _media_report_unavailable(state: SubmissionState, report_type: str) -> httpx.Response:
        return _error(
            409,
            "Conflict",
            f"This submission has no {report_type} report, so {report_type} media cannot be "
            "returned.",
            f"{report_type.upper()}_REPORT_UNAVAILABLE",
            {
                "submissionUuid": state.uuid,
                "requiredReport": report_type,
                "currentStatus": "not_started",
                "availableReports": state.available_reports(),
            },
        )

    def _handle_get_media_file(self, request: httpx.Request, match: RouteMatch) -> httpx.Response:
        state, err = self._require_state(match.params["uuid"])
        if err is not None or state is None:
            assert err is not None
            return err
        source, source_err = self._resolve_media_source(request, state)
        if source_err is not None:
            return source_err
        del source
        file_id = match.params["file_id"]
        if file_id not in state.media_ids:
            return _error(
                404,
                "Not Found",
                "Media not found",
                "MEDIA_NOT_FOUND",
                {"submissionUuid": state.uuid, "mediaId": file_id},
            )
        return _binary(_MIN_PNG, "image/png")


_URL_EVIDENCE_ID_MAX_LENGTH = 256
_URL_SCORED_AT_MAX_LENGTH = 40
_MONGO_ID = re.compile(r"^[0-9a-fA-F]{24}$")
_URL_SCORE_REVISION = re.compile(r"^[0-9a-f]{32}$")
_ISO_8601 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$")


def _is_uuid_v4(value: str) -> bool:
    try:
        return uuid.UUID(value).version == 4
    except ValueError:
        return False


def _in_search_scope(state: SubmissionState, scope: str) -> bool:
    if scope == "public":
        return not state.private
    return state.type == "file" and (
        state.owning_workspace == _CALLER_WORKSPACE or not state.private
    )


def _invalid_url_evidence_param(
    indicator_id: str, reference_id: str, revision: str | None, scored_at: str | None
) -> str | None:
    """Return the first parameter that the evidence route rejects, or None."""
    if not indicator_id or len(indicator_id) > _URL_EVIDENCE_ID_MAX_LENGTH:
        return "indicatorId"
    if not reference_id or len(reference_id) > _URL_EVIDENCE_ID_MAX_LENGTH:
        return "referenceId"
    if revision is None or not _URL_SCORE_REVISION.match(revision):
        return "revision"
    if (
        scored_at is None
        or len(scored_at) > _URL_SCORED_AT_MAX_LENGTH
        or not _ISO_8601.match(scored_at)
    ):
        return "scoredAt"
    return None


class _BadQueryParam(Exception):
    """Internal sentinel raised by query helpers to surface 400 responses."""

    def __init__(self, param: str) -> None:
        self.param = param
        super().__init__(param)

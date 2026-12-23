"""Asynchronous Threat.Zone client implementation."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import datetime
from typing import Any, TypeVar
from urllib.parse import quote

import httpx

from . import _client as _transport
from ._client import (
    AsyncHTTPClient,
    FileInput,
    _call_timeout,
    _connect_error,
    _default_wait_timeout,
    _may_retry_timeout,
    _normalize_metafields,
    _scored_at_text,
    _timeout_error,
)
from ._config import ClientConfig
from ._constants import DEFAULT_POLL_INTERVAL, DEFAULT_WAIT_TIMEOUT, URL_DOWNLOAD_TIMEOUT
from ._exceptions import (
    AnalysisTimeoutError,
    InternalServerError,
    PdfReportPendingError,
    YaraRulePendingError,
    raise_for_status,
)
from ._lists import envelope_page
from ._pagination import Rows, aiterate
from ._params import (
    archive_params,
    artifact_params,
    behaviour_filter_params,
    behaviour_match_params,
    behaviour_page_params,
    host_flow_params,
    indicator_params,
    ioc_export_params,
    ioc_params,
    network_endpoint_params,
    network_list_params,
    page_params,
    submission_list_params,
    syscall_search_params,
    url_indicator_params,
)
from ._streaming import AsyncDownloadResponse
from .types import (
    AiReport,
    AiReportPending,
    AiReportRegenerateResult,
    AiReportStatusFilter,
    ApiVersion,
    ArchivePart,
    Artifact,
    ArtifactAnalysisStatusFilter,
    ArtifactJob,
    ArtifactSourceFilter,
    ArtifactsResponse,
    ArtifactTypeFilter,
    AsyncUrlDownloadFile,
    BehaviourEvent,
    BehaviourEventSort,
    BehaviourFacetField,
    BehaviourFacets,
    BehaviourMatches,
    BehavioursResponse,
    BehaviourSummary,
    CdrResponse,
    CompactIndicatorsResponse,
    Connection,
    DevicePresetOption,
    DnsQuery,
    DynamicSession,
    EmlAnalysis,
    EnvironmentOption,
    ExtractedConfig,
    ExtractedConfigsResponse,
    HttpRequest,
    Indicator,
    IndicatorsResponse,
    IoC,
    IocExportFormat,
    IoCExportType,
    IoCGradeFilter,
    IoCGroup,
    IoCLabelledFilter,
    IoCSort,
    IoCSourceFilter,
    IoCsResponse,
    IoCTierFilter,
    IoCTypeFilter,
    Killchain,
    ListEnvelope,
    ListEnvelopeFields,
    MediaFile,
    MediaSource,
    Message,
    MetafieldOption,
    Metafields,
    MetafieldScanType,
    MitreResponse,
    NetworkAttributionFilter,
    NetworkConfigListItem,
    NetworkConfigListResponse,
    NetworkEndpoint,
    NetworkEndpoints,
    NetworkEndpointSort,
    NetworkExfilRequest,
    NetworkFlowPackets,
    NetworkHostFlow,
    NetworkHostFlows,
    NetworkHostGroupFilter,
    NetworkHttpPackets,
    NetworkSummary,
    NetworkThreat,
    OverviewSummary,
    PaginatedSubmissions,
    PdfReportStatus,
    Process,
    ProcessesResponse,
    ProcessTreeResponse,
    Quota,
    ReportStatusFilter,
    ReportTypeFilter,
    RunNotes,
    SessionState,
    SignatureCheckResponse,
    SimilarUrlAnalysis,
    SortOrder,
    StaticScanResponse,
    StringFacts,
    StringsPage,
    Submission,
    SubmissionCreated,
    SubmissionListItem,
    SubmissionMetrics,
    SubmissionScopeFilter,
    SubmissionSearchScope,
    SubmissionSort,
    SubmissionTypeFilter,
    SyscallSearchResult,
    SyscallsResponse,
    Tag,
    ThreatLevel,
    TypedCredential,
    UrlAnalysisBrowserSection,
    UrlAnalysisBrowserSectionName,
    UrlAnalysisIndicatorEvidence,
    UrlAnalysisIndicators,
    UrlAnalysisResponse,
    UrlAnalysisSession,
    UrlAnalysisSessionStop,
    UrlDownloadSubmission,
    UrlScoreIndicatorDispositionFilter,
    UserInfo,
    Verdict,
    YaraRule,
    YaraRulesResponse,
)

_URL_DOWNLOAD_PATH = "/submissions/url-download"


def _sandbox_options_payload(
    *,
    environment: str | None,
    auto_select_environment: bool | None,
    metafields: dict[str, Any] | list[dict[str, Any]] | None,
    private: bool,
    entrypoint: str | None,
    configurations: Mapping[str, str | int | None] | None,
) -> dict[str, Any]:
    """Build the JSON body fields that a sandbox run accepts."""
    payload: dict[str, Any] = {"private": private}
    normalized_metafields = _normalize_metafields(metafields)
    if environment is not None:
        payload["environment"] = environment
    if auto_select_environment is not None:
        payload["autoSelectEnvironment"] = auto_select_environment
    if normalized_metafields is not None:
        payload["metafields"] = normalized_metafields
    if entrypoint is not None:
        payload["entrypoint"] = entrypoint
    if configurations is not None:
        payload["configurations"] = dict(configurations)
    return payload


def _parse_retry_after(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _pending_body(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


_EnvelopeT = TypeVar("_EnvelopeT", bound=ListEnvelopeFields)


class AsyncThreatZone:
    """Asynchronous client for the Threat.Zone Public API."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        verify_ssl: bool | str = True,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        """
        Initialize the async Threat.Zone client.

        Args:
            api_key: API key for authentication. Falls back to THREATZONE_API_KEY env var.
            base_url: Base URL for the Threat.Zone Public API including the
                ``/public-api`` suffix. Defaults to ``https://app.threat.zone/public-api``.
                For on-prem deployments, point this at your instance, e.g.
                ``https://threatzone.your-company.internal/public-api``.
            timeout: Request timeout in seconds. Defaults to 60. Ignored when
                ``http_client`` is supplied.
            max_retries: Maximum number of retries for failed requests. Defaults to 2.
                The SDK retries connection failures, timeouts of idempotent requests, and
                ``429`` and ``503`` responses to idempotent requests after their
                ``Retry-After`` wait (at most 60 seconds). It never sends a ``POST`` again
                after a read or write timeout, so an upload is not submitted twice. Set
                ``0`` to turn off retries. Applies also with ``http_client``.
            verify_ssl: ``True`` verifies TLS certificates with the system trust store. A
                string is the path of a CA bundle file, for an on-premise server with a
                private CA. ``False`` turns verification off. Defaults to ``True``. Ignored
                when ``http_client`` is supplied.
            http_client: Optional pre-configured ``httpx.AsyncClient`` to use for every
                request. When provided, the SDK uses it as-is and the ``timeout`` and
                ``verify_ssl`` arguments are ignored — the caller
                is expected to have configured them on the supplied client. The SDK
                will not close a caller-supplied client; the caller retains ownership.
                When ``None`` (the default), the SDK builds and owns its own client.
        """
        self._config = ClientConfig.from_env(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            verify_ssl=verify_ssl,
        )
        self._http = AsyncHTTPClient(self._config, http_client=http_client)
        self._artifact_indexes: dict[str, dict[str, Artifact]] = {}

    @property
    def _base_url(self) -> str:
        """The effective base URL the SDK is sending requests to."""
        return self._config.base_url

    async def _page(
        self, path: str, params: Mapping[str, Any] | None, model: type[_EnvelopeT]
    ) -> _EnvelopeT:
        response = await self._http.get(path, params=params)
        return model.model_validate(envelope_page(response))

    async def close(self) -> None:
        """Close the HTTP client and release resources."""
        await self._http.close()

    async def __aenter__(self) -> AsyncThreatZone:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    # =========================================================================
    # User Info
    # =========================================================================

    async def get_version(self) -> ApiVersion:
        """
        Get the build and the API contract version of the server (``GET /version``).

        Returns:
            ApiVersion with ``version`` (the build) and ``api_version`` (the SemVer version
            of the API contract).
        """
        response = await self._http.get("/version")
        return ApiVersion.model_validate(response.json())

    async def get_user_info(self) -> UserInfo:
        """Get current user and workspace information.

        ``plan.submission_limits.api_limit`` and ``user_info.limits_count.api_request_count``
        are deprecated. They mirror the ``create`` group. Use ``get_quota()`` for every group.
        """
        response = await self._http.get("/me")
        return UserInfo.model_validate(response.json())

    async def get_quota(self) -> Quota:
        """Get the usage and the limits of every request group (``GET /quota``).

        The call belongs to the ``free`` group. It does not use the monthly quota.

        Returns:
            Quota with the UTC month (``period``), the next reset time (``resets_at``) and
            one ``QuotaGroup`` for each request group.
        """
        response = await self._http.get("/quota")
        return Quota.model_validate(response.json())

    # =========================================================================
    # Configuration
    # =========================================================================

    async def get_metafields(
        self, scan_type: MetafieldScanType | None = None
    ) -> Metafields | list[MetafieldOption]:
        """
        Get available metafield options.

        Args:
            scan_type: Optional scan type to filter by (sandbox, static, cdr,
                url_analysis, open_in_browser). If not specified, returns all
                metafields grouped by type.

        Returns:
            Metafields object if no scan_type specified, or list of MetafieldOption for specific type.
        """
        if scan_type:
            response = await self._http.get(f"/config/metafields/{scan_type}")
            return [
                MetafieldOption.model_validate(item) for item in envelope_page(response)["items"]
            ]
        else:
            response = await self._http.get("/config/metafields")
            return Metafields.model_validate(response.json())

    async def get_environments(self) -> list[EnvironmentOption]:
        """Get available sandbox environments."""
        response = await self._http.get("/config/environments")
        return [EnvironmentOption.model_validate(item) for item in envelope_page(response)["items"]]

    async def list_network_configs(self) -> list[NetworkConfigListItem]:
        """List the workspace's available network configurations (proxy/openvpn/wireguard).

        Secrets (passwords, VPN file contents) are never returned — only `has_config_file`.
        """
        page = await self._page("/network-configs", None, NetworkConfigListResponse)
        return page.items

    async def iter_network_configs(
        self,
        *,
        page_size: int = 100,
    ) -> AsyncIterator[NetworkConfigListItem]:
        """Yield every network configuration of the workspace.

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = page_params(page=None, page_size=page_size)
        path = "/network-configs"
        async for row in aiterate(
            lambda query: self._page(path, query, NetworkConfigListResponse), params
        ):
            yield row

    async def get_device_presets(self) -> list[DevicePresetOption]:
        """List the browser device presets your plan can select.

        Pass a preset `value` as the `device_preset` metafield on
        create_url_submission().
        """
        response = await self._http.get("/config/device-presets")
        return [
            DevicePresetOption.model_validate(item) for item in envelope_page(response)["items"]
        ]

    # =========================================================================
    # Submissions - Create
    # =========================================================================

    async def create_sandbox_submission(
        self,
        file: FileInput,
        *,
        environment: str | None = None,
        auto_select_environment: bool | None = None,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        entrypoint: str | None = None,
        password: str | None = None,
        configurations: Mapping[str, str | int | None] | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Create a new sandbox (dynamic analysis) submission.

        Args:
            file: File to analyze. Can be a file path, bytes, or file-like object.
            environment: Sandbox environment to use. See get_environments() for options.
                Takes precedence over auto_select_environment.
            auto_select_environment: ``True`` lets the server pick the environment from
                the file's detected extension; ``False`` always starts from the plan's
                default OS. Ignored if `environment` is also set. Falls back to the plan's
                default OS for unknown extensions. ``None`` (the default) sends nothing, so
                the server default applies: on, since Threat.Zone v3.9.5.
            metafields: Optional analysis metafields.
                You can pass either:
                - a dict map, e.g. {"timeout": 120, "internet_connection": True}
                - a list of {"key": ..., "value": ...} objects (will be normalized)
            private: If True, submission is private to your workspace.
            entrypoint: Entry point for archive files.
            password: Password for encrypted archives.
            configurations: Advanced execution configuration options including:
                - preScript: Script to run before analysis
                - startArguments: Command line arguments for the sample
                - networkConfig: Network configuration ID (MongoDB ObjectId), or ``None``
                - sessionDurationSeconds: Session duration in seconds (30-600), or ``None``
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            BadRequestError: When a form part is not valid (HTTP 400,
                ``INVALID_REQUEST_BODY``). ``field`` names the part: ``metafields``,
                ``configurations`` or ``file``.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option:
                ``private``, a metafield value or the ``environment`` (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            FileTooLargeError: When the file is larger than the plan file size limit
                (HTTP 413, ``FILE_TOO_LARGE``).
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        extra_fields: dict[str, Any] = {}
        if auto_select_environment is not None:
            extra_fields["autoSelectEnvironment"] = auto_select_environment

        multipart = self._http._build_multipart_data(
            file,
            environment=environment,
            metafields=metafields,
            private=private,
            entrypoint=entrypoint,
            password=password,
            configurations=dict(configurations) if configurations is not None else None,
            **extra_fields,
        )
        response = await self._http.post_keyed(
            "/submissions/sandbox", idempotency_key=idempotency_key, multipart=multipart
        )
        return SubmissionCreated.model_validate(response.json())

    async def create_static_submission(
        self,
        file: FileInput,
        *,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        entrypoint: str | None = None,
        password: str | None = None,
        dynamic_mimetype_check: bool | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Create a new static analysis submission.

        Args:
            file: File to analyze. Can be a file path, bytes, or file-like object.
            metafields: Optional static metafields, as a dict map or a list of
                {"key": ..., "value": ...} objects. The SDK drops a ``None`` value.
                Discover the accepted keys with get_metafields("static").
            private: If True, submission is private to your workspace.
            entrypoint: Entry point for archive files.
            password: Password for encrypted archives.
            dynamic_mimetype_check: When True (default on the server),
                Magika-detected real extension is appended to the filename if
                it differs from the declared extension. Send False to keep the
                original filename verbatim. Omit to use the server default.
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            BadRequestError: When a form part is not valid (HTTP 400,
                ``INVALID_REQUEST_BODY``). ``field`` names the part: ``metafields``,
                ``configurations`` or ``file``.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option, for
                example ``private`` or a metafield value (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            FileTooLargeError: When the file is larger than the plan file size limit
                (HTTP 413, ``FILE_TOO_LARGE``).
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        multipart = self._http._build_multipart_data(
            file,
            metafields=metafields,
            private=private,
            entrypoint=entrypoint,
            password=password,
            dynamicMimetypeCheck=dynamic_mimetype_check,
        )
        response = await self._http.post_keyed(
            "/submissions/static", idempotency_key=idempotency_key, multipart=multipart
        )
        return SubmissionCreated.model_validate(response.json())

    async def create_cdr_submission(
        self,
        file: FileInput,
        *,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        entrypoint: str | None = None,
        password: str | None = None,
        dynamic_mimetype_check: bool | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Create a new CDR (Content Disarm & Reconstruction) submission.

        Args:
            file: File to sanitize. Can be a file path, bytes, or file-like object.
            metafields: Optional cdr metafields, as a dict map or a list of
                {"key": ..., "value": ...} objects. The SDK drops a ``None`` value.
                Discover the accepted keys with get_metafields("cdr").
            private: If True, submission is private to your workspace.
            entrypoint: Entry point for archive files.
            password: Password for encrypted archives.
            dynamic_mimetype_check: When True (default on the server),
                Magika-detected real extension is appended to the filename if
                it differs from the declared extension. Send False to keep the
                original filename verbatim. Omit to use the server default.
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            BadRequestError: When a form part is not valid (HTTP 400,
                ``INVALID_REQUEST_BODY``). ``field`` names the part: ``metafields``,
                ``configurations`` or ``file``.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option, for
                example ``private`` or a metafield value (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            FileTooLargeError: When the file is larger than the plan file size limit
                (HTTP 413, ``FILE_TOO_LARGE``).
            UnprocessableEntityError: When the file is an email container, which CDR does not
                take (HTTP 422, ``UNSUPPORTED_FILE_TYPE``).
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        multipart = self._http._build_multipart_data(
            file,
            metafields=metafields,
            private=private,
            entrypoint=entrypoint,
            password=password,
            dynamicMimetypeCheck=dynamic_mimetype_check,
        )
        response = await self._http.post_keyed(
            "/submissions/cdr", idempotency_key=idempotency_key, multipart=multipart
        )
        return SubmissionCreated.model_validate(response.json())

    async def create_url_submission(
        self,
        url: str,
        *,
        private: bool = False,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        configurations: Mapping[str, str | int | None] | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Create a new URL analysis submission.

        Args:
            url: URL to analyze. A missing scheme is normalised to http:// server-side.
            private: If True, submission is private to your workspace.
            metafields: URL-analysis metafields, as a dict map or a list of
                {"key": ..., "value": ...} objects. The SDK drops a ``None`` value.
                Discover the accepted keys with get_metafields("url_analysis"). `timeout`
                sets the session duration in seconds; `device_preset` selects the
                emulated device (get_device_presets()).
            configurations: Per-scan configuration. `networkConfig` selects an egress
                profile (list_network_configs()); `sessionDurationSeconds` sets the
                interactive session duration (30-600, clamped by your plan).
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option, for
                example ``private`` or a metafield value (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        payload: dict[str, Any] = {"url": url, "private": private}
        normalized_metafields = _normalize_metafields(metafields)
        if normalized_metafields is not None:
            payload["metafields"] = normalized_metafields
        if configurations is not None:
            payload["configurations"] = dict(configurations)

        response = await self._http.post_keyed(
            "/submissions/url-analysis", idempotency_key=idempotency_key, json=payload
        )
        return SubmissionCreated.model_validate(response.json())

    async def create_open_in_browser_submission(
        self,
        url: str,
        *,
        environment: str | None = None,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        configurations: Mapping[str, str | int | None] | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Create a new open-in-browser submission.

        This submission runs URL analysis and browser-based dynamic analysis together.

        Args:
            url: URL to analyze.
            environment: Optional OS environment key for browser execution. When it
                is not set, the server uses the open_in_browser default of the plan.
            metafields: Optional open_in_browser metafields.
                You can pass either:
                - a dict map, e.g. {"timeout": 120}
                - a list of {"key": ..., "value": ...} objects (will be normalized)
                The SDK drops a ``None`` value.
            private: If True, submission is private to your workspace.
            configurations: Advanced execution configuration options.
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option:
                ``private``, a metafield value or the ``environment`` (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        payload: dict[str, Any] = {"url": url, "private": private}
        normalized_metafields = _normalize_metafields(metafields)
        if environment is not None:
            payload["environment"] = environment
        if normalized_metafields is not None:
            payload["metafields"] = normalized_metafields
        if configurations is not None:
            payload["configurations"] = dict(configurations)

        response = await self._http.post_keyed(
            "/submissions/open-in-browser", idempotency_key=idempotency_key, json=payload
        )
        return SubmissionCreated.model_validate(response.json())

    async def analyze_artifact(
        self,
        uuid: str,
        artifact_id: str,
        *,
        environment: str | None = None,
        auto_select_environment: bool | None = None,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        entrypoint: str | None = None,
        password: str | None = None,
        configurations: Mapping[str, str | int | None] | None = None,
        idempotency_key: str | None = None,
    ) -> SubmissionCreated:
        """
        Analyse a stored artifact of a submission in the sandbox.

        The new submission is a file submission. Its parent is ``uuid``. Use it for a
        file that the browser downloaded during a URL analysis
        (``UrlAnalysisResponse.downloaded_files[].artifact_id``) or for any other
        artifact from get_artifacts().

        Args:
            uuid: UUID of the submission that holds the artifact.
            artifact_id: Artifact ID.
            environment: Sandbox environment to use. See get_environments() for options.
                Takes precedence over auto_select_environment.
            auto_select_environment: ``True`` lets the server pick the environment from
                the detected extension of the artifact; ``False`` always starts from the
                plan's default OS. Ignored if `environment` is also set. ``None`` (the
                default) sends nothing, so the server default applies: on, since
                Threat.Zone v3.9.5.
            metafields: Optional analysis metafields, as a dict map or a list of
                {"key": ..., "value": ...} objects.
            private: If True, the new submission is private to your workspace.
            entrypoint: Entry point for an archive artifact.
            password: Password for an encrypted archive artifact.
            configurations: Advanced execution configuration options, the same as
                create_sandbox_submission().
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            SubmissionCreated with the new submission UUID.

        Raises:
            ArtifactNotAnalyzableError: When the sandbox does not run this artifact type
                (HTTP 400, ``ARTIFACT_NOT_ANALYZABLE``), for example a page source.
            NotFoundError: When the submission or the artifact does not exist.
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            PlanFeatureNotAllowedError: When the plan does not allow a requested option:
                ``private``, a metafield value or the ``environment`` (HTTP 403,
                ``PLAN_FEATURE_NOT_ALLOWED``). ``field`` names the option.
            FileTooLargeError: When the file is larger than the plan file size limit
                (HTTP 413, ``FILE_TOO_LARGE``).
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        payload = _sandbox_options_payload(
            environment=environment,
            auto_select_environment=auto_select_environment,
            metafields=metafields,
            private=private,
            entrypoint=entrypoint,
            configurations=configurations,
        )
        if password is not None:
            payload["password"] = password

        response = await self._http.post_keyed(
            f"/submissions/{uuid}/artifacts/{artifact_id}/analyze",
            idempotency_key=idempotency_key,
            json=payload,
        )
        return SubmissionCreated.model_validate(response.json())

    async def create_url_download_submission(
        self,
        url: str,
        *,
        password: str | None = None,
        environment: str | None = None,
        auto_select_environment: bool | None = None,
        metafields: dict[str, Any] | list[dict[str, Any]] | None = None,
        private: bool = False,
        entrypoint: str | None = None,
        configurations: Mapping[str, str | int | None] | None = None,
        idempotency_key: str | None = None,
    ) -> UrlDownloadSubmission:
        """
        Fetch a file from a URL on the server and submit it for sandbox analysis.

        The call waits until the server has fetched the file (at most 60 seconds). The
        server follows at most 10 redirects and refuses private targets. The plan needs
        the ``urlDownload`` permission (``get_user_info().plan_permissions``).

        Args:
            url: The http or https URL of the file.
            password: Password of an encrypted archive that the URL returns. The
                server uses ``infected`` when it is not set or empty.
            environment: Sandbox environment to use. See get_environments() for options.
                Takes precedence over auto_select_environment.
            auto_select_environment: ``True`` lets the server pick the environment from
                the detected extension of the file; ``False`` always starts from the plan's
                default OS. Ignored if `environment` is also set. ``None`` (the default)
                sends nothing, so the server default applies: on, since Threat.Zone v3.9.5.
            metafields: Optional analysis metafields, as a dict map or a list of
                {"key": ..., "value": ...} objects.
            private: If True, the submission is private to your workspace.
            entrypoint: Entry point for an archive file.
            configurations: Advanced execution configuration options for the sandbox
                run. They do not change how the server fetches the URL.
            idempotency_key: Value of the ``Idempotency-Key`` header, 1 to 128 characters.
                When it is omitted, the SDK sends a new UUID4 and reuses it on its own
                retries. An SDK error raised by this call carries the key it sent as
                ``idempotency_key``. Pass that key to send the submission again after a
                timeout or a server error. If the first request succeeded, the server
                returns its submission instead of creating a second one. While the first
                request still runs, the call raises ``SubmissionInProgressError``. If the
                first request failed, the server runs the new one. A key sent again with a
                different request raises ``IdempotencyKeyReusedError``.

        Returns:
            UrlDownloadSubmission with the new submission UUID and the facts of the
            fetched file.

        Raises:
            UrlFetchError: When the server cannot fetch the URL. ``code`` tells the cause.
            FileTooLargeError: When the file is larger than the plan file size limit.
            BadRequestError: When the request is not valid, or ``password`` does not
                open the archive (``ARCHIVE_PASSWORD_INCORRECT``).
            PlanFeatureNotAllowedError: When the plan has no ``urlDownload`` permission, or
                does not allow a requested option: ``private``, a metafield value or the
                ``environment`` (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``).
            RateLimitError: When a submission or API request limit is reached.
            QuotaUnavailableError: When the server cannot check the submission quota.
            SubmissionInProgressError: When a submission with the same ``idempotency_key``
                is still running (HTTP 409, ``IDEMPOTENCY_IN_PROGRESS``). Send it again later
                with the same key: once the first request has finished, the server returns
                its submission if it succeeded, and runs the new request if it failed.
            IdempotencyKeyReusedError: When ``idempotency_key`` was sent before with a
                different request (HTTP 422, ``IDEMPOTENCY_KEY_REUSED``).
        """
        payload = _sandbox_options_payload(
            environment=environment,
            auto_select_environment=auto_select_environment,
            metafields=metafields,
            private=private,
            entrypoint=entrypoint,
            configurations=configurations,
        )
        payload["url"] = url
        payload["mode"] = "submit"
        if password is not None:
            payload["password"] = password

        response = await self._http.post_keyed(
            _URL_DOWNLOAD_PATH,
            idempotency_key=idempotency_key,
            json=payload,
            timeout=URL_DOWNLOAD_TIMEOUT,
        )
        return UrlDownloadSubmission.model_validate(response.json())

    # =========================================================================
    # Submissions - Query
    # =========================================================================

    async def list_submissions(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        level: Sequence[ThreatLevel] | None = None,
        type: SubmissionTypeFilter | None = None,
        sha256: str | None = None,
        start_date: datetime | str | None = None,
        end_date: datetime | str | None = None,
        private: bool | None = None,
        tags: list[str] | None = None,
        sort: SubmissionSort | None = None,
        order: SortOrder | None = None,
        family: Sequence[str] | None = None,
        config_extracted: bool | None = None,
        scope: SubmissionScopeFilter | None = None,
        report_type: ReportTypeFilter | None = None,
        report_status: ReportStatusFilter | None = None,
        environment: str | None = None,
        ai_report_status: AiReportStatusFilter | None = None,
        search: str | None = None,
        min_score: float | None = None,
        max_score: float | None = None,
    ) -> PaginatedSubmissions:
        """
        List submissions with optional filters.

        Args:
            page: Page number (1-indexed).
            page_size: Number of items per page (max 100).
            level: Filter by threat levels (unknown, informative, benign, suspicious, malicious).
            type: Filter by submission type (file, url).
            sha256: Filter by SHA256 hash.
            start_date: Filter submissions created after this date.
            end_date: Filter submissions created before this date.
            private: Filter by privacy status.
            tags: Filter by tags.
            sort: Sort field. Only "createdAt" exists.
            order: Sort order ("asc" or "desc").
            family: Filter by malware family names. The SDK sends one ``family`` parameter
                for each name.
            config_extracted: ``True`` keeps submissions with an extracted configuration,
                ``False`` keeps those without one.
            scope: Rows to list: "workspace", "public" or "all". The server default is "all".
            report_type: Keep submissions that have a report of this type.
            report_status: Keep submissions with a report in this status.
            environment: Keep submissions that ran in this environment. Read the keys from
                get_environments().
            ai_report_status: Keep submissions whose AI report has this status.
            search: Free text (at most 255 characters) that the server matches against the
                submissions, for example a part of the file name.
            min_score: Keep submissions with a score of at least this value (0-100).
            max_score: Keep submissions with a score of at most this value (0-100).

        Returns:
            PaginatedSubmissions with items and pagination info.
        """
        params = submission_list_params(
            page=page,
            page_size=page_size,
            level=level,
            type=type,
            sha256=sha256,
            start_date=start_date,
            end_date=end_date,
            private=private,
            tags=tags,
            sort=sort,
            order=order,
            family=family,
            config_extracted=config_extracted,
            scope=scope,
            report_type=report_type,
            report_status=report_status,
            environment=environment,
            ai_report_status=ai_report_status,
            search=search,
            min_score=min_score,
            max_score=max_score,
        )
        return await self._page("/submissions", params, PaginatedSubmissions)

    async def iter_submissions(
        self,
        *,
        page_size: int = 100,
        level: Sequence[ThreatLevel] | None = None,
        type: SubmissionTypeFilter | None = None,
        sha256: str | None = None,
        start_date: datetime | str | None = None,
        end_date: datetime | str | None = None,
        private: bool | None = None,
        tags: list[str] | None = None,
        sort: SubmissionSort | None = None,
        order: SortOrder | None = None,
        family: Sequence[str] | None = None,
        config_extracted: bool | None = None,
        scope: SubmissionScopeFilter | None = None,
        report_type: ReportTypeFilter | None = None,
        report_status: ReportStatusFilter | None = None,
        environment: str | None = None,
        ai_report_status: AiReportStatusFilter | None = None,
        search: str | None = None,
        min_score: float | None = None,
        max_score: float | None = None,
    ) -> AsyncIterator[SubmissionListItem]:
        """Yield every submission that matches the filters of list_submissions().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = submission_list_params(
            page=None,
            page_size=page_size,
            level=level,
            type=type,
            sha256=sha256,
            start_date=start_date,
            end_date=end_date,
            private=private,
            tags=tags,
            sort=sort,
            order=order,
            family=family,
            config_extracted=config_extracted,
            scope=scope,
            report_type=report_type,
            report_status=report_status,
            environment=environment,
            ai_report_status=ai_report_status,
            search=search,
            min_score=min_score,
            max_score=max_score,
        )
        path = "/submissions"
        async for row in aiterate(
            lambda query: self._page(path, query, PaginatedSubmissions), params
        ):
            yield row

    async def get_submission_metrics(
        self,
        *,
        level: Sequence[ThreatLevel] | None = None,
        type: SubmissionTypeFilter | None = None,
        sha256: str | None = None,
        start_date: datetime | str | None = None,
        end_date: datetime | str | None = None,
        private: bool | None = None,
        tags: list[str] | None = None,
        family: Sequence[str] | None = None,
        config_extracted: bool | None = None,
        scope: SubmissionScopeFilter | None = None,
        report_type: ReportTypeFilter | None = None,
        report_status: ReportStatusFilter | None = None,
        environment: str | None = None,
        ai_report_status: AiReportStatusFilter | None = None,
        search: str | None = None,
        min_score: float | None = None,
        max_score: float | None = None,
    ) -> SubmissionMetrics:
        """
        Count the submissions that match the filters of list_submissions().

        The keywords are the filters of list_submissions() and have the same meaning.

        Returns:
            SubmissionMetrics with ``total`` and the count of each level in ``levels``.
        """
        params = submission_list_params(
            page=None,
            page_size=None,
            level=level,
            type=type,
            sha256=sha256,
            start_date=start_date,
            end_date=end_date,
            private=private,
            tags=tags,
            sort=None,
            order=None,
            family=family,
            config_extracted=config_extracted,
            scope=scope,
            report_type=report_type,
            report_status=report_status,
            environment=environment,
            ai_report_status=ai_report_status,
            search=search,
            min_score=min_score,
            max_score=max_score,
        )
        response = await self._http.get("/submissions/metrics", params=params)
        return SubmissionMetrics.model_validate(response.json())

    async def get_submission(self, uuid: str) -> Submission:
        """
        Get submission details by UUID.

        Args:
            uuid: Submission UUID.

        Returns:
            Full submission details.
        """
        response = await self._http.get(f"/submissions/{uuid}")
        return Submission.model_validate(response.json())

    async def add_submission_tag(self, uuid: str, value: str) -> ListEnvelope[Tag]:
        """
        Add a user tag to a submission.

        Only the owner of the submission or an administrator of its workspace can call this
        route; other callers get ``PermissionDeniedError``. A submission holds at most 3 user
        tags. The fourth tag raises ``TagLimitReachedError``. The call does not use submission
        quota and sends no ``Idempotency-Key``. The SDK does not retry it after a timeout.

        Args:
            uuid: Submission UUID.
            value: Text of the tag, 1 to 24 characters. The value ``blazekit`` is reserved.

        Returns:
            All tags of the submission after the change.

        Raises:
            BadRequestError: When ``value`` is empty, longer than 24 characters or reserved
                (HTTP 400, ``INVALID_REQUEST_BODY``). ``field`` is ``value``.
            TagLimitReachedError: When the submission already holds 3 user tags
                (HTTP 409, ``TAG_LIMIT_REACHED``).
            ConflictError: When the submission already has this tag (HTTP 409, ``CONFLICT``).
            NotFoundError: When the submission does not exist.
        """
        response = await self._http.post(f"/submissions/{uuid}/tags", json={"value": value})
        return ListEnvelope[Tag].model_validate(envelope_page(response))

    async def remove_submission_tag(self, uuid: str, value: str) -> ListEnvelope[Tag]:
        """
        Remove a user tag from a submission.

        Only the owner of the submission or an administrator of its workspace can call this
        route; other callers get ``PermissionDeniedError``. The call does not use submission
        quota and sends no ``Idempotency-Key``. The SDK retries a DELETE after a timeout. When
        the first call removed the tag before the timeout, the retry raises ``NotFoundError``.

        Args:
            uuid: Submission UUID.
            value: Text of the tag. The SDK encodes it for the path.

        Returns:
            All tags of the submission after the change.

        Raises:
            NotFoundError: When the submission does not exist or has no user tag with this
                value (HTTP 404, ``NOT_FOUND``).
        """
        response = await self._http.delete(f"/submissions/{uuid}/tags/{quote(value, safe='')}")
        return ListEnvelope[Tag].model_validate(envelope_page(response))

    async def set_submission_private(self, uuid: str, private: bool) -> Submission:
        """
        Make a submission private or public.

        Only the owner of the submission or an administrator of its workspace can call this
        route; other callers get ``PermissionDeniedError``. A plan without private submissions
        raises ``PlanFeatureNotAllowedError``. The call does not use submission quota and
        sends no ``Idempotency-Key``. The SDK does not retry it after a timeout.

        Args:
            uuid: Submission UUID.
            private: ``True`` hides the submission from other workspaces.

        Returns:
            The submission details after the change.

        Raises:
            NotFoundError: When the submission does not exist (HTTP 404, ``NOT_FOUND``).
            PlanFeatureNotAllowedError: When the plan does not allow private submissions
                (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``, ``feature`` and ``field`` are
                ``private``).
        """
        response = await self._http.patch(f"/submissions/{uuid}", json={"private": private})
        return Submission.model_validate(response.json())

    async def delete_submission(self, uuid: str) -> None:
        """
        Delete a submission.

        Only the owner of the submission or an administrator of its workspace can call this
        route; other callers get ``PermissionDeniedError``. The call does not use submission
        quota and sends no ``Idempotency-Key``. The SDK retries a DELETE after a timeout. When
        the first call deleted the submission before the timeout, the retry raises
        ``NotFoundError``. In that case the submission is deleted.

        Args:
            uuid: Submission UUID.

        Raises:
            RetentionHeldError: When the submission is under legal hold (HTTP 409,
                ``RETENTION_HELD``). The submission stays active.
        """
        await self._http.delete(f"/submissions/{uuid}")

    async def search_by_sha256(
        self,
        sha256: str,
        *,
        page: int | None = None,
        page_size: int | None = None,
        scope: SubmissionSearchScope | None = None,
    ) -> ListEnvelope[SubmissionListItem]:
        """
        Search submissions by SHA256 hash.

        The match is exact. The server returns one page, newest submission
        first. Without ``page`` and ``page_size`` the server returns the first 20
        rows. Private submissions of other workspaces never appear.

        Args:
            sha256: SHA256 hash to search for (64 hexadecimal characters).
            page: 1-indexed page number.
            page_size: Maximum items per page (1-100). The server default is 20.
            scope: ``"workspace"`` (the server default) reads the file
                submissions of your workspace and the public file submissions
                of other workspaces. ``"public"`` reads only public
                submissions of all workspaces, also URL submissions whose
                downloaded payload has this SHA256. ``"public"`` never returns
                a private submission, also not one of your workspace. The SDK
                omits the parameter when it is ``None``.

        Returns:
            The matching submissions of the requested page in ``items``. The rows
            do not have the detail-only fields. ``total`` is the number of matching
            submissions on all pages.

        Raises:
            BadRequestError: When the hash, ``page``, ``page_size`` or ``scope`` is
                not valid (``INVALID_QUERY_PARAM``).
        """
        params = page_params(page=page, page_size=page_size, scope=scope)
        return await self._page(
            f"/submissions/search/sha256/{sha256}", params, ListEnvelope[SubmissionListItem]
        )

    async def wait_for_completion(
        self,
        uuid: str,
        *,
        timeout: float | None = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> Submission:
        """
        Poll ``get_submission()`` until the result is final.

        The result is final when ``Submission.is_complete()`` is ``True``: ``finalized`` is
        ``True``, or ``lifecycle`` is ``done`` or ``failed``. A ``failed`` submission is
        returned, not raised; read ``lifecycle`` on the result. A ``lifecycle`` value that this
        SDK does not know is not final while ``finalized`` is ``False``.

        Args:
            uuid: Submission UUID to wait for.
            timeout: Maximum time to wait in seconds. ``None`` (the default) sets the
                deadline after the first poll: the requested analysis time of the dynamic
                report (``requested_analysis_seconds()``) plus 600 seconds, or 600 seconds
                when the submission has no dynamic report or no requested time.
            poll_interval: Time between status checks in seconds. Defaults to 5.

        Returns:
            The final submission.

        Raises:
            AnalysisTimeoutError: When the deadline passes before the result is final. The
                message has the last ``lifecycle``.
            NotFoundError: If submission does not exist.
        """
        start_time = time.monotonic()
        deadline = timeout

        while True:
            submission = await self.get_submission(uuid)

            if submission.is_complete():
                return submission

            if deadline is None:
                deadline = _default_wait_timeout(submission)
            elapsed = time.monotonic() - start_time
            if elapsed >= deadline:
                raise AnalysisTimeoutError(
                    f"Analysis did not complete within {deadline} seconds. "
                    f"Last lifecycle: {submission.lifecycle}",
                    uuid=uuid,
                    elapsed=elapsed,
                )

            await asyncio.sleep(poll_interval)

    # =========================================================================
    # Indicators
    # =========================================================================

    async def get_overview_summary(self, uuid: str) -> OverviewSummary:
        """
        Get the analysis overview summary for a submission.

        Returns aggregate counts for indicators (with severity rollup), behaviour
        events, syscalls, IoCs, YARA rules, extracted configs, artifacts, MITRE
        techniques, and (when a dynamic report is available) network activity.

        Args:
            uuid: Submission UUID.

        Returns:
            Aggregated overview summary for the submission.
        """
        response = await self._http.get(f"/submissions/{uuid}/summary")
        return OverviewSummary.model_validate(response.json())

    # Backwards-compatible alias for the previous, narrower SDK method name.
    get_summary = get_overview_summary

    async def get_indicators(
        self,
        uuid: str,
        *,
        level: ThreatLevel | None = None,
        category: str | None = None,
        pid: int | None = None,
        attack_code: str | None = None,
        in_verdict_chain: bool | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> IndicatorsResponse:
        """
        Get behavioural indicators for a submission.

        Args:
            uuid: Submission UUID.
            level: Filter by indicator severity level.
            category: Filter by free-form indicator category.
            pid: Filter by process ID that emitted the indicator.
            attack_code: Filter by MITRE ATT&CK technique code.
            in_verdict_chain: ``True`` returns only the rows that are part of the finding
                that set the dynamic verdict, and the overview rows that set the submission
                level. ``False`` returns the other rows. Servers before Threat.Zone v3.9.0
                reject it with ``BadRequestError``.
            page: 1-indexed page number.
            page_size: Maximum items per page (1-100).

        Returns:
            Paginated indicators with severity rollup.
        """
        params = indicator_params(
            level=level,
            category=category,
            pid=pid,
            attack_code=attack_code,
            in_verdict_chain=in_verdict_chain,
            page=page,
            page_size=page_size,
        )
        return await self._page(f"/submissions/{uuid}/indicators", params, IndicatorsResponse)

    async def iter_indicators(
        self,
        uuid: str,
        *,
        level: ThreatLevel | None = None,
        category: str | None = None,
        pid: int | None = None,
        attack_code: str | None = None,
        in_verdict_chain: bool | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[Indicator]:
        """Yield every indicator of a submission. The filters are those of get_indicators().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = indicator_params(
            level=level,
            category=category,
            pid=pid,
            attack_code=attack_code,
            in_verdict_chain=in_verdict_chain,
            page=None,
            page_size=page_size,
        )
        path = f"/submissions/{uuid}/indicators"
        async for row in aiterate(
            lambda query: self._page(path, query, IndicatorsResponse), params
        ):
            yield row

    async def get_compact_indicators(
        self,
        uuid: str,
        *,
        level: ThreatLevel | None = None,
        category: str | None = None,
        pid: int | None = None,
        attack_code: str | None = None,
        in_verdict_chain: bool | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> CompactIndicatorsResponse:
        """
        Get the indicators of a submission with only the fields of a detection list.

        Sends ``view=compact``: each row has only ``id``, ``name``, ``description``,
        ``level``, ``score``, ``attack_codes``, ``attempted_attack_codes``,
        ``in_verdict_chain``, ``actor``, ``target``, ``t_offset_seconds``, ``event_ids`` and
        ``artifacts``. Servers before Threat.Zone v3.9.0 reject it with ``BadRequestError``.

        Args:
            uuid: Submission UUID.
            level: Filter by indicator severity level.
            category: Filter by free-form indicator category.
            pid: Filter by process ID that emitted the indicator.
            attack_code: Filter by MITRE ATT&CK technique code.
            in_verdict_chain: The filter of ``get_indicators()``.
            page: 1-indexed page number.
            page_size: Maximum items per page (1-100).

        Returns:
            Paginated compact indicators with severity rollup.
        """
        params = indicator_params(
            level=level,
            category=category,
            pid=pid,
            attack_code=attack_code,
            in_verdict_chain=in_verdict_chain,
            page=page,
            page_size=page_size,
        )
        params["view"] = "compact"
        return await self._page(
            f"/submissions/{uuid}/indicators", params, CompactIndicatorsResponse
        )

    async def get_iocs(
        self,
        uuid: str,
        *,
        types: Sequence[IoCTypeFilter] | None = None,
        tier: IoCTierFilter | None = None,
        source: Sequence[IoCSourceFilter] | None = None,
        grade: Sequence[IoCGradeFilter] | None = None,
        exported: bool | None = None,
        labelled: IoCLabelledFilter | None = None,
        group: IoCGroup | None = None,
        sort: IoCSort | None = None,
        artifacts: Sequence[str] | None = None,
        pid: int | None = None,
        search: str | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> IoCsResponse:
        """
        Get Indicators of Compromise (IoCs) for a submission.

        The default set is the report set (``tier="ioc"`` and ``group="file"``), the same
        values as ``iocCount``. Other sets come from the parameters.

        Each item carries the fields of its IoC row (``id``, ``grade``, ``reasons``,
        ``exported``, ...), the row that the report, the web UI and ``download_iocs()`` read.

        Args:
            uuid: Submission UUID.
            types: Only IoCs of these types. Sent as a repeated parameter. ``["file"]``
                lists the items of files.
            tier: ``"ioc"`` for the indicators, ``"strings"`` for the values that only
                strings found in the files of the submission hold, ``"all"`` for both. The
                report set is ``"ioc"``. Each item carries its ``tier``.
            source: Only values with evidence from one of these sources, for example
                ``["network", "config"]``.
            grade: Only values of these grades. ``"none"`` is a value without a grade.
            exported: ``True`` lists only the values in the IoC exports, ``False`` only
                the others.
            labelled: ``"exclude"`` (the server default) leaves out labelled values such
                as shared infrastructure, ``"include"`` lists them too, ``"only"`` lists
                only labelled values.
            group: ``"file"`` (the report set) lists one item per IoC row: a file is one
                item of type ``"file"`` with its SHA-256 as ``value``. ``"value"`` lists one
                item per type and value.
            sort: ``"default"`` (the server default) or ``"grade"``: graded values first,
                then labelled values, then strings.
            artifacts: Only IoCs of these artifacts (``Artifact.id``): the file of the
                artifact, or a value found in it. Sent as a repeated parameter.
            pid: Only IoCs of the process with this id.
            search: Only IoCs whose value holds this text. The match ignores case.
            page: 1-indexed page number.
            page_size: Maximum items per page (1-100).

        ``source``, ``grade``, ``exported``, ``labelled``, ``group`` and ``sort`` need
        Threat.Zone v3.9.0 or later; older servers reject them with ``BadRequestError``.

        Returns:
            Paginated IoC list.

        Raises:
            ServiceUnavailableError: When the server cannot read the IoC rows and the
                request has one of the IoC row parameters, or ``types`` holds ``"file"`` (HTTP
                503, ``STORAGE_UNAVAILABLE``). Retry after ``retry_after`` seconds.
        """
        params = ioc_params(
            types=types,
            tier=tier,
            source=source,
            grade=grade,
            exported=exported,
            labelled=labelled,
            group=group,
            sort=sort,
            artifacts=artifacts,
            pid=pid,
            search=search,
            page=page,
            page_size=page_size,
        )
        return await self._page(f"/submissions/{uuid}/iocs", params, IoCsResponse)

    async def iter_iocs(
        self,
        uuid: str,
        *,
        types: Sequence[IoCTypeFilter] | None = None,
        tier: IoCTierFilter | None = None,
        source: Sequence[IoCSourceFilter] | None = None,
        grade: Sequence[IoCGradeFilter] | None = None,
        exported: bool | None = None,
        labelled: IoCLabelledFilter | None = None,
        group: IoCGroup | None = None,
        sort: IoCSort | None = None,
        artifacts: Sequence[str] | None = None,
        pid: int | None = None,
        search: str | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[IoC]:
        """Yield every IoC of a submission. The filters are those of get_iocs().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = ioc_params(
            types=types,
            tier=tier,
            source=source,
            grade=grade,
            exported=exported,
            labelled=labelled,
            group=group,
            sort=sort,
            artifacts=artifacts,
            pid=pid,
            search=search,
            page=None,
            page_size=page_size,
        )
        path = f"/submissions/{uuid}/iocs"
        async for row in aiterate(lambda query: self._page(path, query, IoCsResponse), params):
            yield row

    async def get_yara_rules(
        self,
        uuid: str,
        *,
        level: ThreatLevel | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> YaraRulesResponse:
        """
        Get matched YARA rules for a submission.

        Args:
            uuid: Submission UUID.
            level: Only rules of this threat level.
            page: 1-indexed page number.
            page_size: Maximum items per page (1-100).

        Returns:
            Paginated YARA rule matches.
        """
        params = page_params(page=page, page_size=page_size, level=level)
        return await self._page(f"/submissions/{uuid}/yara-rules", params, YaraRulesResponse)

    async def iter_yara_rules(
        self,
        uuid: str,
        *,
        level: ThreatLevel | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[YaraRule]:
        """Yield every matched YARA rule of a submission. ``level`` is the filter of
        get_yara_rules().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = page_params(page=None, page_size=page_size, level=level)
        path = f"/submissions/{uuid}/yara-rules"
        async for row in aiterate(lambda query: self._page(path, query, YaraRulesResponse), params):
            yield row

    async def get_extracted_configs(self, uuid: str) -> ExtractedConfigsResponse:
        """
        Get extracted malware configurations for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            Paginated extracted configurations including C2 endpoints and source artifacts.
        """
        return await self._page(
            f"/submissions/{uuid}/extracted-configs", None, ExtractedConfigsResponse
        )

    async def iter_extracted_configs(
        self,
        uuid: str,
        *,
        page_size: int = 100,
    ) -> AsyncIterator[ExtractedConfig]:
        """Yield every extracted malware configuration of a submission.

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = page_params(page=None, page_size=page_size)
        path = f"/submissions/{uuid}/extracted-configs"
        async for row in aiterate(
            lambda query: self._page(path, query, ExtractedConfigsResponse), params
        ):
            yield row

    async def get_artifacts(
        self,
        uuid: str,
        *,
        source: ArtifactSourceFilter | None = None,
        type: Sequence[ArtifactTypeFilter] | None = None,
        analysis_status: Sequence[ArtifactAnalysisStatusFilter] | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> ArtifactsResponse:
        """
        Get extracted artifacts for a submission.

        Args:
            uuid: Submission UUID.
            source: Return only the artifacts with this stored source value, for example
                ``"dynamic_report"``. An unknown value raises ``BadRequestError``.
            type: Only artifacts of these types, for example ``["memory_dump"]``.
            analysis_status: Only artifacts in these analysis states, for example
                ``["not_analyzed"]``.
            page: 1-indexed page number. Without ``page`` and ``page_size`` every
                artifact is returned.
            page_size: Maximum items per page (1-100). The server default is 20 when
                ``page`` is set.

        Returns:
            Artifact list. Each artifact carries nested MD5/SHA1/SHA256 hashes, the engine
            analysis state, the download route path and the process that wrote it.
        """
        params = artifact_params(
            source=source,
            type=type,
            analysis_status=analysis_status,
            page=page,
            page_size=page_size,
        )
        return await self._page(f"/submissions/{uuid}/artifacts", params, ArtifactsResponse)

    async def iter_artifacts(
        self,
        uuid: str,
        *,
        source: ArtifactSourceFilter | None = None,
        type: Sequence[ArtifactTypeFilter] | None = None,
        analysis_status: Sequence[ArtifactAnalysisStatusFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[Artifact]:
        """Yield every artifact of a submission. The filters are those of get_artifacts().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = artifact_params(
            source=source,
            type=type,
            analysis_status=analysis_status,
            page=None,
            page_size=page_size,
        )
        path = f"/submissions/{uuid}/artifacts"
        async for row in aiterate(lambda query: self._page(path, query, ArtifactsResponse), params):
            yield row

    async def get_artifact(self, uuid: str, artifact_id: str) -> Artifact:
        """
        Get one artifact of a submission.

        Args:
            uuid: Submission UUID.
            artifact_id: Artifact ID, for example from get_artifacts().

        Returns:
            The artifact, the same item as in get_artifacts().

        Raises:
            NotFoundError: When the artifact does not belong to the submission
                (``ARTIFACT_NOT_FOUND``).
        """
        response = await self._http.get(f"/submissions/{uuid}/artifacts/{artifact_id}")
        return Artifact.model_validate(response.json())

    async def artifact_index(self, uuid: str, *, refresh: bool = False) -> Mapping[str, Artifact]:
        """
        Get every artifact of a submission by ``id``.

        Use it to join the artifact IDs of YARA rule ``artifacts``, IoC ``found_in``, kill
        chain ``artifact_id`` and configuration ``artifacts``. The SDK reads the artifacts once
        with iter_artifacts() and keeps the result on this client. Read it after the
        submission is ``finalized``, because analysis jobs can add artifacts before that.

        Args:
            uuid: Submission UUID.
            refresh: ``True`` reads the artifacts again.

        Returns:
            A mapping of artifact ID to artifact.
        """
        if refresh or uuid not in self._artifact_indexes:
            self._artifact_indexes[uuid] = {
                artifact.id: artifact async for artifact in self.iter_artifacts(uuid)
            }
        return self._artifact_indexes[uuid]

    async def get_artifact_jobs(self, uuid: str, artifact_id: str) -> list[ArtifactJob]:
        """
        Get the engine analysis jobs of an artifact.

        Args:
            uuid: Submission UUID.
            artifact_id: Artifact ID from get_artifacts().

        Returns:
            One ``ArtifactJob`` per engine job, oldest first. An empty list means that no
            engine job was created for the artifact.

        Raises:
            NotFoundError: When the artifact does not belong to the submission.
        """
        response = await self._http.get(f"/submissions/{uuid}/artifacts/{artifact_id}/jobs")
        return [ArtifactJob.model_validate(item) for item in envelope_page(response)["items"]]

    async def get_eml_analysis(self, uuid: str) -> list[EmlAnalysis]:
        """
        Get parsed EML analysis results for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            One ``EmlAnalysis`` per .eml artifact extracted from the submission.
        """
        response = await self._http.get(f"/submissions/{uuid}/eml-analysis")
        return [EmlAnalysis.model_validate(item) for item in envelope_page(response)["items"]]

    async def get_mitre_techniques(self, uuid: str) -> MitreResponse:
        """
        Get the matched MITRE ATT&CK techniques of a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            MITRE response in the list envelope. ``items`` has one ``MitreTechniqueUsage``
            (technique ID, name, tactic IDs, score, verdict chain flag and indicator IDs) for
            each matched technique that is in the ATT&CK catalog. ``total`` is the number of
            items.
        """
        return await self._page(f"/submissions/{uuid}/mitre", None, MitreResponse)

    async def get_static_scan_results(self, uuid: str) -> StaticScanResponse:
        """
        Get static analysis results for a submission.

        The response is a per-submission static analysis report, discriminated
        by ``format``. Format-specific keys (e.g. ``peExeSections``,
        ``apkInfo``) are inlined at the top level and kept on ``.model_extra``.
        Read them as typed models with ``.pe``, ``.elf``, ``.office``, ``.pdf``
        or ``.apk``.

        Args:
            uuid: Submission UUID.

        Returns:
            Static analysis report singleton.

        Raises:
            ReportUnavailableError: When the static report is not yet available.
        """
        response = await self._http.get(f"/submissions/{uuid}/static-scan")
        return StaticScanResponse.model_validate(response.json())

    async def get_static_scan_strings(self, uuid: str) -> AsyncDownloadResponse:
        """Stream the raw extracted-strings JSON (``{uuid}_strings.json``) for a static report.

        The response is a streamed application/json file (can be multi-MB). Use
        ``.read()``, ``.iter_bytes()``, or ``.save(path)``. Raises
        ReportUnavailableError (409) when the static report is not complete,
        NotFoundError (404) when no strings file exists.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the strings JSON file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/static-scan/strings")

    async def get_static_scan_string_facts(self, uuid: str) -> StringFacts:
        """
        Get the observables and facts that the UI shows for the extracted strings.

        Observable ``value`` and ``source`` contain the full text.
        ``secret`` is a label for filters only. The SDK does not mask values.
        This is a heavy route: each API token can send 30 heavy-route requests
        each minute.

        Args:
            uuid: Submission UUID.

        Returns:
            String observables, facts, the number of read strings and the
            truncation flag.

        Raises:
            ReportUnavailableError: When the static report is not yet available.
            RateLimitError: When the heavy-route rate limit is reached (429).
        """
        response = await self._http.get(f"/submissions/{uuid}/static-scan/string-facts")
        return StringFacts.model_validate(response.json())

    async def get_static_scan_strings_page(
        self,
        uuid: str,
        *,
        start: int | None = None,
        end: int | None = None,
        search: str | None = None,
    ) -> StringsPage:
        """
        Get a window of the extracted strings, as the strings table of the UI shows it.

        The API filters the strings by ``search`` first, then applies the
        ``start``/``end`` window to the matched strings. This is a heavy route:
        each API token can send 30 heavy-route requests each minute.

        Args:
            uuid: Submission UUID.
            start: Index of the first matched string (0-based). The API default is 0.
            end: Index after the last matched string. ``end - start`` must be
                1000 or less. The API default is ``start + 1000``.
            search: Return only strings that contain this text (case-insensitive,
                at most 200 characters).

        Returns:
            The strings window, the number of matched strings and the download link.

        Raises:
            BadRequestError: When ``start``/``end``/``search`` is not valid.
            NotFoundError: When the strings file is not available.
            ReportUnavailableError: When the static report is not yet available.
            RateLimitError: When the heavy-route rate limit is reached (429).
        """
        params: dict[str, Any] = {}
        if start is not None:
            params["start"] = start
        if end is not None:
            params["end"] = end
        if search is not None:
            params["search"] = search

        response = await self._http.get(
            f"/submissions/{uuid}/static-scan/strings/items",
            params=params if params else None,
        )
        return StringsPage.model_validate(response.json())

    async def get_cdr_results(self, uuid: str) -> CdrResponse:
        """
        Get Content Disarm and Reconstruction (CDR) results for a submission.

        This returns the per-submission CDR transformation result. Use
        ``download_cdr_result()`` to download the sanitized file itself.

        Args:
            uuid: Submission UUID.

        Returns:
            CDR transformation result.

        Raises:
            ReportUnavailableError: When the CDR report is not yet available.
        """
        response = await self._http.get(f"/submissions/{uuid}/cdr")
        return CdrResponse.model_validate(response.json())

    async def get_signature_check_results(self, uuid: str) -> SignatureCheckResponse:
        """
        Get authenticode/signature check results for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            Signature check results in the list envelope.

        Raises:
            ReportUnavailableError: When the static report is not yet available.
        """
        return await self._page(
            f"/submissions/{uuid}/signature-check", None, SignatureCheckResponse
        )

    # =========================================================================
    # Dynamic Report
    # =========================================================================

    async def get_dynamic_session(self, uuid: str) -> DynamicSession:
        """
        Get the live sandbox view of a file submission: its state and WebSocket link.

        The web app shows this live view on the submission page. Poll it while the dynamic
        analysis runs to learn whether the VM is still live and when the analysis ends.

        Args:
            uuid: Submission UUID (must be a file submission).

        Returns:
            DynamicSession. ``state`` is ``running`` while the dynamic report is
            ``in_progress`` and the VM of the run is live, and ``unavailable`` before the VM
            starts and after the run ends. ``link`` is the ``wss://`` URL of the live VNC
            view. Only the user who submitted the file and the admins of its workspace get
            it; every other caller gets ``None``. Treat ``link`` as a credential: anyone who
            has it can open the VM while the run is in progress.

        Raises:
            NotFoundError: When the submission does not exist or is private and belongs to
                another workspace. Servers before Threat.Zone v3.9.6 do not have the route
                and also answer 404.
            ReportUnavailableError: When the submission is a URL submission
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE``). Use get_url_analysis_session().
        """
        response = await self._http.get(f"/submissions/{uuid}/dynamic/session")
        return DynamicSession.model_validate(response.json())

    async def extend_dynamic_session(self, uuid: str) -> SessionState:
        """
        Add time to the live sandbox view of a file submission.

        One call uses one of the ``extensions_max`` extensions. The request has no
        idempotency key and the SDK does not retry it, so a call that times out can still
        have used an extension. Read ``get_dynamic_session().extensions_used`` before you
        call again.

        Args:
            uuid: Submission UUID (must be a file submission).

        Returns:
            SessionState with the new ``expires_at``, ``remaining_seconds`` and
            ``extensions_used``.

        Raises:
            NotFoundError: When the submission does not exist.
            PlanFeatureNotAllowedError: When the plan does not allow session extensions
                (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``, ``feature`` is
                ``session_extension``).
            PermissionDeniedError: When the caller has no right to change the session
                (HTTP 403).
            ConflictError: When the dynamic analysis is not running
                (HTTP 409, ``SESSION_NOT_RUNNING``) or all extensions are used
                (HTTP 409, ``SESSION_EXTENSION_LIMIT_REACHED``).
            ReportUnavailableError: When the submission is a URL submission
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE``).
            ServiceUnavailableError: When the sandbox does not accept the command
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). Retry after ``retry_after``
                seconds. While the dynamic report is still in progress, an extend after a
                stop can succeed or raise this error until the run state settles.
        """
        response = await self._http.post(f"/submissions/{uuid}/dynamic/session/extend")
        return SessionState.model_validate(response.json())

    async def stop_dynamic_session(self, uuid: str) -> SessionState:
        """
        End the live sandbox view of a file submission now.

        A stop cannot be undone.

        Args:
            uuid: Submission UUID (must be a file submission).

        Returns:
            SessionState. ``state`` is ``stopped``, ``expires_at`` is the stop time and
            ``remaining_seconds`` is 0.

        Raises:
            NotFoundError: When the submission does not exist.
            PermissionDeniedError: When the caller has no right to change the session
                (HTTP 403).
            ConflictError: When the dynamic analysis is not running
                (HTTP 409, ``SESSION_NOT_RUNNING``).
            ReportUnavailableError: When the submission is a URL submission
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE``).
            ServiceUnavailableError: When the sandbox does not accept the command
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). While the dynamic report is
                still in progress, a second stop can succeed or raise this error until the
                run state settles.
        """
        response = await self._http.post(f"/submissions/{uuid}/dynamic/session/stop")
        return SessionState.model_validate(response.json())

    async def get_processes(self, uuid: str) -> ProcessesResponse:
        """
        Get processes captured during dynamic analysis.

        Args:
            uuid: Submission UUID.

        Returns:
            Flat list of processes with their network and event activity.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._page(f"/submissions/{uuid}/processes", None, ProcessesResponse)

    async def iter_processes(
        self,
        uuid: str,
        *,
        page_size: int = 100,
    ) -> AsyncIterator[Process]:
        """Yield every process of the dynamic analysis.

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = page_params(page=None, page_size=page_size)
        path = f"/submissions/{uuid}/processes"
        async for row in aiterate(lambda query: self._page(path, query, ProcessesResponse), params):
            yield row

    async def get_process_tree(self, uuid: str) -> ProcessTreeResponse:
        """
        Get the process spawn tree captured during dynamic analysis.

        Args:
            uuid: Submission UUID.

        Returns:
            Recursive process tree rooted at the top-level processes.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        response = await self._http.get(f"/submissions/{uuid}/processes/tree")
        return ProcessTreeResponse.model_validate(response.json())

    async def get_killchain(self, uuid: str) -> Killchain:
        """
        Get the kill chain timeline of the dynamic analysis.

        The timeline has the processes the sandbox observed, the files each process dropped,
        and the memory dumps of each process. The web UI kill chain view shows the same data.

        Args:
            uuid: Submission UUID.

        Returns:
            Kill chain timeline. Download a stored file with ``download_artifact()`` and the
            ``artifact_id`` of the file. ``artifact_id`` is ``None`` when no stored artifact of
            the current analysis exists for the file.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
            RateLimitError: When the API token is above the heavy-route limit.
        """
        response = await self._http.get(f"/submissions/{uuid}/killchain")
        return Killchain.model_validate(response.json())

    async def get_behaviours(
        self,
        uuid: str,
        *,
        page: int | None = None,
        page_size: int | None = None,
        event_ids: Sequence[int] | None = None,
        pids: Sequence[int] | None = None,
        parent_pids: Sequence[int] | None = None,
        types: Sequence[str] | None = None,
        operations: Sequence[str] | None = None,
        statuses: Sequence[str] | None = None,
        process_name_contains: str | None = None,
        from_timestamp: float | None = None,
        to_timestamp: float | None = None,
        syscall_line_from: int | None = None,
        syscall_line_to: int | None = None,
        fields: Mapping[str, str | Sequence[str]] | None = None,
        search: str | None = None,
        sort: BehaviourEventSort | None = None,
    ) -> BehavioursResponse:
        """
        Get behaviour events captured during dynamic analysis.

        A request without index parameters reads the behaviour file and returns the raw
        ``details`` object. ``event_ids`` does not need the index. The other new
        parameters (from ``pids`` to ``sort``) read the behaviour index, the same index
        that the web UI reads. Then ``details`` holds the values that the web UI shows,
        and the response sets ``sorted_by`` and ``many_processes_match``. Every set filter
        must match. The values of one list match as any of.

        Args:
            uuid: Submission UUID.
            page: 1-indexed page number.
            page_size: Maximum items per page (1-500).
            event_ids: Return only the events with these IDs (at most 500), for example
                the events of one indicator finding.
            pids: Return the events of any of these process IDs (at most 100).
            parent_pids: Return the events whose parent process ID is any of these IDs.
            types: Return the events of any of these types (exact match).
            operations: Return the events of any of these operations. The match does
                not use case.
            statuses: Return the events with any of these status details (exact match).
            process_name_contains: Text that the process name contains. The match does
                not use case. The server uses at most the 50 matching process names
                with the most events.
            from_timestamp: Lowest event time, in unix seconds.
            to_timestamp: Highest event time, in unix seconds.
            syscall_line_from: Lowest syscall log line (1-based).
            syscall_line_to: Highest syscall log line. The span must not be more than
                10,000 lines.
            fields: Detail filters, sent as ``field.<key>``. The key is a
                ``BehaviourFieldFilterKey`` (for example ``path``, ``key`` or ``cmd``).
                The value is the text that the detail contains (the match does not use
                case), or a list of texts that match as any of. At most 5 values in one
                request.
            search: Text that the process name, PIDs, operation, event time or any detail
                value contains (3 to 200 characters). The match does not use case.
            sort: Row order: ``eventId`` (file order) or ``time``. The server sorts by
                time only when the matching rows are few enough; read ``sorted_by``.

        Returns:
            Paginated behaviour events.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
            BehaviourIndexingError: When the request needs the behaviour index and the
                index is not ready. Retry after ``retry_after`` seconds.
            BehaviourTooLargeError: When an index filter needs a scan above the read
                limit.
            BehaviourUnreadableError: When the stored behaviour file is not valid.
            RateLimitError: When the request has an index parameter and the API token is
                above the heavy-route limit. ``retry_after`` gives the seconds to wait.
            ValueError: When a list filter is empty. The SDK does not send the request.
        """
        params = behaviour_page_params(
            page=page,
            page_size=page_size,
            search=search,
            sort=sort,
            event_ids=event_ids,
            pids=pids,
            parent_pids=parent_pids,
            types=types,
            operations=operations,
            statuses=statuses,
            process_name_contains=process_name_contains,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            syscall_line_from=syscall_line_from,
            syscall_line_to=syscall_line_to,
            fields=fields,
        )
        return await self._page(f"/submissions/{uuid}/behaviours", params, BehavioursResponse)

    async def iter_behaviours(
        self,
        uuid: str,
        *,
        event_ids: Sequence[int] | None = None,
        pids: Sequence[int] | None = None,
        parent_pids: Sequence[int] | None = None,
        types: Sequence[str] | None = None,
        operations: Sequence[str] | None = None,
        statuses: Sequence[str] | None = None,
        process_name_contains: str | None = None,
        from_timestamp: float | None = None,
        to_timestamp: float | None = None,
        syscall_line_from: int | None = None,
        syscall_line_to: int | None = None,
        fields: Mapping[str, str | Sequence[str]] | None = None,
        search: str | None = None,
        sort: BehaviourEventSort | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[BehaviourEvent]:
        """Yield every behaviour event that matches the index filters of get_behaviours().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = behaviour_page_params(
            page=None,
            page_size=page_size,
            search=search,
            sort=sort,
            event_ids=event_ids,
            pids=pids,
            parent_pids=parent_pids,
            types=types,
            operations=operations,
            statuses=statuses,
            process_name_contains=process_name_contains,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            syscall_line_from=syscall_line_from,
            syscall_line_to=syscall_line_to,
            fields=fields,
        )
        path = f"/submissions/{uuid}/behaviours"
        async for row in aiterate(
            lambda query: self._page(path, query, BehavioursResponse), params
        ):
            yield row

    async def get_behaviour_summary(self, uuid: str) -> BehaviourSummary:
        """
        Get the behaviour event counts that the web UI shows above the Behaviour view.

        The route reads the behaviour index and is a heavy route (a limited number of
        requests per minute for each API token).

        Args:
            uuid: Submission UUID.

        Returns:
            The total, the time span, the counts by type, operation and process, and the
            first exit event of each process. Zero counts when the run has no behaviour
            file.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
            BehaviourIndexingError: When the behaviour index is not ready.
            RateLimitError: When the API token is above the heavy-route limit.
                ``retry_after`` gives the seconds to wait.
        """
        response = await self._http.get(f"/submissions/{uuid}/behaviours/summary")
        return BehaviourSummary.model_validate(response.json())

    async def get_behaviour_facets(
        self,
        uuid: str,
        field: BehaviourFacetField,
        *,
        search: str | None = None,
        first: int | None = None,
        event_ids: Sequence[int] | None = None,
        pids: Sequence[int] | None = None,
        parent_pids: Sequence[int] | None = None,
        types: Sequence[str] | None = None,
        operations: Sequence[str] | None = None,
        statuses: Sequence[str] | None = None,
        process_name_contains: str | None = None,
        from_timestamp: float | None = None,
        to_timestamp: float | None = None,
        syscall_line_from: int | None = None,
        syscall_line_to: int | None = None,
        fields: Mapping[str, str | Sequence[str]] | None = None,
    ) -> BehaviourFacets:
        """
        Count the most frequent values of one behaviour event field.

        The web UI shows these counts in its filter lists. The route reads the behaviour
        index and is a heavy route (a limited number of requests per minute for each API
        token).

        Args:
            uuid: Submission UUID.
            field: The field to count: ``operation``, ``type``, ``processName``,
                ``function`` or ``subject``.
            search: Count only the values that contain this text. The match does not
                use case.
            first: Number of values to return, most frequent first (default 200,
                maximum 2000).
            event_ids: Return only the events with these IDs (at most 500), for example
                the events of one indicator finding.
            pids: Return the events of any of these process IDs (at most 100).
            parent_pids: Return the events whose parent process ID is any of these IDs.
            types: Return the events of any of these types (exact match).
            operations: Return the events of any of these operations. The match does
                not use case.
            statuses: Return the events with any of these status details (exact match).
            process_name_contains: Text that the process name contains. The match does
                not use case. The server uses at most the 50 matching process names
                with the most events.
            from_timestamp: Lowest event time, in unix seconds.
            to_timestamp: Highest event time, in unix seconds.
            syscall_line_from: Lowest syscall log line (1-based).
            syscall_line_to: Highest syscall log line. The span must not be more than
                10,000 lines.
            fields: Detail filters, sent as ``field.<key>``. The key is a
                ``BehaviourFieldFilterKey`` (for example ``path``, ``key`` or ``cmd``).
                The value is the text that the detail contains (the match does not use
                case), or a list of texts that match as any of. At most 5 values in one
                request.

        Returns:
            The value counts. ``complete`` is ``False`` when the read limit stopped the
            row scan, so the counts are too low.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
            BehaviourIndexingError: When the request needs the behaviour index and the
                index is not ready. Retry after ``retry_after`` seconds.
            BehaviourTooLargeError: When an index filter needs a scan above the read
                limit.
            RateLimitError: When the API token is above the heavy-route limit.
                ``retry_after`` gives the seconds to wait.
            ValueError: When a list filter is empty. The SDK does not send the request.
        """
        params: dict[str, Any] = {"field": field}
        if search is not None:
            params["search"] = search
        if first is not None:
            params["first"] = first
        params.update(
            behaviour_filter_params(
                event_ids=event_ids,
                pids=pids,
                parent_pids=parent_pids,
                types=types,
                operations=operations,
                statuses=statuses,
                process_name_contains=process_name_contains,
                from_timestamp=from_timestamp,
                to_timestamp=to_timestamp,
                syscall_line_from=syscall_line_from,
                syscall_line_to=syscall_line_to,
                fields=fields,
            )
        )

        return await self._page(f"/submissions/{uuid}/behaviours/facets", params, BehaviourFacets)

    async def get_behaviour_matches(
        self, uuid: str, texts: str | Sequence[str]
    ) -> BehaviourMatches:
        """
        Count the behaviour events whose subject contains each text.

        This is the "find in events" summary of the web UI. Use it to check if a file
        path, registry key, command line or host is in the behaviour events. The match
        does not use case and reads only ``BehaviourEvent.subject``. The route reads the
        behaviour index and is a heavy route (a limited number of requests per minute for
        each API token).

        Args:
            uuid: Submission UUID.
            texts: One text, or a list of texts (at most 200, 2 to 260 characters each).
                The SDK sends each text as one ``search`` parameter, so a comma is part of
                the text.

        Returns:
            One ``BehaviourMatch`` for each distinct text, in the request order. ``complete``
            is ``False`` when the read limit stopped the row scan, so the counts are too
            low. ``items`` is empty when the run has no behaviour file.

        Raises:
            ValueError: When ``texts`` is empty. The SDK does not send the request.
            BadRequestError: When a text is too short or too long, or there are more
                than 200 texts (``INVALID_QUERY_PARAM``).
            NotFoundError: When the submission does not exist or is private and belongs
                to another workspace.
            ReportUnavailableError: When the dynamic report is not yet available.
            BehaviourIndexingError: When the behaviour index is not ready. Retry after
                ``retry_after`` seconds.
            BehaviourTooLargeError: When the behaviour index is above the read limit.
            RateLimitError: When the API token is above the heavy-route limit.
                ``retry_after`` gives the seconds to wait.
        """
        return await self._page(
            f"/submissions/{uuid}/behaviours/match", behaviour_match_params(texts), BehaviourMatches
        )

    async def get_syscalls(
        self,
        uuid: str,
        *,
        page: int | None = None,
        page_size: int | None = None,
    ) -> SyscallsResponse:
        """
        Get raw syscall log lines captured during dynamic analysis.

        Args:
            uuid: Submission UUID.
            page: 1-indexed page number.
            page_size: Maximum items per page (default 500, max 2000).

        Returns:
            Paginated raw syscall log lines.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        params = page_params(page=page, page_size=page_size)
        return await self._page(f"/submissions/{uuid}/syscalls", params, SyscallsResponse)

    async def iter_syscalls(
        self,
        uuid: str,
        *,
        page_size: int = 100,
    ) -> AsyncIterator[str]:
        """Yield every raw syscall log line of the dynamic analysis.

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = page_params(page=None, page_size=page_size)
        path = f"/submissions/{uuid}/syscalls"
        async for row in aiterate(lambda query: self._page(path, query, SyscallsResponse), params):
            yield row

    async def search_syscalls(
        self,
        uuid: str,
        *,
        search: str,
        pids: Sequence[int] | None = None,
        failed_only: bool | None = None,
        apis: Sequence[str] | None = None,
        after_line: int | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> SyscallSearchResult:
        """
        Search the raw syscall log for lines that contain a text.

        The scan reads the log in line order. One request scans a limited number of lines
        for a limited time. While ``next`` of the result is not ``None``, send its
        ``scanned_to`` as ``after_line`` to get the next page. This is a heavy route (a
        limited number of requests per minute for each API token).

        Args:
            uuid: Submission UUID.
            search: Text to find (3 to 200 characters). The match does not use case and
                reads the text as plain text, not as a pattern.
            pids: Keep only the lines of these process IDs (at most 100).
            failed_only: When ``True``, keep only the failed calls.
            apis: Keep only the calls of these APIs, by the full call
                (``ntdll!NtCreateFile``) or by the name (``NtCreateFile``).
            after_line: Start the scan after this 1-based line number. ``0`` or unset
                starts at line 1.
            page: Page number that ``next`` carries, from 1. The server default is 1.
            page_size: Maximum number of hits (default 200, maximum 500).

        Returns:
            The hits in ``items`` and the scan position. ``total`` is ``None``. ``busy`` is
            ``True`` when the server did not scan; send the same request again later.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
            RateLimitError: When the API token is above the heavy-route limit.
                ``retry_after`` gives the seconds to wait.
            ValueError: When ``pids`` or ``apis`` is empty. The SDK does not send the
                request.
        """
        response = await self._http.get(
            f"/submissions/{uuid}/syscalls/search",
            params=syscall_search_params(
                search=search,
                pids=pids,
                failed_only=failed_only,
                apis=apis,
                after_line=after_line,
                page=page,
                page_size=page_size,
            ),
        )
        return SyscallSearchResult.model_validate(response.json())

    # =========================================================================
    # URL Analysis
    # =========================================================================

    async def get_url_analysis(self, uuid: str) -> UrlAnalysisResponse:
        """
        Get the URL analysis report for a URL submission.

        Args:
            uuid: Submission UUID (must be a URL or open-in-browser submission).

        Returns:
            Full URL analysis report (general info, IP, DNS, WHOIS, SSL, threat intel).

        Raises:
            ReportUnavailableError: When the URL analysis report is not yet available.
        """
        response = await self._http.get(f"/submissions/{uuid}/url-analysis")
        return UrlAnalysisResponse.model_validate(response.json())

    async def get_similar_url_analyses(
        self, uuid: str, *, page_size: int | None = None
    ) -> ListEnvelope[SimilarUrlAnalysis]:
        """
        Get the pages of other URL analyses with the same page fingerprints.

        Only the reports that the caller can open are listed and counted.

        Args:
            uuid: Submission UUID of a URL analysis.
            page_size: Number of rows to return, 1 to 50. The server default is 20.

        Returns:
            The similar pages. ``total`` counts every similar page that the caller can open.

        Raises:
            ReportUnavailableError: When the URL analysis report is not yet available.
        """
        params = page_params(page=None, page_size=page_size)
        return await self._page(
            f"/submissions/{uuid}/url-analysis/similar", params, ListEnvelope[SimilarUrlAnalysis]
        )

    async def get_url_analysis_session(self, uuid: str) -> UrlAnalysisSession:
        """
        Get the interactive browser session state and viewer link for a URL submission.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            UrlAnalysisSession. `link` is None until `vnc_available` is True, and
            again after the session expires. `queue_position` is set only while
            `state` is "queued" and `queue_reason` is "workspace_queue".

        Raises:
            ReportUnavailableError: When the submission is a file submission
                (HTTP 409, ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
        """
        response = await self._http.get(f"/submissions/{uuid}/url-analysis/session")
        return UrlAnalysisSession.model_validate(response.json())

    async def start_url_analysis_session(self, uuid: str) -> Message:
        """
        Start an interactive browser session on an existing URL submission.

        The response confirms acceptance only. Poll get_url_analysis_session()
        for the viewer link. A request over workspace capacity is queued, not
        rejected. This call consumes no daily submission quota.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            Message acknowledging the request.

        Raises:
            ReportUnavailableError: When the submission is a file submission,
                or when the URL report is in ``error`` (HTTP 409). Use
                restart_url_analysis() for a new capture.
            ServiceUnavailableError: When the session service does not answer
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). Retry after ``retry_after``
                seconds.
        """
        response = await self._http.post(f"/submissions/{uuid}/url-analysis/session")
        return Message.model_validate(response.json())

    async def restart_url_analysis_session(self, uuid: str) -> Message:
        """
        Tear down the current interactive session and start a fresh one.

        The stored session configuration is re-supplied, so the new session keeps
        the original device and network choice. This call consumes no daily
        submission quota.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            Message acknowledging the request.

        Raises:
            ReportUnavailableError: When the submission is a file submission,
                or when the URL report is in ``error`` (HTTP 409). Use
                restart_url_analysis() for a new capture.
            ServiceUnavailableError: When the session service does not answer
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). Retry after ``retry_after``
                seconds.
        """
        response = await self._http.post(f"/submissions/{uuid}/url-analysis/session/restart")
        return Message.model_validate(response.json())

    async def stop_url_analysis_session(self, uuid: str) -> UrlAnalysisSessionStop:
        """
        End the running interactive session now.

        The session ends through its normal end path, so the browser report is built from
        what the browser collected so far. Poll get_url_analysis_session(): its
        ``collection_status`` moves to ``finalizing`` and then to ``completed`` or
        ``partial``, and ``stop_requested_at`` holds the request time. A stopped session
        cannot be extended. Call start_url_analysis_session() or
        restart_url_analysis_session() for a new session. This call consumes no quota.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            UrlAnalysisSessionStop. ``already_ending`` is True when the session was already
            ending, so a second call and a race with the natural expiry both succeed.

        Raises:
            NotFoundError: When no interactive session exists for the submission
                (``SESSION_NOT_FOUND``).
            ConflictError: When the session has not reached its browser yet, belongs to a
                superseded run or has ended (HTTP 409, ``SESSION_NOT_RUNNING``).
            ReportUnavailableError: When the submission is a file submission
                (HTTP 409, ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
            ServiceUnavailableError: When the session service does not answer
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). Retry after ``retry_after``
                seconds.
        """
        response = await self._http.post(f"/submissions/{uuid}/url-analysis/session/stop")
        return UrlAnalysisSessionStop.model_validate(response.json())

    async def extend_url_analysis_session(self, uuid: str) -> SessionState:
        """
        Add time to the running interactive browser session of a URL submission.

        One call uses one of the ``extensions_max`` extensions. The request has no
        idempotency key and the SDK does not retry it, so a call that times out can still
        have used an extension. Read ``get_url_analysis_session().extensions_used`` before
        you call again.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            SessionState with the new ``expires_at``, ``remaining_seconds`` and
            ``extensions_used``.

        Raises:
            NotFoundError: When the submission does not exist, or when the submission has no
                interactive session (HTTP 404, ``SESSION_NOT_FOUND``).
            PlanFeatureNotAllowedError: When the plan does not allow session extensions
                (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``, ``feature`` is
                ``session_extension``).
            PermissionDeniedError: When the caller has no right to change the session
                (HTTP 403).
            ConflictError: When the session is not running
                (HTTP 409, ``SESSION_NOT_RUNNING``) or all extensions are used
                (HTTP 409, ``SESSION_EXTENSION_LIMIT_REACHED``).
            ReportUnavailableError: When the submission is a file submission
                (HTTP 409, ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
            ServiceUnavailableError: When the session service does not answer
                (HTTP 503, ``SESSION_SERVICE_UNAVAILABLE``). Retry after ``retry_after``
                seconds.
        """
        response = await self._http.post(f"/submissions/{uuid}/url-analysis/session/extend")
        return SessionState.model_validate(response.json())

    async def restart_url_analysis(self, uuid: str) -> Message:
        """
        Restart a completed or errored URL-analysis report.

        Counts against the concurrent-submission quota.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            Message acknowledging the request.

        Raises:
            RateLimitError: When the daily or concurrent submission limit is reached
                (``SUBMISSION_LIMIT_EXCEEDED``), or the monthly API request limit is
                reached (``RATE_LIMIT_EXCEEDED``). ``retry_after`` gives the seconds to
                wait.
            QuotaUnavailableError: When the server cannot check the submission quota
                (HTTP 503, ``QUOTA_UNAVAILABLE``). Retry after ``retry_after`` seconds.
            ConflictError: When a restart of the submission is still running
                (HTTP 409, ``RESTART_IN_PROGRESS``).
            ReportUnavailableError: When the submission has no URL analysis report
                (HTTP 409, ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
            ServiceUnavailableError: When the server cannot start the new run
                (HTTP 503, ``DISPATCH_FAILED``). Retry after ``retry_after`` seconds.
        """
        response = await self._http.post(f"/submissions/{uuid}/url-analysis/restart")
        return Message.model_validate(response.json())

    async def get_url_analysis_indicators(
        self,
        uuid: str,
        *,
        disposition: UrlScoreIndicatorDispositionFilter | None = None,
    ) -> UrlAnalysisIndicators:
        """
        Get the stored explanation of the URL threat score.

        Every plan can use this call. Each indicator lists its disposition and its
        evidence references.

        Args:
            uuid: Submission UUID (must be a URL submission).
            disposition: Only the indicators with this disposition, for example
                ``"contributing"``. The server takes one value.

        Returns:
            UrlAnalysisIndicators. ``snapshot`` is set when ``state`` is
            ``"available"``. ``unavailable_reason`` is ``"legacy"``,
            ``"size_limit"`` or ``"scoring_error"`` when ``state`` is
            ``"unavailable"``.

        Raises:
            ReportUnavailableError: When the URL analysis report is not complete
                (HTTP 409).
            NotFoundError: When the submission does not exist or is private to
                another workspace.
        """
        response = await self._http.get(
            f"/submissions/{uuid}/url-analysis/indicators",
            params=url_indicator_params(disposition=disposition),
        )
        return UrlAnalysisIndicators.model_validate(response.json())

    async def get_url_analysis_indicator_evidence(
        self,
        uuid: str,
        indicator_id: str,
        reference_id: str,
        *,
        revision: str | None = None,
        scored_at: datetime | str | None = None,
    ) -> UrlAnalysisIndicatorEvidence:
        """
        Get one evidence item of an indicator in the URL score explanation.

        The API needs the ``revision`` and ``scored_at`` of the snapshot that holds
        the indicator. When one of them is None, the SDK reads
        get_url_analysis_indicators() first and uses the snapshot values. Pass
        both to skip that extra request. When the explanation has no snapshot
        (state ``pending`` or ``unavailable``), the SDK sends the request
        without the missing values and the API raises ``BadRequestError``.

        Args:
            uuid: Submission UUID (must be a URL submission).
            indicator_id: ``UrlScoreIndicator.id`` of the snapshot.
            reference_id: ``UrlScoreEvidenceRef.id`` of the indicator.
            revision: ``UrlScoreExplanation.revision`` of the snapshot.
            scored_at: ``UrlScoreExplanation.scored_at_text`` of the snapshot. The server
                compares it with the stored text character by character, so the SDK sends a
                text unchanged. A ``datetime`` is sent in UTC with milliseconds, for example
                ``2026-11-12T09:30:00.000Z``.

        Returns:
            UrlAnalysisIndicatorEvidence. ``state`` is ``"unavailable"`` when the
            evidence is not stored, or when ``revision`` and ``scored_at`` are not
            the values of the current snapshot. ``text`` is pretty-printed JSON
            of 8192 characters or fewer.

        Raises:
            BadRequestError: When a value is malformed or too long (HTTP 400).
            NotFoundError: When the indicator or the reference is not in the
                current explanation (``URL_SCORE_EVIDENCE_NOT_FOUND``).
            ReportUnavailableError: When the URL analysis report is not complete
                (HTTP 409).
        """
        if revision is None or scored_at is None:
            snapshot = (await self.get_url_analysis_indicators(uuid)).snapshot
            if snapshot is not None:
                revision = snapshot.revision if revision is None else revision
                if scored_at is None:
                    scored_at = snapshot.scored_at_text or snapshot.scored_at
        response = await self._http.get(
            f"/submissions/{uuid}/url-analysis/indicators/{quote(indicator_id, safe='')}"
            f"/evidence/{quote(reference_id, safe='')}",
            params={"revision": revision, "scoredAt": _scored_at_text(scored_at)},
        )
        return UrlAnalysisIndicatorEvidence.model_validate(response.json())

    async def get_url_analysis_browser_section(
        self, uuid: str, section: UrlAnalysisBrowserSectionName
    ) -> UrlAnalysisBrowserSection:
        """
        Get one section of the browser snapshot of the current URL analysis run.

        Every plan can use this call. The API returns only the approved
        sections. It never returns cookies, full network entries, request
        and response bodies, or the page script list.

        Args:
            uuid: Submission UUID (must be a URL submission).
            section: ``"overview"``, ``"findings"``, ``"tls"`` or
                ``"network-summary"`` (redirects, hosts and IP addresses).

        Returns:
            UrlAnalysisBrowserSection. ``data`` holds the section as the report
            page shows it and can contain fields that the SDK does not model.

        Raises:
            NotFoundError: When the section name is not approved
                (``URL_BROWSER_SECTION_NOT_FOUND``), or when the current run has
                no data for the section (``URL_BROWSER_SECTION_UNAVAILABLE``).
            ReportUnavailableError: When the URL analysis report is not complete
                (HTTP 409).
        """
        response = await self._http.get(
            f"/submissions/{uuid}/url-analysis/browser/{quote(section, safe='')}"
        )
        return UrlAnalysisBrowserSection.model_validate(response.json())

    # =========================================================================
    # Verdict and run notes
    # =========================================================================

    async def get_verdict(self, uuid: str) -> Verdict:
        """
        Get the dynamic verdict of a Windows V2 report with its narrative and story.

        The web report shows the same data. The framework writes the narrative
        and story text. The text can change between releases: show it, do not
        parse it.

        Args:
            uuid: Submission UUID.

        Returns:
            Verdict. Every field is ``None`` for a legacy report, and for a
            stored verdict that does not belong to the committed analysis
            attempt. ``narrative`` and ``summary`` are ``None`` on reports
            older than schema 2.1.

        Raises:
            NotFoundError: When the submission does not exist, or is private
                and belongs to another workspace.
            ReportUnavailableError: When the dynamic report is not available
                (``DYNAMIC_REPORT_UNAVAILABLE``).
        """
        response = await self._http.get(f"/submissions/{uuid}/verdict")
        return Verdict.model_validate(response.json())

    async def get_run(self, uuid: str) -> RunNotes:
        """
        Get the facts that a Windows V2 analysis states about its run.

        ``java_output.text`` is the full stored Java console text of a JAR
        sample. The API does not mask secrets that the sample wrote.

        Args:
            uuid: Submission UUID.

        Returns:
            RunNotes. For a legacy report, ``java_output`` and
            ``analysis_cut_short`` are ``None`` and the lists are empty.

        Raises:
            NotFoundError: When the submission does not exist, or is private
                and belongs to another workspace.
            ReportUnavailableError: When the dynamic report is not available
                (``DYNAMIC_REPORT_UNAVAILABLE``).
        """
        response = await self._http.get(f"/submissions/{uuid}/run")
        return RunNotes.model_validate(response.json())

    # =========================================================================
    # AI Report
    # =========================================================================

    async def get_ai_report(self, uuid: str) -> AiReport | AiReportPending:
        """
        Get the AI analyst report of a submission.

        The report is advisory: the AI verdict never changes the submission
        ``score`` or ``level``. Requires the ``aiReport`` plan permission.

        Args:
            uuid: Submission UUID.

        Returns:
            AiReport when the server answers 200: ``status`` is ``completed``,
            ``stale``, ``failed``, or ``skipped_quota``. AiReportPending when
            the server answers 202: the report is ``waiting_for_analysis``,
            ``queued``, or ``in_progress``. Poll again later.

        Raises:
            PermissionDeniedError: When the plan has no ``aiReport`` permission.
            NotFoundError: When the submission has no AI report.
        """
        response = await self._http.get(f"/submissions/{uuid}/ai-report")
        if response.status_code == 202:
            return AiReportPending.model_validate(response.json())
        return AiReport.model_validate(response.json())

    async def regenerate_ai_report(self, uuid: str) -> AiReportRegenerateResult:
        """
        Queue a new AI analyst report for a submission.

        The new report replaces the current report when it completes. Only the
        user who submitted the submission, or an admin of its workspace, can
        queue a report. Requires the ``aiReport`` plan permission and a final
        analysis score (``AiReport.analysis_finalized``). A new report uses one
        unit of the daily AI report quota of the caller when it runs.

        Args:
            uuid: Submission UUID.

        Returns:
            AiReportRegenerateResult with ``status == "queued"`` (HTTP 202). A
            second request in the next 10 minutes returns the same result and
            does not queue a second report. Poll get_ai_report() for the new
            report.

        Raises:
            BadRequestError: When AI reports are disabled on the platform
                (``AI_REPORTS_DISABLED``).
            PermissionDeniedError: When the caller did not submit the submission
                and is not a workspace admin, when the submission belongs to
                another workspace, or when the plan has no ``aiReport``
                permission.
            NotFoundError: When the submission does not exist.
            ConflictError: When the analysis score is not final
                (``code == "AI_REPORT_NOT_FINALIZED"``) or an AI report is in
                progress (``code == "AI_REPORT_IN_PROGRESS"``).
            RateLimitError: When the caller used the daily AI report quota.
                ``retry_after`` gives the seconds until 00:00 UTC.
            InternalServerError: When the platform could not queue the report
                (``AI_REPORT_QUEUE_UNAVAILABLE``).
        """
        response = await self._http.post(f"/submissions/{uuid}/ai-report/regenerate")
        return AiReportRegenerateResult.model_validate(response.json())

    # =========================================================================
    # Network
    # =========================================================================

    async def get_network_summary(self, uuid: str) -> NetworkSummary:
        """
        Get network activity summary for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            Summary of network activity counts.
        """
        response = await self._http.get(f"/submissions/{uuid}/network/summary")
        return NetworkSummary.model_validate(response.json())

    async def get_dns_queries(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[DnsQuery]:
        """
        Get DNS queries captured during dynamic analysis.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            DNS queries with host, type, rcode, records, and timeshift_seconds.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(f"/submissions/{uuid}/network/dns", params, ListEnvelope[DnsQuery])

    async def iter_dns_queries(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[DnsQuery]:
        """Yield every DNS query row of the dynamic analysis. ``attribution`` is the filter of get_dns_queries().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/dns"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[DnsQuery]), params
        ):
            yield row

    async def get_http_requests(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[HttpRequest]:
        """
        Get HTTP requests observed during dynamic analysis.

        The rows have a slim shape (host/ip/port/country only). To read the
        method, URL, headers and bodies of one row, call
        get_http_request_packets() with the ``id`` of the row.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            HTTP requests in slimmed-down shape.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(
            f"/submissions/{uuid}/network/http", params, ListEnvelope[HttpRequest]
        )

    async def iter_http_requests(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[HttpRequest]:
        """Yield every HTTP request row of the dynamic analysis. ``attribution`` is the filter of get_http_requests().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/http"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[HttpRequest]), params
        ):
            yield row

    async def get_tcp_connections(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[Connection]:
        """
        Get TCP connections captured during dynamic analysis.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            TCP connections with destination, geolocation, and packet counts.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(
            f"/submissions/{uuid}/network/tcp", params, ListEnvelope[Connection]
        )

    async def iter_tcp_connections(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[Connection]:
        """Yield every TCP connection row of the dynamic analysis. ``attribution`` is the filter of get_tcp_connections().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/tcp"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[Connection]), params
        ):
            yield row

    async def get_udp_connections(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[Connection]:
        """
        Get UDP connections captured during dynamic analysis.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            UDP connections with destination, geolocation, and packet counts.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(
            f"/submissions/{uuid}/network/udp", params, ListEnvelope[Connection]
        )

    async def iter_udp_connections(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[Connection]:
        """Yield every UDP connection row of the dynamic analysis. ``attribution`` is the filter of get_udp_connections().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/udp"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[Connection]), params
        ):
            yield row

    async def get_network_threats(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[NetworkThreat]:
        """
        Get Suricata network threats detected during dynamic analysis.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            Network threats with Suricata signature, protocol, and TLS fingerprint.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(
            f"/submissions/{uuid}/network/threats", params, ListEnvelope[NetworkThreat]
        )

    async def iter_network_threats(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[NetworkThreat]:
        """Yield every network alert row of the dynamic analysis. ``attribution`` is the filter of get_network_threats().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/threats"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[NetworkThreat]), params
        ):
            yield row

    async def get_network_exfil_requests(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
    ) -> ListEnvelope[NetworkExfilRequest]:
        """
        Get chat bot and webhook requests read from the decrypted HTTPS capture.

        Each entry groups the requests of one API, bot or webhook, and kind.
        ``target`` holds the full bot token or webhook secret as sent.
        Old reports, legacy reports, and non-Windows reports return an empty
        list. Read ``exfil_request_count`` on get_network_summary() for the count.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return (1-1000).
            skip: Number of items to skip.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".

        Returns:
            Chat bot and webhook requests, in the order of the first request.
            ``total`` counts the rows that match the request without ``skip`` and
            ``page_size``. ``next`` is the link of the next page, or ``None`` on the
            last page.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=attribution)
        return await self._page(
            f"/submissions/{uuid}/network/exfil-requests", params, ListEnvelope[NetworkExfilRequest]
        )

    async def iter_network_exfil_requests(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[NetworkExfilRequest]:
        """Yield every chat bot and webhook request row of the dynamic analysis. ``attribution`` is the filter of get_network_exfil_requests().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=attribution)
        path = f"/submissions/{uuid}/network/exfil-requests"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[NetworkExfilRequest]), params
        ):
            yield row

    async def get_typed_credentials(
        self,
        uuid: str,
        *,
        page_size: int | None = None,
        skip: int | None = None,
    ) -> ListEnvelope[TypedCredential]:
        """
        Get the sends of the fake Human Simulation identity to another site.

        Each row is one send of the email or the password that Human Simulation typed into a
        login page or a login window. The values are not masked.

        Args:
            uuid: Submission UUID.
            page_size: Maximum number of items to return.
            skip: Number of items to skip.

        Returns:
            The rows in report order. ``total`` counts every row; it equals
            ``get_network_summary().typed_credential_count``. ``next`` is the link of the next
            page, or ``None`` on the last page.

        Raises:
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        params = network_list_params(page_size=page_size, skip=skip, attribution=None)
        return await self._page(
            f"/submissions/{uuid}/network/typed-credentials",
            params,
            ListEnvelope[TypedCredential],
        )

    async def iter_typed_credentials(
        self,
        uuid: str,
        *,
        page_size: int = 100,
    ) -> AsyncIterator[TypedCredential]:
        """Yield every row of get_typed_credentials().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_list_params(page_size=page_size, skip=None, attribution=None)
        path = f"/submissions/{uuid}/network/typed-credentials"
        async for row in aiterate(
            lambda query: self._page(path, query, ListEnvelope[TypedCredential]), params
        ):
            yield row

    async def get_http_request_packets(self, uuid: str, request_id: str) -> NetworkHttpPackets:
        """
        Get the stored request and response pairs of one HTTP request entry.

        The payloads are not masked: a token, a password or a key in the traffic is
        returned in full. ``NetworkPacketData.data`` holds the bytes, decoded from base64.

        Args:
            uuid: Submission UUID.
            request_id: ``id`` of a row of get_http_requests(). The form ``eve-<number>``
                reads a record of the network sensor summary of an older report.

        Returns:
            At most 200 pairs in stored order. ``truncated`` is ``True`` when the entry has
            more. An empty ``items`` list means that the sandbox stored no packet.

        Raises:
            NotFoundError: When the row does not belong to the submission
                (``NETWORK_ROW_NOT_FOUND``).
            BadRequestError: When ``request_id`` is malformed.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._page(
            f"/submissions/{uuid}/network/http/{quote(request_id, safe='')}/packets",
            None,
            NetworkHttpPackets,
        )

    async def get_tcp_connection_packets(self, uuid: str, connection_id: str) -> NetworkFlowPackets:
        """
        Get the stored packets of one TCP connection.

        The payloads are not masked. ``NetworkPacketData.data`` holds the bytes, decoded
        from base64.

        Args:
            uuid: Submission UUID.
            connection_id: ``id`` of a row of get_tcp_connections().

        Returns:
            At most 200 packets in stored order. ``truncated`` is ``True`` when the
            connection has more.

        Raises:
            NotFoundError: When the row is not a TCP row of the submission
                (``NETWORK_ROW_NOT_FOUND``).
            BadRequestError: When ``connection_id`` is malformed.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._page(
            f"/submissions/{uuid}/network/tcp/{quote(connection_id, safe='')}/packets",
            None,
            NetworkFlowPackets,
        )

    async def get_udp_connection_packets(self, uuid: str, connection_id: str) -> NetworkFlowPackets:
        """
        Get the stored packets of one UDP connection.

        The payloads are not masked. ``NetworkPacketData.data`` holds the bytes, decoded
        from base64.

        Args:
            uuid: Submission UUID.
            connection_id: ``id`` of a row of get_udp_connections().

        Returns:
            At most 200 packets in stored order. ``truncated`` is ``True`` when the
            connection has more.

        Raises:
            NotFoundError: When the row is not a UDP row of the submission
                (``NETWORK_ROW_NOT_FOUND``).
            BadRequestError: When ``connection_id`` is malformed.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._page(
            f"/submissions/{uuid}/network/udp/{quote(connection_id, safe='')}/packets",
            None,
            NetworkFlowPackets,
        )

    async def get_network_endpoints(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        sort: NetworkEndpointSort | None = None,
        group: Sequence[NetworkHostGroupFilter] | None = None,
        page: int | None = None,
        page_size: int | None = None,
    ) -> NetworkEndpoints:
        """
        Get the remote endpoints of the network map: the rows of each host joined.

        Each endpoint carries the Hosts fields of the report (``group``, ``grade``,
        ``reasons``, ``rank``, ...), and the response carries the Hosts counts in
        ``summary``.

        This is a heavy route. Each API token can send 30 heavy-route requests per minute.

        Args:
            uuid: Submission UUID.
            attribution: Row sources to return: "sample", "sample_child",
                "sensor_only", "windows_background", "host_app_background". When unset,
                the server returns every row except "windows_background" and
                "host_app_background".
            sort: ``"priority"`` (the server default since Threat.Zone v3.9.0) is the Hosts
                order of the report, by ``rank``. ``"default"`` keeps the order of before:
                sample endpoints first, then by alerts, flows and first time.
                ``"first_contact"`` and ``"last_contact"`` sort by contact time.
            group: Only endpoints of these Hosts groups: ``"sample"``, ``"shared"``,
                ``"background"``. ``page_size`` applies after this filter.
            page: Page number, from 1. The server default is 1.
            page_size: Maximum number of endpoints (1-500). The server default is 300.

        ``sort`` and ``group`` need Threat.Zone v3.9.0 or later; older servers reject them
        with ``BadRequestError``.

        Returns:
            The endpoints in the order of ``sort``. ``total`` is the count before ``page_size``.

        Raises:
            RateLimitError: When the token sent too many heavy-route requests.
            BadRequestError: When a parameter is not valid.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        params = network_endpoint_params(
            attribution=attribution, sort=sort, group=group, page=page, page_size=page_size
        )
        return await self._page(f"/submissions/{uuid}/network/endpoints", params, NetworkEndpoints)

    async def iter_network_endpoints(
        self,
        uuid: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        sort: NetworkEndpointSort | None = None,
        group: Sequence[NetworkHostGroupFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[NetworkEndpoint]:
        """Yield every network endpoint. The filters are those of get_network_endpoints().

        The SDK reads ``page_size`` rows for each request and follows ``next`` to the last
        page.
        """
        params = network_endpoint_params(
            attribution=attribution, sort=sort, group=group, page=None, page_size=page_size
        )
        path = f"/submissions/{uuid}/network/endpoints"
        async for row in aiterate(lambda query: self._page(path, query, NetworkEndpoints), params):
            yield row

    async def get_network_host_flows(
        self,
        uuid: str,
        host: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int | None = None,
        after: str | None = None,
    ) -> NetworkHostFlows:
        """
        Get one page of the flows and alerts of one network endpoint.

        This is a heavy route. Each API token can send 30 heavy-route requests per minute.
        The SDK percent-encodes ``host`` in the path.

        Args:
            uuid: Submission UUID.
            host: ``key`` of an endpoint of get_network_endpoints(). The match ignores case.
            attribution: Row sources. Send the value of the get_network_endpoints() call.
            page_size: Flows of the page (1-200), sent as ``pageSize``. The server default
                is 50.
            after: Cursor of the page to read: the ``after`` value of the ``next`` link of
                the previous page. Unset reads the first page.

        Returns:
            The flows in ``items``, the totals and the alert groups of the host. An unknown
            host returns an empty page. ``total`` is ``None``. ``next`` is the link of the
            next page, or ``None`` on the last page. iter_network_host_flows() follows it.

        Raises:
            RateLimitError: When the token sent too many heavy-route requests.
            BadRequestError: When ``host``, ``page_size``, ``after`` or ``attribution`` is
                not valid.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._host_flows_page(
            f"/submissions/{uuid}/network/endpoints/{quote(host, safe='')}/flows",
            host_flow_params(attribution=attribution, page_size=page_size, after=after),
        )

    async def iter_network_host_flows(
        self,
        uuid: str,
        host: str,
        *,
        attribution: Sequence[NetworkAttributionFilter] | None = None,
        page_size: int = 100,
    ) -> AsyncIterator[NetworkHostFlow]:
        """Yield every flow of one network endpoint. ``page_size`` is sent as ``pageSize``
        (1-200); the other arguments are those of get_network_host_flows().

        The SDK follows ``next`` to the last page.
        """
        params = host_flow_params(attribution=attribution, page_size=page_size, after=None)
        path = f"/submissions/{uuid}/network/endpoints/{quote(host, safe='')}/flows"

        async def fetch(query: Mapping[str, Any]) -> Rows[NetworkHostFlow]:
            page = await self._host_flows_page(path, query)
            return Rows(page.items, page.next)

        async for row in aiterate(fetch, params):
            yield row

    async def _host_flows_page(self, path: str, params: Mapping[str, Any]) -> NetworkHostFlows:
        response = await self._http.get(path, params=params)
        return NetworkHostFlows.model_validate(response.json())

    # =========================================================================
    # Downloads
    # =========================================================================

    async def download_sample(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the original sample file for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/sample")

    async def download_artifact(self, uuid: str, artifact_id: str) -> AsyncDownloadResponse:
        """
        Download an extracted artifact.

        Args:
            uuid: Submission UUID.
            artifact_id: Artifact ID from get_artifacts().

        Returns:
            AsyncDownloadResponse for streaming or saving the file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/artifact/{artifact_id}")

    async def download_url(self, url: str) -> AsyncUrlDownloadFile:
        """
        Fetch a file from a URL on the server and get it back in a ZIP.

        The server stores nothing and creates no submission. The body is an AES-256 ZIP
        with the password ``infected`` and one entry, the fetched file. The call counts
        only against the API request limit. The plan needs the ``urlDownload``
        permission.

        Args:
            url: The http or https URL of the file.

        Returns:
            AsyncUrlDownloadFile for streaming or saving the ZIP. ``file_name``,
            ``detected_type``, ``mime_type``, ``size_bytes``, ``sha256``, ``final_url``
            and ``tls_error`` describe the fetched file.

        Raises:
            UrlFetchError: When the server cannot fetch the URL. ``code`` tells the cause.
            FileTooLargeError: When the file is larger than the plan file size limit.
            PlanFeatureNotAllowedError: When the plan has no ``urlDownload`` permission
                (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``).
            RateLimitError: When the API request limit is reached.
        """
        response, stream_context = await self._open_post_stream(
            _URL_DOWNLOAD_PATH, {"url": url, "mode": "return"}, timeout=URL_DOWNLOAD_TIMEOUT
        )
        return AsyncUrlDownloadFile(response, stream_context=stream_context)

    async def _open_post_stream(
        self, path: str, payload: dict[str, Any], *, timeout: float | None = None
    ) -> tuple[httpx.Response, Any]:
        """Send a JSON ``POST`` and return the open streamed response.

        An error response is read and raised. The request is sent again only after a
        connection failure or a timeout before the server got it.
        """
        url = self._config.build_url(path)
        headers = self._config.get_headers()
        max_retries = self._config.max_retries

        for attempt in range(max_retries + 1):
            last_attempt = attempt == max_retries
            stream_context = self._http._client.stream(
                "POST",
                url,
                json=payload,
                headers=headers,
                timeout=_call_timeout(timeout, self._http._client.timeout),
            )
            try:
                response = await stream_context.__aenter__()
            except httpx.TimeoutException as e:
                if last_attempt or not _may_retry_timeout("POST", e):
                    raise _timeout_error("POST", e) from e
                await _transport._async_sleep(2**attempt)
                continue
            except httpx.ConnectError as e:
                if last_attempt:
                    raise _connect_error(e, self._config.base_url) from e
                await _transport._async_sleep(2**attempt)
                continue

            if not response.is_success:
                try:
                    await response.aread()
                    raise_for_status(response)
                finally:
                    await stream_context.__aexit__(None, None, None)
            return response, stream_context

        raise RuntimeError("Unexpected end of the download retry loop")

    async def download_pcap(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download network capture (PCAP) file for a submission.

        The plan needs the ``downloadReport`` permission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            PlanFeatureNotAllowedError: When the plan does not have the ``downloadReport``
                permission (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``).
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/pcap")

    async def download_archive(
        self, uuid: str, *, parts: Sequence[ArchivePart]
    ) -> AsyncDownloadResponse:
        """
        Download a ZIP archive with raw files of the dynamic analysis.

        Args:
            uuid: Submission UUID.
            parts: The raw files to put in the archive: ``raw-report`` (``report_v2.json``),
                ``raw-eve`` (``eve.json``) and ``raw-network`` (``network_data.json``).

        Returns:
            AsyncDownloadResponse of the ZIP archive.

        Raises:
            ValueError: When ``parts`` is empty.
            PlanFeatureNotAllowedError: When the plan does not have the ``downloadReport``
                permission (HTTP 403, ``PLAN_FEATURE_NOT_ALLOWED``).
            NotFoundError: When the run did not store a requested part (HTTP 404,
                ``NOT_FOUND``). ``field`` is ``parts`` and ``missing`` lists the parts.
        """
        params = archive_params(parts=parts)
        return await self._http.get_stream(f"/submissions/{uuid}/download/archive", params=params)

    async def download_https_pcap(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the HTTPS inspection capture (PCAP) of the dynamic analysis.

        The capture holds the decrypted HTTPS traffic of the relayed connections. The plan
        needs the ``downloadReport`` permission. Read
        ``get_network_summary().https_pcap_available`` first.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            PermissionDeniedError: When the plan does not have the ``downloadReport``
                permission.
            NotFoundError: When the latest analysis attempt has no HTTPS inspection capture.
            ReportUnavailableError: When the dynamic report is not yet available.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/pcap-https")

    async def download_behaviour(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the raw behaviour file (``behaviour.json``) of the dynamic analysis.

        The file is a JSON array of every behaviour event. The server streams the stored
        file without changes and without a size limit. Use it when ``get_behaviours()``
        raises ``BehaviourTooLargeError``. The plan needs the ``downloadReport``
        permission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            PermissionDeniedError: When the plan does not have the ``downloadReport``
                permission.
            NotFoundError: When the dynamic report has no behaviour file.
            ReportUnavailableError: When the dynamic report is not yet available.
            RateLimitError: When the API token is above the heavy-route limit. The
                server checks the access, the report state and the permission first.
                ``retry_after`` gives the seconds to wait.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/behaviour")

    async def download_syscalls(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the raw syscall log (``syscalls.txt``) of the dynamic analysis.

        The file holds one syscall per line. Line ``N`` of the file is
        ``BehaviourEvent.syscall_line_number`` ``N``. The server streams the stored file
        without changes. The plan needs the ``downloadReport`` permission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            PermissionDeniedError: When the plan does not have the ``downloadReport``
                permission.
            NotFoundError: When the dynamic report has no syscall log.
            ReportUnavailableError: When the dynamic report is not yet available.
            RateLimitError: When the API token is above the heavy-route limit. The
                server checks the access, the report state and the permission first.
                ``retry_after`` gives the seconds to wait.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/syscalls")

    async def download_yara_rule(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the generated YARA rule for a submission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            YaraRulePendingError: When the rule is still being generated (HTTP 202).
                Retry after ``retry_after`` seconds.
        """
        return await self._open_yara_rule(f"/submissions/{uuid}/download/yara-rule")

    async def download_artifact_yara_rule(
        self, uuid: str, artifact_id: str
    ) -> AsyncDownloadResponse:
        """
        Download the generated YARA rule for one artifact of a submission.

        The artifact is a dropped or downloaded file, an extracted file or a memory dump.
        The web UI shows the same rule in the "Generate YARA rule" window of the artifact.
        The first request starts the generation and raises ``YaraRulePendingError``. A
        later request returns the ``{uuid}_{artifact_id}.yar`` file. The rule text has
        the artifact filename in place of the ``%original_filename%`` marker. The route
        needs no plan permission.

        Args:
            uuid: Submission UUID.
            artifact_id: Artifact ID from get_artifacts().

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            YaraRulePendingError: When the rule is still being generated (HTTP 202).
                Retry after ``retry_after`` seconds.
            BadRequestError: When ``artifact_id`` is not a valid artifact ID
                (``INVALID_QUERY_PARAM``).
            NotFoundError: When the submission does not exist or is private and belongs
                to another workspace (``NOT_FOUND``), when the artifact does not belong to
                the submission (``ARTIFACT_NOT_FOUND``), or when an earlier generation
                failed (``NOT_FOUND``). The server does not start a new generation after a
                failure.
        """
        return await self._open_yara_rule(
            f"/submissions/{uuid}/artifacts/{quote(artifact_id, safe='')}/yara-rule"
        )

    async def _open_yara_rule(self, path: str) -> AsyncDownloadResponse:
        download = await self._http.get_stream(path)

        if download.status_code == 202:
            try:
                raw = await download.read()
                payload = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                payload = {}
            finally:
                await download.close()

            if not isinstance(payload, dict):
                payload = {}

            message = payload.get("message")
            if not isinstance(message, str) or not message.strip():
                message = "YARA rule generation is in progress. Please retry later."

            raise YaraRulePendingError(
                message,
                body=payload or None,
                retry_after=_parse_retry_after(payload.get("retryAfter")),
            )

        return download

    async def download_html_report(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the HTML analysis report for a submission.

        When analysts in your workspace pinned items or wrote a note on this
        submission, the report shows them in a "Pinned evidence" section.
        Other workspaces do not see them.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/html-report")

    async def download_stix_report(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the STIX 2.1 bundle (JSON) of a submission.

        The server builds the bundle on each request from the finalized
        analysis data. Use a long timeout for large submissions. Requires the
        ``stixReport`` plan permission.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the ``{uuid}_stix-2.1.json`` file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/stix-2.1-report")

    async def download_iocs(
        self,
        uuid: str,
        *,
        format: IocExportFormat,
        types: Sequence[IoCExportType] | None = None,
        artifacts: Sequence[str] | None = None,
        search: str | None = None,
    ) -> AsyncDownloadResponse:
        """
        Download the IoC rows of a submission as one file.

        The file holds the values in the ``ioc`` tier, of an exported type, without a
        label: the values that ``get_iocs()`` marks ``exported``. A file is one IoC with all
        its hashes. The file can hold values that ``get_iocs()`` does not list, such as the
        C2s of a configuration and the SHA-256 of the submitted file. Values are not
        masked: protect the file as sensitive data.

        Args:
            uuid: Submission UUID.
            format: ``"csv"`` (``type``, ``value``, ``defanged``, ``sources``, ``port``, then
                ``state``, ``grade``, ``first_seen_seconds``, ``process``, ``found_in``,
                ``file_name``, ``md5``, ``sha1``, ``sha512`` and ``reasons``), ``"text"``
                (one defanged value on each line), ``"stix"`` (STIX 2.1 bundle) or
                ``"misp"`` (MISP event JSON). ``"stix"`` and ``"misp"`` need the
                ``stixReport`` plan permission.
            types: Only IoCs of these types, for example ``["domain", "url"]``. A file is
                the type ``"file"``, with all its hashes.
            artifacts: Only IoCs of these artifacts (``Artifact.id``): the file of the
                artifact, or a value found in it.
            search: Only IoCs whose value holds this text. The match ignores case.

        The filters are the filters of the IoC table of the web UI. With filters, the file
        holds only the IoCs that match all of them. They need Threat.Zone v3.9.0 or later;
        older servers reject them with ``BadRequestError``.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            BadRequestError: When ``format`` or a filter is not valid
                (``INVALID_QUERY_PARAM``).
            PermissionDeniedError: When ``format`` is ``"stix"`` or ``"misp"``
                and the plan has no ``stixReport`` permission.
            NotFoundError: When the submission does not exist, or is private
                and belongs to another workspace.
        """
        params = ioc_export_params(format=format, types=types, artifacts=artifacts, search=search)
        return await self._http.get_stream(f"/submissions/{uuid}/download/iocs", params=params)

    async def get_pdf_report_status(self, uuid: str) -> PdfReportStatus:
        """
        Get the generation state of the PDF report.

        A call queues the PDF render when the analysis is finished and no PDF
        is cached. Requires the ``pdfReport`` plan permission.

        Args:
            uuid: Submission UUID.

        Returns:
            PdfReportStatus. ``status`` is ``analysis_in_progress``, ``queued``,
            ``generating``, ``ready``, or ``failed``.
        """
        response = await self._http.get(f"/submissions/{uuid}/download/pdf-report/status")
        return PdfReportStatus.model_validate(response.json())

    async def download_pdf_report(
        self,
        uuid: str,
        *,
        wait: bool = True,
        timeout: float = DEFAULT_WAIT_TIMEOUT,
        poll_interval: float | None = None,
    ) -> AsyncDownloadResponse:
        """
        Download the PDF report of a submission.

        The server renders the PDF in the background. When analysts in your
        workspace pinned items or wrote a note on this submission, the PDF
        shows them in a "Pinned evidence" section. Other workspaces do not see
        them. Requires the ``pdfReport`` plan permission.

        Args:
            uuid: Submission UUID.
            wait: When True (default), poll get_pdf_report_status() until the
                status is ``ready``, then download the file. The wait stops
                after ``timeout`` seconds. When False, request the file once.
            timeout: Maximum time to wait in seconds when ``wait`` is True.
                Defaults to 600.
            poll_interval: Time between status checks in seconds. Defaults to
                the server ``retry_after_seconds`` hint, or 5 seconds.

        Returns:
            AsyncDownloadResponse for streaming or saving the ``{uuid}_report.pdf`` file.

        Raises:
            PdfReportPendingError: When ``wait`` is False and the server
                answers 202, or when the PDF is not ready before ``timeout``.
            InternalServerError: When the status route reports ``failed``.
            ConflictError: When ``wait`` is False and the analysis or its score is
                not final (HTTP 409, ``CONFLICT``).
        """
        if not wait:
            return await self._open_pdf_report(uuid)

        deadline = time.monotonic() + timeout
        while True:
            status = await self.get_pdf_report_status(uuid)
            if status.status == "failed":
                raise InternalServerError(
                    status.message or "PDF report generation failed.",
                    status_code=500,
                    body=status.model_dump(mode="json", by_alias=True),
                )
            retry_after = status.retry_after_seconds
            if status.status == "ready":
                try:
                    return await self._open_pdf_report(uuid)
                except PdfReportPendingError as pending:
                    retry_after = pending.retry_after

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PdfReportPendingError(
                    f"PDF report was not ready within {timeout} seconds "
                    f"(last status: {status.status}).",
                    body=status.model_dump(mode="json", by_alias=True),
                    retry_after=retry_after,
                )
            if poll_interval is not None:
                delay = poll_interval
            elif retry_after is not None:
                delay = retry_after
            else:
                delay = DEFAULT_POLL_INTERVAL
            await asyncio.sleep(min(delay, remaining))

    async def _open_pdf_report(self, uuid: str) -> AsyncDownloadResponse:
        download = await self._http.get_stream(f"/submissions/{uuid}/download/pdf-report")
        if download.status_code != 202:
            return download

        try:
            payload = _pending_body(await download.read())
        finally:
            await download.close()

        message = payload.get("message")
        if not isinstance(message, str) or not message.strip():
            message = "PDF report generation is in progress. Please retry later."
        raise PdfReportPendingError(
            message,
            body=payload or None,
            retry_after=_parse_retry_after(payload.get("retryAfter")),
        )

    async def download_cdr_result(self, uuid: str) -> AsyncDownloadResponse:
        """
        Download the sanitized file from CDR analysis.

        Args:
            uuid: Submission UUID.

        Returns:
            AsyncDownloadResponse for streaming or saving the file.
        """
        return await self._http.get_stream(f"/submissions/{uuid}/download/cdr")

    async def get_screenshot(self, uuid: str) -> bytes:
        """
        Get URL analysis screenshot.

        Args:
            uuid: Submission UUID (must be a URL submission).

        Returns:
            Screenshot image as bytes. The whole file loads into memory: use
            stream_media_file() for a large file.
        """
        response = await self._http.get(f"/submissions/{uuid}/screenshot")
        return response.content

    async def list_media_files(
        self, uuid: str, *, source: MediaSource | None = None
    ) -> list[MediaFile]:
        """
        List available media files (screenshots, videos) for a submission.

        Args:
            uuid: Submission UUID.
            source: Report family to read from: "dynamic" or "url_analysis".
                Defaults server-side to "dynamic" when the submission has a
                dynamic report, otherwise "url_analysis".

        Returns:
            List of available media files. Each item carries a `kind` of
            "video", "screenshot", or None.

        Raises:
            ReportUnavailableError: When the submission has no report for the source
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE`` or
                ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
        """
        response = await self._http.get(f"/submissions/{uuid}/media", params={"source": source})
        return [MediaFile.model_validate(item) for item in envelope_page(response)["items"]]

    async def get_media_file(
        self, uuid: str, file_id: str, *, source: MediaSource | None = None
    ) -> bytes:
        """
        Get a specific media file.

        Args:
            uuid: Submission UUID.
            file_id: Media file ID from list_media_files().
            source: Report family to read from: "dynamic" or "url_analysis".
                Defaults server-side as described on list_media_files().

        Returns:
            Media file content as bytes. The whole file loads into memory: use
            stream_media_file() for a large video.

        Raises:
            ReportUnavailableError: When the submission has no report for the source
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE`` or
                ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
            NotFoundError: When the media file does not exist (HTTP 404,
                ``MEDIA_NOT_FOUND``).
        """
        response = await self._http.get(
            f"/submissions/{uuid}/media/{file_id}", params={"source": source}
        )
        return response.content

    async def stream_media_file(
        self, uuid: str, file_id: str, *, source: MediaSource | None = None
    ) -> AsyncDownloadResponse:
        """
        Stream a media file without loading it into memory.

        Args:
            uuid: Submission UUID.
            file_id: Media file ID from list_media_files().
            source: Report family to read from: "dynamic" or "url_analysis".
                Defaults server-side as described on list_media_files().

        Returns:
            AsyncDownloadResponse for streaming or saving the file.

        Raises:
            ReportUnavailableError: When the submission has no report for the source
                (HTTP 409, ``DYNAMIC_REPORT_UNAVAILABLE`` or
                ``URL_ANALYSIS_REPORT_UNAVAILABLE``).
            NotFoundError: When the media file does not exist (HTTP 404,
                ``MEDIA_NOT_FOUND``).
        """
        return await self._http.get_stream(
            f"/submissions/{uuid}/media/{file_id}", params={"source": source}
        )

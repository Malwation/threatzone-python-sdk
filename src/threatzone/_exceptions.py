"""Exception classes for the Threat.Zone Python SDK."""

from __future__ import annotations

import json
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import httpx

    from .types.errors import ErrorLimit
    from .types.retention import RetentionCategory, RetentionExpiryReason


class ThreatZoneError(Exception):
    """Base exception for all Threat.Zone Python SDK errors.

    Attributes:
        idempotency_key: The ``Idempotency-Key`` that the failed create request sent, or
            ``None`` for any other call. Pass it as ``idempotency_key=`` to send the same
            submission again: if the first request succeeded, the server returns its
            submission instead of creating a second one.
    """

    idempotency_key: str | None = None

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class APIError(ThreatZoneError):
    """Base exception for API errors with HTTP response details.

    Attributes:
        code: The machine-readable error code from the response envelope, for example
            ``WORKSPACE_INACTIVE`` or ``PLAN_API_ACCESS_DENIED``. ``None`` when the
            response has no JSON error envelope.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response = response
        self.body = body
        self.code: str | None = code if code is not None else _body_code(body)

    def __str__(self) -> str:
        return f"{self.message} (status_code={self.status_code})"


class AuthenticationError(APIError):
    """Raised when API key is invalid or missing (HTTP 401)."""


class PaymentRequiredError(APIError):
    """Raised when the workspace is not active (HTTP 402, ``WORKSPACE_INACTIVE``).

    Renew the plan or contact the workspace owner.
    """


class PermissionDeniedError(APIError):
    """Raised when access is denied (HTTP 403).

    ``code`` is ``FORBIDDEN`` when the workspace has no access to the module or the caller
    does not own the submission, ``PLAN_API_ACCESS_DENIED`` when the plan has no API access
    (a retry does not help), or ``LICENSE_INVALID``. A missing plan permission raises the
    subclass ``PlanFeatureNotAllowedError`` (``PLAN_FEATURE_NOT_ALLOWED``).
    """


class PlanFeatureNotAllowedError(PermissionDeniedError):
    """Raised when the plan does not include a requested feature (HTTP 403,
    ``PLAN_FEATURE_NOT_ALLOWED``).

    Attributes:
        feature: The feature that the plan lacks (``details.feature``), or ``None`` when the
            server does not send it.
        field: The request field that asked for the feature (``details.field``), for example
            ``private`` or ``metafields.timeout``. ``None`` when a plan permission of the route
            is missing.
    """

    @property
    def feature(self) -> str | None:
        value = _details(self.body).get("feature")
        return value if isinstance(value, str) else None

    @property
    def field(self) -> str | None:
        value = _details(self.body).get("field")
        return value if isinstance(value, str) else None


class QuotaGroupNotInPlanError(PermissionDeniedError):
    """Raised when the plan does not include the request group of the route (HTTP 403,
    ``QUOTA_GROUP_NOT_IN_PLAN``). The monthly limit of the group is ``0``. A retry does not
    help. Other groups of the plan can still work.

    Attributes:
        group: The request group (``details.group``), for example ``download``. ``None`` when
            the server does not send it.
    """

    @property
    def group(self) -> str | None:
        value = _details(self.body).get("group")
        return value if isinstance(value, str) else None


class NotFoundError(APIError):
    """Raised when the requested resource is not found (HTTP 404).

    Attributes:
        field: The request field that named the missing resource (``details.field``), for
            example ``parts`` on ``download_archive()``. ``None`` when the server does not send
            it.
        missing: The requested values that do not exist (``details.missing``), for example the
            archive parts that the run did not store. Empty when the server does not send it.
    """

    @property
    def field(self) -> str | None:
        value = _details(self.body).get("field")
        return value if isinstance(value, str) else None

    @property
    def missing(self) -> list[str]:
        value = _details(self.body).get("missing")
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, str)]


class BadRequestError(APIError):
    """Raised when the request is invalid (HTTP 400): ``INVALID_QUERY_PARAM`` for a query or
    path value, ``INVALID_REQUEST_BODY`` for a body value or an upload form part."""

    @property
    def field(self) -> str | None:
        """Path of the first field that failed validation (``details.field``), for example
        ``pageSize``. A nested field uses dots. ``None`` when the server does not send it."""
        value = _details(self.body).get("field")
        return value if isinstance(value, str) else None

    @property
    def allowed(self) -> list[str] | None:
        """The values that the failed field accepts (``details.allowed``). ``None`` when the
        server does not send a list of strings."""
        value = _details(self.body).get("allowed")
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return list(value)
        return None


class ArtifactNotAnalyzableError(BadRequestError):
    """Raised when the artifact cannot be analysed (HTTP 400, ``ARTIFACT_NOT_ANALYZABLE``).

    ``analyze_artifact()`` raises it for an artifact type that the sandbox does not
    run, for example a page source.

    Attributes:
        artifact_id: The artifact that the request named (``details.artifactId``).
        artifact_type: The type of the artifact (``details.type``).
    """

    @property
    def artifact_id(self) -> str | None:
        value = _details(self.body).get("artifactId")
        return value if isinstance(value, str) else None

    @property
    def artifact_type(self) -> str | None:
        value = _details(self.body).get("type")
        return value if isinstance(value, str) else None


class UrlFetchError(APIError):
    """Raised when the server cannot fetch the URL of a URL download.

    ``create_url_download_submission()`` and ``download_url()`` raise it. ``code`` tells
    the cause, and ``status_code`` follows it:

    - ``URL_TARGET_NOT_ALLOWED`` (400): the URL or a redirect hop points to a private or
      blocked target.
    - ``URL_HOST_UNRESOLVABLE`` (422): the host does not resolve.
    - ``URL_TOO_MANY_REDIRECTS`` (422): more than 10 redirects.
    - ``URL_DID_NOT_RETURN_A_FILE`` (422): the final status is not 2xx, the body is empty,
      or (submit mode) the URL returned an HTML page.
    - ``URL_FETCH_TIMEOUT`` (504): the fetch did not complete in 60 seconds.
    - ``URL_FETCH_FAILED`` (502): the connection, the TLS handshake, the proxy or the HTTP
      exchange failed.

    Attributes:
        details: The ``details`` object of the error envelope, for example
            ``{"host": ..., "reason": ..., "hop": 0}``. Empty when the server sends none.
    """

    @property
    def details(self) -> dict[str, Any]:
        return _details(self.body)


class FileTooLargeError(APIError):
    """Raised when the fetched file is larger than the plan file size limit (HTTP 413,
    ``FILE_TOO_LARGE``).

    Attributes:
        max_bytes: The limit in bytes (``details.maxBytes``).
    """

    @property
    def max_bytes(self) -> int | None:
        value = _detail_number(self.body, "maxBytes")
        return int(value) if value is not None else None


class RetentionExpiredError(APIError):
    """Raised when the requested data expired under the retention policy (HTTP 410,
    ``RETENTION_EXPIRED``).

    The data is gone. The SDK never retries it, and a later call gives the same error. The
    verdict and the overview of the submission stay available.

    Attributes:
        category: The retention category of the expired data (``details.category``), for
            example ``dynamic_details``. ``None`` when the server does not name it.
        expired_at: When the data expired (``details.expiredAt``). ``None`` when the server
            does not send a valid time.
        reason: Why the data expired (``details.reason``): ``age``, ``deleted``,
            ``legacy_cleaner`` or a new value. ``None`` when the server does not send it.
    """

    @property
    def category(self) -> RetentionCategory | None:
        return _detail_text(self.body, "category")

    @property
    def expired_at(self) -> datetime | None:
        return _detail_time(self.body, "expiredAt")

    @property
    def reason(self) -> RetentionExpiryReason | None:
        return _detail_text(self.body, "reason")


class RateLimitError(APIError):
    """Raised when rate limit is exceeded (HTTP 429).

    Attributes:
        code: The machine-readable error code from the response envelope:
            ``RATE_LIMIT_EXCEEDED`` for the heavy-route limit (older servers also send it
            for the monthly API request limit), ``QUOTA_EXCEEDED`` for the monthly limit of
            a request group (``QuotaExceededError``), ``RATE_LIMITED`` for the per-minute
            limit of a group (``MinuteRateLimitError``), ``SUBMISSION_LIMIT_EXCEEDED`` for the
            daily and concurrent submission limits, or ``AI_REPORT_QUOTA_EXCEEDED`` for the
            daily AI report quota. ``None`` when the server omits the code.
        retry_after: Seconds until the rate limit resets. The SDK reads the
            ``Retry-After`` header, and ``details.retryAfterSeconds`` when the header is
            absent or is not a number.
        limit: The limit that the request hit (``details.limit``), for example
            ``heavy_route``. Older servers send ``monthly_api`` for the monthly limit. The
            quota group errors (``QuotaExceededError``, ``MinuteRateLimitError``) send a
            number there, so ``limit`` is ``None`` for them: read ``limit_value``. ``None``
            when the server does not send a string.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 429,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        retry_after: float | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)
        self.retry_after = retry_after

    @property
    def limit(self) -> ErrorLimit | None:
        return _detail_limit(self.body)

    def __str__(self) -> str:
        base = super().__str__()
        if self.retry_after:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class MinuteRateLimitError(RateLimitError):
    """Raised when one API token sent too many requests of one group in one UTC minute
    (HTTP 429, ``RATE_LIMITED``).

    The SDK retries an idempotent request after ``retry_after`` seconds when the wait is
    short. Send a ``POST`` again after the wait.

    Attributes:
        group: The request group (``details.group``). ``None`` when the server does not
            send it.
        limit_value: The per-minute limit of the group (``details.limit``). ``None`` when
            the server does not send a number.
    """

    @property
    def group(self) -> str | None:
        return _detail_group(self.body)

    @property
    def limit_value(self) -> int | None:
        value = _detail_number(self.body, "limit")
        return int(value) if value is not None else None


class QuotaExceededError(RateLimitError):
    """Raised when the monthly limit of a request group is used up (HTTP 429,
    ``QUOTA_EXCEEDED``).

    The SDK never retries it. The limit resets at ``resets_at``. Other groups can still
    work. Call ``get_quota()`` to see them.

    Attributes:
        group: The request group (``details.group``). ``None`` when the server does not
            send it.
        limit_value: The monthly limit of the group (``details.limit``). ``None`` when the
            server does not send a number.
        resets_at: Start of the next UTC month (``details.resetsAt``). ``None`` when the
            server does not send a valid time.
    """

    @property
    def group(self) -> str | None:
        return _detail_group(self.body)

    @property
    def limit_value(self) -> int | None:
        value = _detail_number(self.body, "limit")
        return int(value) if value is not None else None

    @property
    def resets_at(self) -> datetime | None:
        value = _details(self.body).get("resetsAt")
        if not isinstance(value, str):
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None


class ReportUnavailableError(APIError):
    """Raised when a guarded report is not yet available (HTTP 409).

    Emitted by endpoints gated by `ReportStatusGuard` when the required report
    is missing, in progress, errored, or never produced. Maps the public API
    error codes `DYNAMIC_REPORT_UNAVAILABLE`, `STATIC_REPORT_UNAVAILABLE`,
    `CDR_REPORT_UNAVAILABLE`, and `URL_ANALYSIS_REPORT_UNAVAILABLE` into a
    typed exception so callers can branch on report state without parsing the
    error envelope.

    Attributes:
        code: The machine-readable error code from the response envelope.
        submission_uuid: The submission whose report could not be served.
        required_report: The report type the endpoint required (e.g. ``dynamic``).
        current_status: The current status of the required report, or ``None``
            when the report has not yet been scheduled.
        available_reports: Report types that ARE currently available for the
            submission (a hint for the caller to recover gracefully).
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 409,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = None,
        submission_uuid: str | None = None,
        required_report: str | None = None,
        current_status: str | None = None,
        available_reports: list[str] | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)
        self.submission_uuid = submission_uuid
        self.required_report = required_report
        self.current_status = current_status
        self.available_reports = available_reports or []

    def __str__(self) -> str:
        base = super().__str__()
        if self.required_report:
            return f"{base} (required_report={self.required_report}, current_status={self.current_status})"
        return base


class SubmissionInProgressError(ReportUnavailableError):
    """Raised when a submission with the same ``idempotency_key`` is still running.

    The server answers ``409 IDEMPOTENCY_IN_PROGRESS`` while the first request with the key
    runs. Send the submission again later with the same key: once the first request has
    finished, the server returns its submission if it succeeded, and runs the new request if
    it failed.
    """


class ConflictError(APIError):
    """Raised for a ``409`` that is not about a missing report.

    ``code`` tells the cause, for example ``CONFLICT`` (the tag is already on the
    submission), ``RESTART_IN_PROGRESS``, ``SESSION_NOT_RUNNING``,
    ``SESSION_EXTENSION_LIMIT_REACHED``, ``AI_REPORT_IN_PROGRESS`` or
    ``AI_REPORT_NOT_FINALIZED``. A report that is not available raises
    ``ReportUnavailableError``, and a running ``idempotency_key`` raises
    ``SubmissionInProgressError``.
    """


class RetentionHeldError(ConflictError):
    """Raised when a submission is under legal hold (HTTP 409, ``RETENTION_HELD``).

    ``delete_submission()`` raises it. The submission stays active. A retry does not help
    until an administrator releases the hold.
    """


class TagLimitReachedError(ConflictError):
    """Raised when a submission already has the most user tags (HTTP 409).

    The server answers ``409 TAG_LIMIT_REACHED`` when ``add_submission_tag()`` would add a
    fourth user tag. Remove a user tag with ``remove_submission_tag()`` and add the tag again.
    """


class UnprocessableEntityError(APIError):
    """Raised when the server cannot process a valid request (HTTP 422)."""


class IdempotencyKeyReusedError(UnprocessableEntityError):
    """Raised when an ``idempotency_key`` is sent again with a different request.

    The server answers ``422 IDEMPOTENCY_KEY_REUSED`` when the stored request of the key has
    other options or another file. Use a new key for a new submission. ``idempotency_key``
    holds the key that the call sent.
    """


class BehaviourIndexingError(ReportUnavailableError):
    """Base class of the errors for a behaviour index that is not ready.

    The routes that read the behaviour index raise ``BehaviourIndexBuildingError``
    (``503 BEHAVIOUR_INDEX_BUILDING``): ``get_behaviours()`` with an index parameter,
    ``get_behaviour_summary()``, ``get_behaviour_facets()`` and ``get_behaviour_matches()``.
    The SDK does not raise this class itself. Retry after ``retry_after`` seconds, or call
    ``get_behaviours()`` without the index parameters.

    Attributes:
        retry_after: Seconds to wait before a retry (``details.retryAfterSeconds``).
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = "BEHAVIOUR_INDEX_BUILDING",
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)
        self.retry_after = retry_after

    def __str__(self) -> str:
        base = super().__str__()
        if self.retry_after is not None:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class BehaviourTooLargeError(APIError):
    """Raised when behaviour data is too large for the route (HTTP 413).

    Maps the code ``BEHAVIOUR_TOO_LARGE``. The behaviour file is above the
    read limit of ``get_behaviours()``, or an index filter needs a scan above
    that limit. Narrow the filter, or call ``download_behaviour()``.

    Attributes:
        code: The machine-readable error code from the response envelope.
        size_bytes: The size of the file, or of the row scan, in bytes.
        max_bytes: The read limit of the route in bytes.
        download_route: The raw download route that the server names.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 413,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = "BEHAVIOUR_TOO_LARGE",
        size_bytes: int | None = None,
        max_bytes: int | None = None,
        download_route: str | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)
        self.size_bytes = size_bytes
        self.max_bytes = max_bytes
        self.download_route = download_route


class YaraRulePendingError(APIError):
    """Raised when YARA rule generation is still in progress (HTTP 202)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 202,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body)
        self.retry_after = retry_after

    def __str__(self) -> str:
        base = super().__str__()
        if self.retry_after is not None:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class PdfReportPendingError(APIError):
    """Raised when the PDF report is not ready (HTTP 202).

    ``download_pdf_report(wait=False)`` raises it when the server answers 202.
    ``download_pdf_report(wait=True)`` raises it when the report is not ready
    before the timeout.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 202,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body)
        self.retry_after = retry_after

    def __str__(self) -> str:
        base = super().__str__()
        if self.retry_after is not None:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class InternalServerError(APIError):
    """Raised when a server error occurs (HTTP 5xx)."""


class ServiceUnavailableError(InternalServerError):
    """Raised when the server is busy or a dependency is down (HTTP 503).

    Every ``503`` of the API has a ``Retry-After`` header and ``details.retryAfterSeconds``.
    The SDK retries idempotent requests on ``503`` when the wait is short. Retry other
    requests after ``retry_after`` seconds.

    Attributes:
        retry_after: Seconds to wait before a retry. The SDK reads the ``Retry-After``
            header, then ``details.retryAfterSeconds``.
        limit: The limit that the request hit (``details.limit``), for example
            ``url_download_concurrency``. ``None`` when the server does not send it.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)
        self.retry_after = retry_after

    @property
    def limit(self) -> ErrorLimit | None:
        return _detail_limit(self.body)

    def __str__(self) -> str:
        base = super().__str__()
        if self.retry_after is not None:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class BehaviourIndexBuildingError(BehaviourIndexingError, ServiceUnavailableError):
    """Raised when the behaviour index is being built (HTTP 503, ``BEHAVIOUR_INDEX_BUILDING``).

    The behaviour index routes ask the platform to build a missing index and answer from a
    direct read of the behaviour file. When that read cannot answer the request, they return
    this error. Retry after ``retry_after`` seconds. It is a ``BehaviourIndexingError``.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = "BEHAVIOUR_INDEX_BUILDING",
        retry_after: float | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            response=response,
            body=body,
            code=code,
            retry_after=retry_after,
        )

    def __str__(self) -> str:
        base = APIError.__str__(self)
        if self.retry_after is not None:
            return f"{base} (retry_after={self.retry_after}s)"
        return base


class RetentionUnresolvedError(ServiceUnavailableError):
    """Raised when the server cannot tell now if the data is available (HTTP 503,
    ``RETENTION_UNRESOLVED``).

    The data is not known to be expired. The SDK retries an idempotent request when the wait
    is short. Else, try again after ``retry_after`` seconds.

    Attributes:
        category: The retention category of the data (``details.category``). ``None`` when the
            server does not name it.
    """

    @property
    def category(self) -> RetentionCategory | None:
        return _detail_text(self.body, "category")


class StoragePressureError(ServiceUnavailableError):
    """Raised when the storage of the platform is almost full (HTTP 503, ``STORAGE_PRESSURE``).

    The routes that start an analysis can raise it. The server did not start the analysis. Try
    again after ``retry_after`` seconds, or contact the administrator of the platform.
    On-premise, the ten routes that start an analysis send it while an administrator turned on
    the intake pause and a disk is at the critical level.
    """


class StorageUnavailableError(ServiceUnavailableError):
    """Raised when the storage of the platform is temporarily unavailable (HTTP 503,
    ``STORAGE_UNAVAILABLE``).

    The sample store is busy, or the server cannot read stored report data. A create route that
    raises it made no submission. Try again after ``retry_after`` seconds.
    """


class QuotaUnavailableError(ServiceUnavailableError):
    """Raised when the server cannot check the submission quota (HTTP 503).

    Maps the code ``QUOTA_UNAVAILABLE``. The create routes and
    ``restart_url_analysis()`` raise it. The server did not create a submission. Retry
    after ``retry_after`` seconds.

    Attributes:
        code: The machine-readable error code from the response envelope.
        retry_after: Seconds to wait before a retry. The SDK reads the ``Retry-After``
            header, and ``details.retryAfterSeconds`` when the header is absent or is
            not a number.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = "QUOTA_UNAVAILABLE",
        retry_after: float | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            response=response,
            body=body,
            code=code,
            retry_after=retry_after,
        )


class BehaviourUnreadableError(InternalServerError):
    """Raised when the stored behaviour file is not a valid JSON array (HTTP 502).

    Maps the code ``BEHAVIOUR_UNREADABLE``.

    Attributes:
        code: The machine-readable error code from the response envelope.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 502,
        response: httpx.Response | None = None,
        body: dict[str, Any] | None = None,
        code: str | None = "BEHAVIOUR_UNREADABLE",
    ) -> None:
        super().__init__(message, status_code=status_code, response=response, body=body, code=code)


class TimeoutError(ThreatZoneError):
    """Raised when a request times out."""


class ConnectionError(ThreatZoneError):
    """Raised when a connection to the API fails."""


class AnalysisTimeoutError(ThreatZoneError):
    """Raised when wait_for_completion exceeds the specified timeout."""

    def __init__(self, message: str, *, uuid: str, elapsed: float) -> None:
        self.uuid = uuid
        self.elapsed = elapsed
        super().__init__(message)


def _body_code(body: dict[str, Any] | None) -> str | None:
    code = body.get("code") if body is not None else None
    return code if isinstance(code, str) else None


def _details(body: dict[str, Any] | None) -> dict[str, Any]:
    details = body.get("details") if body is not None else None
    return details if isinstance(details, dict) else {}


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _detail_number(body: dict[str, Any] | None, key: str) -> float | None:
    return _as_number(_details(body).get(key))


def _detail_group(body: dict[str, Any] | None) -> str | None:
    value = _details(body).get("group")
    return value if isinstance(value, str) else None


def _detail_text(body: dict[str, Any] | None, key: str) -> str | None:
    value = _details(body).get(key)
    return value if isinstance(value, str) else None


def _detail_time(body: dict[str, Any] | None, key: str) -> datetime | None:
    value = _detail_text(body, key)
    if value is None:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _detail_limit(body: dict[str, Any] | None) -> ErrorLimit | None:
    value = _details(body).get("limit")
    return value if isinstance(value, str) else None


def _header_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def retry_after_seconds(response: httpx.Response, body: dict[str, Any] | None) -> float | None:
    """Seconds to wait from the ``Retry-After`` header or ``details.retryAfterSeconds``, in
    that order."""
    for seconds in (
        _header_seconds(response.headers.get("retry-after")),
        _detail_number(body, "retryAfterSeconds"),
    ):
        if seconds is not None:
            return seconds
    return None


_URL_FETCH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "URL_TARGET_NOT_ALLOWED",
        "URL_HOST_UNRESOLVABLE",
        "URL_TOO_MANY_REDIRECTS",
        "URL_DID_NOT_RETURN_A_FILE",
        "URL_FETCH_TIMEOUT",
        "URL_FETCH_FAILED",
    }
)


def raise_for_status(response: httpx.Response) -> None:
    """Raise an appropriate exception based on HTTP status code."""
    if response.is_success:
        return

    body: dict[str, Any] | None = None
    message = response.reason_phrase or "Unknown error"
    try:
        parsed_body = response.json()
        if isinstance(parsed_body, dict):
            body = parsed_body
            parsed_message = parsed_body.get("message")
            if isinstance(parsed_message, str) and parsed_message.strip():
                message = parsed_message
    except (json.JSONDecodeError, ValueError):
        pass
    except Exception:
        # Streaming responses from httpx.Client.stream()/AsyncClient.stream() may
        # raise ResponseNotRead here if not yet consumed. Fall back to reason phrase.
        pass

    status_code = response.status_code
    body_code = _body_code(body)

    if body_code in _URL_FETCH_ERROR_CODES:
        raise UrlFetchError(message, status_code=status_code, response=response, body=body)
    elif status_code == 400 and body_code == "ARTIFACT_NOT_ANALYZABLE":
        raise ArtifactNotAnalyzableError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code == 400:
        raise BadRequestError(message, status_code=status_code, response=response, body=body)
    elif status_code == 401:
        raise AuthenticationError(message, status_code=status_code, response=response, body=body)
    elif status_code == 402:
        raise PaymentRequiredError(message, status_code=status_code, response=response, body=body)
    elif status_code == 403 and body_code == "QUOTA_GROUP_NOT_IN_PLAN":
        raise QuotaGroupNotInPlanError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code == 403 and body_code == "PLAN_FEATURE_NOT_ALLOWED":
        raise PlanFeatureNotAllowedError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code == 403:
        raise PermissionDeniedError(message, status_code=status_code, response=response, body=body)
    elif status_code == 404:
        raise NotFoundError(message, status_code=status_code, response=response, body=body)
    elif status_code == 409:
        code: str | None = None
        submission_uuid: str | None = None
        required_report: str | None = None
        current_status: str | None = None
        available_reports: list[str] = []
        if isinstance(body, dict):
            raw_code = body.get("code")
            if isinstance(raw_code, str):
                code = raw_code
            details = body.get("details")
            if isinstance(details, dict):
                raw_uuid = details.get("submissionUuid")
                if isinstance(raw_uuid, str):
                    submission_uuid = raw_uuid
                raw_required = details.get("requiredReport")
                if isinstance(raw_required, str):
                    required_report = raw_required
                raw_current = details.get("currentStatus")
                if isinstance(raw_current, str):
                    current_status = raw_current
                raw_available = details.get("availableReports")
                if isinstance(raw_available, list):
                    available_reports = [item for item in raw_available if isinstance(item, str)]
        if code == "RETENTION_HELD":
            raise RetentionHeldError(
                message, status_code=status_code, response=response, body=body, code=code
            )
        if code == "TAG_LIMIT_REACHED":
            raise TagLimitReachedError(
                message, status_code=status_code, response=response, body=body, code=code
            )
        if code == "IDEMPOTENCY_IN_PROGRESS":
            raise SubmissionInProgressError(
                message, status_code=status_code, response=response, body=body, code=code
            )
        if code is None or not code.endswith("_REPORT_UNAVAILABLE"):
            raise ConflictError(
                message, status_code=status_code, response=response, body=body, code=code
            )
        raise ReportUnavailableError(
            message,
            status_code=status_code,
            response=response,
            body=body,
            code=code,
            submission_uuid=submission_uuid,
            required_report=required_report,
            current_status=current_status,
            available_reports=available_reports,
        )
    elif status_code == 410 and body_code == "RETENTION_EXPIRED":
        raise RetentionExpiredError(message, status_code=status_code, response=response, body=body)
    elif status_code == 422 and body_code == "IDEMPOTENCY_KEY_REUSED":
        raise IdempotencyKeyReusedError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code == 422:
        raise UnprocessableEntityError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code == 413 and _body_code(body) == "BEHAVIOUR_TOO_LARGE":
        size_bytes = _detail_number(body, "sizeBytes")
        max_bytes = _detail_number(body, "maxBytes")
        download_route = _details(body).get("downloadRoute")
        raise BehaviourTooLargeError(
            message,
            status_code=status_code,
            response=response,
            body=body,
            size_bytes=int(size_bytes) if size_bytes is not None else None,
            max_bytes=int(max_bytes) if max_bytes is not None else None,
            download_route=download_route if isinstance(download_route, str) else None,
        )
    elif status_code == 413 and body_code == "FILE_TOO_LARGE":
        raise FileTooLargeError(message, status_code=status_code, response=response, body=body)
    elif status_code == 429:
        rate_limit_class: type[RateLimitError] = {
            "QUOTA_EXCEEDED": QuotaExceededError,
            "RATE_LIMITED": MinuteRateLimitError,
        }.get(body_code or "", RateLimitError)
        raise rate_limit_class(
            message,
            status_code=status_code,
            response=response,
            body=body,
            retry_after=retry_after_seconds(response, body),
            code=_body_code(body),
        )
    elif status_code == 503:
        unavailable_class: type[ServiceUnavailableError] = {
            "QUOTA_UNAVAILABLE": QuotaUnavailableError,
            "BEHAVIOUR_INDEX_BUILDING": BehaviourIndexBuildingError,
            "RETENTION_UNRESOLVED": RetentionUnresolvedError,
            "STORAGE_PRESSURE": StoragePressureError,
            "STORAGE_UNAVAILABLE": StorageUnavailableError,
        }.get(_body_code(body) or "", ServiceUnavailableError)
        raise unavailable_class(
            message,
            status_code=status_code,
            response=response,
            body=body,
            code=_body_code(body),
            retry_after=retry_after_seconds(response, body),
        )
    elif status_code == 502 and _body_code(body) == "BEHAVIOUR_UNREADABLE":
        raise BehaviourUnreadableError(
            message, status_code=status_code, response=response, body=body
        )
    elif status_code >= 500:
        raise InternalServerError(message, status_code=status_code, response=response, body=body)
    else:
        raise APIError(message, status_code=status_code, response=response, body=body)

"""Standardized API error envelope.

Mirrors the canonical error contract emitted by `ApiException` /
`ApiExceptionFilter` in the Threat.Zone Public API (`api.exception.ts` and
`error.response.ts`).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ApiErrorCode = (
    Literal[
        "INVALID_QUERY_PARAM",
        "UNAUTHORIZED",
        "LICENSE_INVALID",
        "PLAN_API_ACCESS_DENIED",
        "WORKSPACE_INACTIVE",
        "FORBIDDEN",
        "NOT_FOUND",
        "METHOD_NOT_ALLOWED",
        "CONFLICT",
        "IDEMPOTENCY_IN_PROGRESS",
        "ARTIFACT_NOT_FOUND",
        "NETWORK_ROW_NOT_FOUND",
        "MEDIA_NOT_FOUND",
        "SAMPLE_NOT_AVAILABLE",
        "DYNAMIC_REPORT_UNAVAILABLE",
        "STATIC_REPORT_UNAVAILABLE",
        "CDR_REPORT_UNAVAILABLE",
        "URL_ANALYSIS_REPORT_UNAVAILABLE",
        "URL_SCORE_EVIDENCE_NOT_FOUND",
        "URL_BROWSER_SECTION_NOT_FOUND",
        "URL_BROWSER_SECTION_UNAVAILABLE",
        "RATE_LIMIT_EXCEEDED",
        "SUBMISSION_LIMIT_EXCEEDED",
        "QUOTA_UNAVAILABLE",
        "INTERNAL_ERROR",
        "STORAGE_UNAVAILABLE",
        "BEHAVIOUR_TOO_LARGE",
        "BEHAVIOUR_UNREADABLE",
        "BEHAVIOUR_INDEX_BUILDING",
        "SESSION_SERVICE_UNAVAILABLE",
        "SESSION_NOT_FOUND",
        "SESSION_NOT_RUNNING",
        "AI_REPORT_NOT_FOUND",
        "AI_REPORTS_DISABLED",
        "AI_REPORT_NOT_FINALIZED",
        "AI_REPORT_IN_PROGRESS",
        "AI_REPORT_QUOTA_EXCEEDED",
        "AI_REPORT_QUEUE_UNAVAILABLE",
        "ARCHIVE_PASSWORD_INCORRECT",
        "ARCHIVE_EXTRACTION_FAILED",
        "ARTIFACT_NOT_ANALYZABLE",
        "URL_TARGET_NOT_ALLOWED",
        "URL_HOST_UNRESOLVABLE",
        "URL_TOO_MANY_REDIRECTS",
        "URL_DID_NOT_RETURN_A_FILE",
        "FILE_TOO_LARGE",
        "URL_FETCH_TIMEOUT",
        "URL_FETCH_FAILED",
        "URL_EGRESS_UNAVAILABLE",
        "URL_DOWNLOAD_CONCURRENCY_LIMIT_EXCEEDED",
        "INVALID_REQUEST_BODY",
        "INVALID_METAFIELD",
        "UNKNOWN_METAFIELD",
        "INVALID_ENVIRONMENT",
        "ENTRYPOINT_NOT_FOUND",
        "UNSUPPORTED_FILE_TYPE",
        "PLAN_FEATURE_NOT_ALLOWED",
        "RESTART_IN_PROGRESS",
        "DISPATCH_FAILED",
        "PAYLOAD_TOO_LARGE",
        "UNPROCESSABLE_ENTITY",
        "BAD_GATEWAY",
        "SERVICE_UNAVAILABLE",
        "GATEWAY_TIMEOUT",
        "IDEMPOTENCY_KEY_REUSED",
        "TAG_LIMIT_REACHED",
        "SESSION_EXTENSION_LIMIT_REACHED",
        "QUOTA_GROUP_NOT_IN_PLAN",
        "QUOTA_EXCEEDED",
        "RATE_LIMITED",
        "RETENTION_CONFLICT",
        "RETENTION_EXPIRED",
        "RETENTION_UNRESOLVED",
        "RETENTION_NOT_PRODUCED",
        "RETENTION_HANDLER_BLOCKED",
        "RETENTION_HELD",
        "STORAGE_PRESSURE",
    ]
    | str
)
"""The ``code`` values of the public API. Any other string is also accepted, so a code that
a newer server adds does not fail the parse."""

ErrorLimit = (
    Literal[
        "monthly_api",
        "heavy_route",
        "daily_submissions",
        "concurrent_submissions",
        "url_download_concurrency",
    ]
    | str
)
"""The limit that a ``429`` or ``503`` error names in ``details.limit``. Any other string is
also accepted."""


class ApiError(BaseModel):
    """Canonical error envelope returned by the public API."""

    model_config = ConfigDict(populate_by_name=True)

    status_code: int = Field(alias="statusCode")
    # The documented 500 body of the API has no error field.
    error: str | None = None
    message: str
    code: ApiErrorCode
    # Structured context. Free-form: shape depends on the error code.
    details: dict[str, Any] | None = None

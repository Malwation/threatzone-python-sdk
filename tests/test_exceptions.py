"""Tests for Threat.Zone Python SDK exceptions."""

from __future__ import annotations

from typing import get_args

import httpx
import pytest

from threatzone._exceptions import (
    AnalysisTimeoutError,
    APIError,
    ArtifactNotAnalyzableError,
    AuthenticationError,
    BadRequestError,
    BehaviourIndexingError,
    BehaviourTooLargeError,
    BehaviourUnreadableError,
    ConflictError,
    FileTooLargeError,
    IdempotencyKeyReusedError,
    InternalServerError,
    NotFoundError,
    PaymentRequiredError,
    PermissionDeniedError,
    PlanFeatureNotAllowedError,
    QuotaUnavailableError,
    RateLimitError,
    ReportUnavailableError,
    ServiceUnavailableError,
    SubmissionInProgressError,
    TagLimitReachedError,
    ThreatZoneError,
    UnprocessableEntityError,
    UrlFetchError,
    YaraRulePendingError,
    raise_for_status,
    retry_after_seconds,
)
from threatzone.types.errors import ApiErrorCode


class TestExceptionHierarchy:
    """Test exception inheritance."""

    def test_api_error_inherits_from_threatzone_error(self):
        error = APIError("Bad request", status_code=400)
        assert isinstance(error, ThreatZoneError)

    def test_authentication_error_inherits_from_api_error(self):
        error = AuthenticationError("Invalid API key", status_code=401)
        assert isinstance(error, APIError)
        assert isinstance(error, ThreatZoneError)

    def test_not_found_error_inherits_from_api_error(self):
        error = NotFoundError("Resource not found", status_code=404)
        assert isinstance(error, APIError)

    def test_permission_denied_error_inherits_from_api_error(self):
        error = PermissionDeniedError("Access denied", status_code=403)
        assert isinstance(error, APIError)

    def test_analysis_timeout_inherits_from_threatzone_error(self):
        error = AnalysisTimeoutError("Timeout", uuid="test-uuid", elapsed=30.0)
        assert isinstance(error, ThreatZoneError)
        assert not isinstance(error, APIError)

    def test_yara_pending_error_inherits_from_api_error(self):
        error = YaraRulePendingError("Pending", retry_after=5.0)
        assert isinstance(error, APIError)
        assert isinstance(error, ThreatZoneError)

    def test_report_unavailable_error_inherits_from_api_error(self):
        error = ReportUnavailableError("Not yet")
        assert isinstance(error, APIError)
        assert isinstance(error, ThreatZoneError)
        assert error.status_code == 409


class TestAPIError:
    """Test APIError properties."""

    def test_api_error_message(self):
        error = APIError("Server error", status_code=500)
        assert error.status_code == 500
        assert error.message == "Server error"
        assert "Server error" in str(error)

    def test_api_error_with_response(self):
        response = httpx.Response(400, content=b"Bad request")
        error = APIError("Invalid input", status_code=400, response=response)
        assert error.response is response

    def test_yara_pending_error_retry_after(self):
        error = YaraRulePendingError("Pending", retry_after=3.5)
        assert error.status_code == 202
        assert error.retry_after == 3.5
        assert "retry_after=3.5s" in str(error)


class TestRaiseForStatus:
    """Test raise_for_status function."""

    def test_200_ok_does_not_raise(self):
        response = httpx.Response(200, content=b"OK")
        raise_for_status(response)

    def test_201_created_does_not_raise(self):
        response = httpx.Response(201, content=b"Created")
        raise_for_status(response)

    def test_400_raises_bad_request_error(self):
        response = httpx.Response(400, json={"message": "Invalid parameters"})
        with pytest.raises(BadRequestError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 400

    def test_401_raises_authentication_error(self):
        response = httpx.Response(401, json={"message": "Invalid API key"})
        with pytest.raises(AuthenticationError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 401

    def test_402_raises_payment_required_error(self):
        response = httpx.Response(402, json={"message": "Subscription inactive"})
        with pytest.raises(PaymentRequiredError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 402

    def test_403_raises_permission_denied_error(self):
        response = httpx.Response(403, json={"message": "Access denied"})
        with pytest.raises(PermissionDeniedError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 403

    def test_404_raises_not_found_error(self):
        response = httpx.Response(404, json={"message": "Not found"})
        with pytest.raises(NotFoundError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 404

    def test_429_raises_rate_limit_error(self):
        response = httpx.Response(429, json={"message": "Rate limit exceeded"})
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 429

    def test_500_raises_internal_server_error(self):
        response = httpx.Response(500, json={"message": "Server error"})
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 500

    def test_500_body_without_error_field_keeps_the_body_message(self):
        body = {
            "statusCode": 500,
            "message": "An internal error occurred. Reference the requestId for support "
            "correlation.",
            "code": "INTERNAL_ERROR",
            "details": {"requestId": "req-1"},
        }
        response = httpx.Response(500, json=body)
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.message == body["message"]
        assert exc_info.value.body == body

    def test_500_body_without_message_falls_back_to_the_reason_phrase(self):
        response = httpx.Response(500, json={"statusCode": 500, "code": "INTERNAL_ERROR"})
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.message == "Internal Server Error"

    def test_502_raises_internal_server_error(self):
        response = httpx.Response(502, json={"message": "Bad gateway"})
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 502

    def test_503_raises_internal_server_error(self):
        response = httpx.Response(503, json={"message": "Service unavailable"})
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 503

    def test_unknown_4xx_raises_api_error(self):
        response = httpx.Response(418, json={"message": "I'm a teapot"})
        with pytest.raises(APIError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 418

    def test_error_extracts_message_from_json(self):
        response = httpx.Response(400, json={"message": "Custom error message"})
        with pytest.raises(BadRequestError) as exc_info:
            raise_for_status(response)
        assert "Custom error message" in str(exc_info.value)

    def test_error_handles_non_json_response(self):
        response = httpx.Response(500, content=b"Internal Server Error")
        with pytest.raises(InternalServerError):
            raise_for_status(response)

    def test_streaming_error_response_without_read_still_raises_api_error(self):
        response = httpx.Response(404, stream=httpx.ByteStream(b'{"message":"Not found"}'))
        with pytest.raises(NotFoundError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 404

    def test_error_handles_non_dict_json_response(self):
        response = httpx.Response(400, json=["unexpected", "shape"])
        with pytest.raises(BadRequestError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.status_code == 400


class TestReportUnavailableError:
    """Tests for the 409 ReportUnavailableError typed exception."""

    def test_constructor_with_all_attributes(self):
        error = ReportUnavailableError(
            "Dynamic report not available",
            code="DYNAMIC_REPORT_UNAVAILABLE",
            submission_uuid="11111111-2222-3333-4444-555555555555",
            required_report="dynamic",
            current_status="in_progress",
            available_reports=["static", "cdr"],
        )
        assert error.status_code == 409
        assert error.code == "DYNAMIC_REPORT_UNAVAILABLE"
        assert error.submission_uuid == "11111111-2222-3333-4444-555555555555"
        assert error.required_report == "dynamic"
        assert error.current_status == "in_progress"
        assert error.available_reports == ["static", "cdr"]

    def test_constructor_with_partial_attributes(self):
        error = ReportUnavailableError("Report pending")
        assert error.code is None
        assert error.submission_uuid is None
        assert error.required_report is None
        assert error.current_status is None
        assert error.available_reports == []

    def test_str_representation_includes_report_info(self):
        error = ReportUnavailableError(
            "Dynamic report not available",
            required_report="dynamic",
            current_status="error",
        )
        text = str(error)
        assert "Dynamic report not available" in text
        assert "required_report=dynamic" in text
        assert "current_status=error" in text

    def test_str_representation_without_required_report(self):
        error = ReportUnavailableError("Oops")
        text = str(error)
        assert "Oops" in text
        assert "required_report" not in text

    def test_raise_for_status_409_parses_dynamic_report(self):
        body = {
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
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.status_code == 409
        assert err.code == "DYNAMIC_REPORT_UNAVAILABLE"
        assert err.submission_uuid == "11111111-2222-3333-4444-555555555555"
        assert err.required_report == "dynamic"
        assert err.current_status == "in_progress"
        assert err.available_reports == ["static"]
        assert "Dynamic report is not available" in err.message

    def test_raise_for_status_409_parses_static_report(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "Static report is not available",
            "code": "STATIC_REPORT_UNAVAILABLE",
            "details": {
                "submissionUuid": "abc",
                "requiredReport": "static",
                "currentStatus": None,
                "availableReports": ["dynamic"],
            },
        }
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.code == "STATIC_REPORT_UNAVAILABLE"
        assert err.required_report == "static"
        assert err.current_status is None
        assert err.available_reports == ["dynamic"]

    def test_raise_for_status_409_parses_cdr_report(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "CDR report is not available",
            "code": "CDR_REPORT_UNAVAILABLE",
            "details": {
                "submissionUuid": "xyz",
                "requiredReport": "cdr",
                "currentStatus": "error",
                "availableReports": [],
            },
        }
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.code == "CDR_REPORT_UNAVAILABLE"
        assert err.required_report == "cdr"
        assert err.available_reports == []

    def test_raise_for_status_409_parses_url_analysis_report(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "URL analysis report is not available",
            "code": "URL_ANALYSIS_REPORT_UNAVAILABLE",
            "details": {
                "submissionUuid": "url-1",
                "requiredReport": "url_analysis",
                "currentStatus": "in_progress",
                "availableReports": ["dynamic"],
            },
        }
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.code == "URL_ANALYSIS_REPORT_UNAVAILABLE"
        assert err.required_report == "url_analysis"

    def test_raise_for_status_409_with_missing_details_graceful(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "Report not available",
            "code": "DYNAMIC_REPORT_UNAVAILABLE",
        }
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.code == "DYNAMIC_REPORT_UNAVAILABLE"
        assert err.submission_uuid is None
        assert err.required_report is None
        assert err.current_status is None
        assert err.available_reports == []

    def test_raise_for_status_409_with_malformed_details_ignores_bad_types(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "Report not available",
            "code": "DYNAMIC_REPORT_UNAVAILABLE",
            "details": {
                "submissionUuid": 123,  # wrong type
                "requiredReport": ["dynamic"],  # wrong type
                "currentStatus": None,
                "availableReports": "not-a-list",  # wrong type
            },
        }
        response = httpx.Response(409, json=body)
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert err.submission_uuid is None
        assert err.required_report is None
        assert err.available_reports == []

    def test_raise_for_status_409_without_a_code_is_a_conflict(self):
        response = httpx.Response(409, content=b"plain text")
        with pytest.raises(ConflictError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert type(err) is ConflictError
        assert err.status_code == 409
        assert err.code is None


class TestBehaviourErrors:
    """Typed errors of the behaviour routes and the heavy-route limit."""

    def test_409_behaviour_indexing_code_raises_conflict_error(self):
        body = {
            "statusCode": 409,
            "error": "Conflict",
            "message": "The behaviour index of this submission is not ready.",
            "code": "BEHAVIOUR_INDEXING",
            "details": {"retryAfterSeconds": 60},
        }
        with pytest.raises(ConflictError) as exc_info:
            raise_for_status(httpx.Response(409, json=body))
        assert type(exc_info.value) is ConflictError
        assert exc_info.value.code == "BEHAVIOUR_INDEXING"

    def test_409_other_code_keeps_report_unavailable_error(self):
        body = {"statusCode": 409, "message": "no", "code": "DYNAMIC_REPORT_UNAVAILABLE"}
        with pytest.raises(ReportUnavailableError) as exc_info:
            raise_for_status(httpx.Response(409, json=body))
        assert not isinstance(exc_info.value, BehaviourIndexingError)

    def test_413_behaviour_too_large_raises_typed_error(self):
        body = {
            "statusCode": 413,
            "error": "Payload Too Large",
            "message": "The behaviour file is 98566144 bytes.",
            "code": "BEHAVIOUR_TOO_LARGE",
            "details": {
                "sizeBytes": 98566144,
                "maxBytes": 67108864,
                "downloadRoute": "GET /public-api/submissions/abc/download/behaviour",
            },
        }
        with pytest.raises(BehaviourTooLargeError) as exc_info:
            raise_for_status(httpx.Response(413, json=body))
        err = exc_info.value
        assert err.status_code == 413
        assert err.code == "BEHAVIOUR_TOO_LARGE"
        assert err.size_bytes == 98566144
        assert err.max_bytes == 67108864
        assert err.download_route == "GET /public-api/submissions/abc/download/behaviour"

    def test_413_without_behaviour_code_raises_api_error(self):
        with pytest.raises(APIError) as exc_info:
            raise_for_status(httpx.Response(413, json={"message": "too large"}))
        assert not isinstance(exc_info.value, BehaviourTooLargeError)

    def test_502_behaviour_unreadable_raises_typed_error(self):
        body = {
            "statusCode": 502,
            "error": "Bad Gateway",
            "message": "The stored behaviour file is not a valid JSON array of events.",
            "code": "BEHAVIOUR_UNREADABLE",
        }
        with pytest.raises(BehaviourUnreadableError) as exc_info:
            raise_for_status(httpx.Response(502, json=body))
        err = exc_info.value
        assert isinstance(err, InternalServerError)
        assert err.code == "BEHAVIOUR_UNREADABLE"
        assert err.status_code == 502

    def test_429_reads_retry_after_from_the_header(self):
        response = httpx.Response(
            429,
            json={"statusCode": 429, "message": "Heavy route rate limit exceeded"},
            headers={"Retry-After": "17"},
        )
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.retry_after == 17.0

    def test_429_reads_retry_after_from_details_without_the_header(self):
        response = httpx.Response(
            429,
            json={
                "statusCode": 429,
                "message": "Heavy route rate limit exceeded",
                "details": {"retryAfterSeconds": 23},
            },
        )
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.retry_after == 23.0

    @pytest.mark.parametrize(
        "code", ["RATE_LIMIT_EXCEEDED", "SUBMISSION_LIMIT_EXCEEDED", "AI_REPORT_QUOTA_EXCEEDED"]
    )
    def test_429_carries_the_code(self, code: str):
        response = httpx.Response(
            429,
            json={
                "statusCode": 429,
                "message": "Too many",
                "code": code,
                "details": {"retryAfterSeconds": 60},
            },
            headers={"Retry-After": "60"},
        )
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.code == code
        assert exc_info.value.retry_after == 60.0

    def test_429_without_a_code_from_an_older_server(self):
        response = httpx.Response(429, json={"statusCode": 429, "message": "Too many"})
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.code is None
        assert exc_info.value.retry_after is None

    def test_429_with_an_http_date_header_reads_details(self):
        response = httpx.Response(
            429,
            json={"statusCode": 429, "message": "Too many", "details": {"retryAfterSeconds": 31}},
            headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"},
        )
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.retry_after == 31.0

    def test_429_with_an_http_date_header_and_no_body_field(self):
        response = httpx.Response(
            429,
            json={"statusCode": 429, "message": "Too many"},
            headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"},
        )
        with pytest.raises(RateLimitError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.retry_after is None

    def test_503_quota_unavailable_raises_typed_error(self):
        response = httpx.Response(
            503,
            json={
                "statusCode": 503,
                "error": "Service Unavailable",
                "message": "Submission quota cannot be checked right now. Retry shortly.",
                "code": "QUOTA_UNAVAILABLE",
                "details": {"retryAfterSeconds": 30},
            },
            headers={"Retry-After": "30"},
        )
        with pytest.raises(QuotaUnavailableError) as exc_info:
            raise_for_status(response)
        err = exc_info.value
        assert isinstance(err, InternalServerError)
        assert (err.status_code, err.code, err.retry_after) == (503, "QUOTA_UNAVAILABLE", 30.0)
        assert "retry_after=30.0s" in str(err)

    def test_503_with_another_code_stays_internal_server_error(self):
        response = httpx.Response(
            503,
            json={"statusCode": 503, "message": "down", "code": "STORAGE_UNAVAILABLE"},
        )
        with pytest.raises(InternalServerError) as exc_info:
            raise_for_status(response)
        assert not isinstance(exc_info.value, QuotaUnavailableError)


def _envelope(status_code: int, code: str, details: dict[str, object]) -> httpx.Response:
    return httpx.Response(
        status_code,
        json={
            "statusCode": status_code,
            "error": "Error",
            "message": f"{code} message",
            "code": code,
            "details": details,
        },
    )


class TestUrlDownloadErrors:
    @pytest.mark.parametrize(
        ("status_code", "code", "details"),
        [
            (400, "URL_TARGET_NOT_ALLOWED", {"host": "10.0.0.1", "reason": "private", "hop": 0}),
            (422, "URL_HOST_UNRESOLVABLE", {"host": "nx.example", "hop": 1}),
            (422, "URL_TOO_MANY_REDIRECTS", {"maxRedirects": 10, "lastUrl": "https://a.example"}),
            (
                422,
                "URL_DID_NOT_RETURN_A_FILE",
                {"status": 404, "contentType": "text/html", "finalUrl": "https://a.example"},
            ),
            (504, "URL_FETCH_TIMEOUT", {"timeoutSeconds": 60}),
            (502, "URL_FETCH_FAILED", {"reason": "tls_handshake", "hop": 0}),
        ],
    )
    def test_url_fetch_codes_raise_url_fetch_error(
        self, status_code: int, code: str, details: dict[str, object]
    ) -> None:
        with pytest.raises(UrlFetchError) as exc_info:
            raise_for_status(_envelope(status_code, code, details))
        error = exc_info.value
        assert error.status_code == status_code
        assert error.code == code
        assert error.details == details
        assert error.message == f"{code} message"
        assert not isinstance(error, (BadRequestError, InternalServerError))

    def test_url_fetch_error_without_details(self) -> None:
        response = httpx.Response(502, json={"message": "m", "code": "URL_FETCH_FAILED"})
        with pytest.raises(UrlFetchError) as exc_info:
            raise_for_status(response)
        assert exc_info.value.details == {}

    def test_file_too_large(self) -> None:
        with pytest.raises(FileTooLargeError) as exc_info:
            raise_for_status(_envelope(413, "FILE_TOO_LARGE", {"maxBytes": 104857600}))
        assert exc_info.value.max_bytes == 104857600
        assert exc_info.value.code == "FILE_TOO_LARGE"

    def test_other_413_is_a_plain_api_error(self) -> None:
        with pytest.raises(APIError) as exc_info:
            raise_for_status(_envelope(413, "PAYLOAD_TOO_LARGE", {}))
        assert type(exc_info.value) is APIError

    def test_artifact_not_analyzable(self) -> None:
        response = _envelope(
            400, "ARTIFACT_NOT_ANALYZABLE", {"artifactId": "66f0a1b2", "type": "page_source"}
        )
        with pytest.raises(ArtifactNotAnalyzableError) as exc_info:
            raise_for_status(response)
        error = exc_info.value
        assert isinstance(error, BadRequestError)
        assert error.artifact_id == "66f0a1b2"
        assert error.artifact_type == "page_source"

    def test_other_400_stays_a_bad_request_error(self) -> None:
        with pytest.raises(BadRequestError) as exc_info:
            raise_for_status(_envelope(400, "INVALID_QUERY_PARAM", {"field": "mode"}))
        assert type(exc_info.value) is BadRequestError
        assert exc_info.value.field == "mode"

    def test_new_errors_are_exported_from_the_package(self) -> None:
        import threatzone

        assert threatzone.UrlFetchError is UrlFetchError
        assert threatzone.FileTooLargeError is FileTooLargeError
        assert threatzone.ArtifactNotAnalyzableError is ArtifactNotAnalyzableError


EXPECTED_API_ERROR_CODES = frozenset(
    {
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
        "BAD_GATEWAY",
        "GATEWAY_TIMEOUT",
        "IDEMPOTENCY_KEY_REUSED",
        "TAG_LIMIT_REACHED",
        "SESSION_EXTENSION_LIMIT_REACHED",
        "QUOTA_GROUP_NOT_IN_PLAN",
        "QUOTA_EXCEEDED",
        "RATE_LIMITED",
        "UNPROCESSABLE_ENTITY",
        "SERVICE_UNAVAILABLE",
        "RETENTION_CONFLICT",
        "RETENTION_EXPIRED",
        "RETENTION_UNRESOLVED",
        "RETENTION_NOT_PRODUCED",
        "RETENTION_HANDLER_BLOCKED",
        "RETENTION_HELD",
        "STORAGE_PRESSURE",
    }
)


class TestNewErrorMapping:
    def test_422_idempotency_key_reused(self) -> None:
        with pytest.raises(IdempotencyKeyReusedError):
            raise_for_status(_envelope(422, "IDEMPOTENCY_KEY_REUSED", {}))

    def test_422_other_code_is_unprocessable(self) -> None:
        with pytest.raises(UnprocessableEntityError) as info:
            raise_for_status(_envelope(422, "UNSUPPORTED_FILE_TYPE", {}))
        assert not isinstance(info.value, IdempotencyKeyReusedError)

    def test_400_carries_field_and_allowed(self) -> None:
        response = _envelope(
            400, "INVALID_METAFIELD", {"field": "metafields.timeout", "allowed": ["60", "120"]}
        )
        with pytest.raises(BadRequestError) as info:
            raise_for_status(response)
        assert info.value.field == "metafields.timeout"
        assert info.value.allowed == ["60", "120"]

    def test_400_without_allowed_has_none(self) -> None:
        with pytest.raises(BadRequestError) as info:
            raise_for_status(_envelope(400, "INVALID_QUERY_PARAM", {"allowed": "x"}))
        assert info.value.allowed is None

    def test_retry_after_ignores_the_old_body_field(self) -> None:
        body = {"statusCode": 429, "message": "m", "code": "RATE_LIMIT_EXCEEDED", "retryAfter": 99}
        assert retry_after_seconds(httpx.Response(429, json=body), body) is None

    def test_429_reads_details(self) -> None:
        response = _envelope(
            429, "RATE_LIMIT_EXCEEDED", {"retryAfterSeconds": 30, "limit": "heavy_route"}
        )
        with pytest.raises(RateLimitError) as info:
            raise_for_status(response)
        assert (info.value.retry_after, info.value.limit) == (30.0, "heavy_route")

    def test_429_without_limit_has_none(self) -> None:
        with pytest.raises(RateLimitError) as info:
            raise_for_status(_envelope(429, "RATE_LIMIT_EXCEEDED", {}))
        assert info.value.limit is None

    def test_503_reads_details(self) -> None:
        response = _envelope(
            503,
            "STORAGE_UNAVAILABLE",
            {"retryAfterSeconds": 12, "limit": "url_download_concurrency"},
        )
        with pytest.raises(ServiceUnavailableError) as info:
            raise_for_status(response)
        assert (info.value.retry_after, info.value.limit) == (12.0, "url_download_concurrency")

    def test_403_plan_feature(self) -> None:
        with pytest.raises(PlanFeatureNotAllowedError) as info:
            raise_for_status(_envelope(403, "PLAN_FEATURE_NOT_ALLOWED", {"feature": "dynamic"}))
        assert isinstance(info.value, PermissionDeniedError)
        assert info.value.feature == "dynamic"

    def test_403_other_code_stays_permission_denied(self) -> None:
        with pytest.raises(PermissionDeniedError) as info:
            raise_for_status(_envelope(403, "FORBIDDEN", {}))
        assert type(info.value) is PermissionDeniedError

    @pytest.mark.parametrize(
        "code",
        [
            "DYNAMIC_REPORT_UNAVAILABLE",
            "URL_ANALYSIS_REPORT_UNAVAILABLE",
            "CDR_REPORT_UNAVAILABLE",
        ],
    )
    def test_409_report_unavailable(self, code: str) -> None:
        with pytest.raises(ReportUnavailableError):
            raise_for_status(_envelope(409, code, {}))

    def test_409_any_report_unavailable_suffix_maps(self) -> None:
        with pytest.raises(ReportUnavailableError):
            raise_for_status(_envelope(409, "FUTURE_REPORT_UNAVAILABLE", {}))

    def test_404_media_not_found(self) -> None:
        with pytest.raises(NotFoundError):
            raise_for_status(_envelope(404, "MEDIA_NOT_FOUND", {}))

    def test_api_error_codes_match_the_server_union(self) -> None:
        assert len(EXPECTED_API_ERROR_CODES) == 77
        assert set(get_args(get_args(ApiErrorCode)[0])) == EXPECTED_API_ERROR_CODES


def test_409_tag_limit_reached() -> None:
    with pytest.raises(TagLimitReachedError) as info:
        raise_for_status(_envelope(409, "TAG_LIMIT_REACHED", {}))
    assert isinstance(info.value, ConflictError)
    assert not isinstance(info.value, ReportUnavailableError)


@pytest.mark.parametrize(
    "code",
    [
        "CONFLICT",
        "RESTART_IN_PROGRESS",
        "SESSION_NOT_RUNNING",
        "SESSION_EXTENSION_LIMIT_REACHED",
        "AI_REPORT_IN_PROGRESS",
        "AI_REPORT_NOT_FINALIZED",
        "A_FUTURE_CONFLICT",
    ],
)
def test_409_that_is_not_a_report_code_is_a_conflict(code: str) -> None:
    with pytest.raises(ConflictError) as info:
        raise_for_status(_envelope(409, code, {}))
    assert type(info.value) is ConflictError
    assert (info.value.status_code, info.value.code) == (409, code)


def test_409_idempotency_in_progress_is_not_a_conflict() -> None:
    with pytest.raises(SubmissionInProgressError) as info:
        raise_for_status(_envelope(409, "IDEMPOTENCY_IN_PROGRESS", {}))
    assert not isinstance(info.value, ConflictError)


def test_report_unavailable_is_not_a_conflict() -> None:
    with pytest.raises(ReportUnavailableError) as info:
        raise_for_status(_envelope(409, "STATIC_REPORT_UNAVAILABLE", {}))
    assert not isinstance(info.value, ConflictError)


def test_conflict_error_is_exported_from_the_package() -> None:
    import threatzone

    assert threatzone.ConflictError is ConflictError
    assert "ConflictError" in threatzone.__all__


def test_403_plan_feature_reads_the_field() -> None:
    response = _envelope(
        403, "PLAN_FEATURE_NOT_ALLOWED", {"feature": "private", "field": "private"}
    )
    with pytest.raises(PlanFeatureNotAllowedError) as info:
        raise_for_status(response)
    assert (info.value.feature, info.value.field) == ("private", "private")


def test_403_plan_feature_without_a_field_has_none() -> None:
    with pytest.raises(PlanFeatureNotAllowedError) as info:
        raise_for_status(_envelope(403, "PLAN_FEATURE_NOT_ALLOWED", {"feature": "pdfReport"}))
    assert info.value.field is None


def test_404_reads_the_field_and_the_missing_values() -> None:
    response = _envelope(404, "NOT_FOUND", {"field": "parts", "missing": ["raw-eve", 3]})
    with pytest.raises(NotFoundError) as info:
        raise_for_status(response)
    assert (info.value.field, info.value.missing) == ("parts", ["raw-eve"])


def test_404_without_details_has_no_field_and_no_missing_values() -> None:
    with pytest.raises(NotFoundError) as info:
        raise_for_status(_envelope(404, "NOT_FOUND", {}))
    assert (info.value.field, info.value.missing) == (None, [])

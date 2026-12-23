"""Base HTTP client logic for the Threat.Zone Python SDK."""

from __future__ import annotations

import asyncio
import contextlib
import json
import ssl
import time
import uuid
import weakref
from collections.abc import Mapping
from datetime import datetime, timezone
from io import IOBase
from pathlib import Path
from typing import Any, BinaryIO

import httpx

from ._config import ClientConfig
from ._constants import DEFAULT_WAIT_TIMEOUT, MAX_RETRY_AFTER_SECONDS, WAIT_PADDING_SECONDS
from ._exceptions import (
    ConnectionError,
    ThreatZoneError,
    TimeoutError,
    raise_for_status,
    retry_after_seconds,
)
from ._streaming import AsyncDownloadResponse, DownloadResponse
from .types.submissions import Submission, requested_analysis_seconds

FileInput = BinaryIO | bytes | str | Path | IOBase

IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_RETRY_STATUSES = frozenset({429, 503})
_SAFE_TIMEOUTS = (httpx.ConnectTimeout, httpx.PoolTimeout)
_NEVER_RETRIED_CODE = "QUOTA_EXCEEDED"


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


async def _async_sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


def _default_wait_timeout(submission: Submission) -> float:
    requested = requested_analysis_seconds(submission)
    if requested is None:
        return DEFAULT_WAIT_TIMEOUT
    return requested + WAIT_PADDING_SECONDS


def _is_idempotent(method: str) -> bool:
    return method.upper() in _IDEMPOTENT_METHODS


def _timeout_error(method: str, exc: httpx.TimeoutException) -> TimeoutError:
    if _is_idempotent(method) or isinstance(exc, _SAFE_TIMEOUTS):
        return TimeoutError(f"Request timed out: {exc}")
    return TimeoutError(
        f"Request timed out: {exc}. The server can have received the request, "
        "so the SDK did not send it again. Check the result before you send it again."
    )


def _may_retry_timeout(method: str, exc: httpx.TimeoutException) -> bool:
    return _is_idempotent(method) or isinstance(exc, _SAFE_TIMEOUTS)


def _response_body(response: httpx.Response) -> dict[str, Any] | None:
    try:
        body = response.json()
    except (json.JSONDecodeError, ValueError, httpx.ResponseNotRead):
        return None
    return body if isinstance(body, dict) else None


def _status_retry_delay(method: str, response: httpx.Response, attempt: int) -> float | None:
    """Return the wait before a retry of a busy idempotent request, or ``None`` for no retry."""
    if response.status_code not in _RETRY_STATUSES or not _is_idempotent(method):
        return None
    body = _response_body(response)
    if body is not None and body.get("code") == _NEVER_RETRIED_CODE:
        return None
    delay = retry_after_seconds(response, body)
    if delay is None:
        return float(2**attempt)
    if delay < 0 or delay > MAX_RETRY_AFTER_SECONDS:
        return None
    return delay


def _submission_key(key: str | None) -> str:
    return key if key is not None else str(uuid.uuid4())


def _keyed_error(error: ThreatZoneError, key: str) -> ThreatZoneError:
    """The error of a create request, carrying the key it sent."""
    if isinstance(error, (TimeoutError, ConnectionError)):
        error = type(error)(
            f"{error.message} To send it again without creating a second submission, "
            f"pass idempotency_key={key!r}."
        )
    error.idempotency_key = key
    return error


def _normalize_metafields(
    metafields: Mapping[str, Any] | list[dict[str, Any]] | None,
) -> dict[str, Any] | None:
    """The metafields as the object map that the API reads, without ``None`` values.

    The input is a map, or a list of ``{"key": ..., "value": ...}`` objects. An empty string
    stays, because it can be a listed option of a metafield.
    """
    if metafields is None:
        return None
    if isinstance(metafields, Mapping):
        items = list(metafields.items())
    elif isinstance(metafields, list):
        items = []
        for item in metafields:
            if not isinstance(item, dict) or "key" not in item:
                raise TypeError("metafields list items must be dicts with at least a 'key' field")
            items.append((str(item["key"]), item.get("value")))
    else:
        raise TypeError("metafields must be a dict or a list of {'key', 'value'} objects")
    return {key: value for key, value in items if value is not None}


def _transport_error(error: httpx.TransportError) -> ConnectionError:
    """A transport failure that ``_request`` does not map, such as a dropped response."""
    return ConnectionError(f"The connection failed during the request: {error}.")


def _connect_error(error: httpx.ConnectError, base_url: str) -> ConnectionError:
    """A connection error, with the TLS options when the certificate check failed."""
    if "CERTIFICATE_VERIFY_FAILED" in str(error):
        return ConnectionError(
            f"TLS certificate verification failed for {base_url}. "
            "For an on-premise server with a private CA, pass a CA bundle path: "
            'verify_ssl="/path/to/ca-bundle.pem". '
            "To turn verification off, pass verify_ssl=False."
        )
    return ConnectionError(f"Failed to connect: {error}")


def _ssl_verify(verify_ssl: bool | str) -> bool | ssl.SSLContext:
    """The httpx ``verify`` value: a CA bundle file or directory becomes an SSL context."""
    if isinstance(verify_ssl, bool):
        return verify_ssl
    if Path(verify_ssl).is_dir():
        return ssl.create_default_context(capath=verify_ssl)
    return ssl.create_default_context(cafile=verify_ssl)


def _call_timeout(timeout: float | None, client_timeout: httpx.Timeout) -> httpx.Timeout:
    """The timeout of one call, or the client timeout when ``timeout`` is ``None``."""
    return httpx.Timeout(timeout) if timeout is not None else client_timeout


def _iso_time(value: datetime | None) -> str | None:
    """The UTC time in the JavaScript ``toISOString()`` form, for example
    ``2026-11-12T09:30:00.000Z``. Pass a timezone-aware datetime; a naive value is read as
    local time."""
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _scored_at_text(value: datetime | str | None) -> str | None:
    """The ``scoredAt`` query value: a text unchanged, a datetime in the ``_iso_time`` form."""
    return value if isinstance(value, str) else _iso_time(value)


class BaseClient:
    """Base class with shared HTTP logic for sync and async clients."""

    def __init__(self, config: ClientConfig) -> None:
        self._config = config
        self._opened_uploads: weakref.WeakSet[IOBase] = weakref.WeakSet()

    def _prepare_file_upload(
        self,
        file: FileInput,
        field_name: str = "file",
    ) -> tuple[str, tuple[str, BinaryIO | bytes | IOBase, str]]:
        """Prepare a file for multipart upload.

        For file paths, opens the file and passes the handle directly to enable
        streaming uploads without loading the entire file into memory.
        """
        content: BinaryIO | bytes | IOBase
        if isinstance(file, (str, Path)):
            path = Path(file)
            file_handle = path.open("rb")
            self._opened_uploads.add(file_handle)
            filename = path.name
            content = file_handle
        elif isinstance(file, bytes):
            content = file
            filename = "file"
        elif hasattr(file, "read"):
            filename = Path(file.name).name if hasattr(file, "name") else "file"
            content = file
        else:
            raise TypeError(f"Unsupported file type: {type(file)}")

        return field_name, (filename, content, "application/octet-stream")

    def _query_params(self, params: Mapping[str, Any] | None) -> dict[str, Any] | None:
        filtered = {k: v for k, v in (params or {}).items() if v is not None}
        return filtered or None

    def _cleanup_files(self, files: Mapping[str, Any] | None) -> None:
        """Close the file handles this client opened for one request's uploads.

        Only handles referenced by ``files`` are closed, so concurrent uploads on the
        same client never close each other's files. Caller-supplied file objects are
        left open.
        """
        for value in (files or {}).values():
            content = value[1] if isinstance(value, tuple) and len(value) > 1 else value
            if content in self._opened_uploads:
                self._opened_uploads.discard(content)
                with contextlib.suppress(Exception):
                    content.close()

    def _build_multipart_data(
        self,
        file: FileInput,
        **fields: Any,
    ) -> dict[str, Any]:
        """Build multipart form data with file and additional fields."""
        file_tuple = self._prepare_file_upload(file)

        files = {file_tuple[0]: file_tuple[1]}

        data: dict[str, Any] = {}
        for key, value in fields.items():
            if key == "metafields":
                value = _normalize_metafields(value)
            if value is None:
                continue
            if isinstance(value, bool):
                data[key] = str(value).lower()
            elif isinstance(value, (list, dict)):
                data[key] = json.dumps(value)
            else:
                data[key] = str(value)

        return {"files": files, "data": data}


class SyncHTTPClient(BaseClient):
    """Synchronous HTTP client wrapper."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        super().__init__(config)
        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                timeout=httpx.Timeout(config.timeout),
                follow_redirects=True,
                verify=_ssl_verify(config.verify_ssl),
            )
            self._owns_client = True

    def close(self) -> None:
        """Close the HTTP client.

        If the client was supplied by the caller via ``http_client=``, the SDK does not
        close it — the caller retains ownership and is responsible for cleanup.
        """
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> SyncHTTPClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
        data: Mapping[str, Any] | None = None,
        files: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Make an HTTP request with error handling and retries.

        Connection failures are retried for every method. A timeout is retried only for an
        idempotent method, or when the request was not sent (connect or pool timeout). A
        ``429`` or ``503`` response to an idempotent request is retried after its
        ``Retry-After`` wait when the wait is at most ``MAX_RETRY_AFTER_SECONDS``.
        """
        url = self._config.build_url(path)
        request_headers = {**self._config.get_headers(), **(headers or {})}
        query = self._query_params(params)
        max_retries = self._config.max_retries

        for attempt in range(max_retries + 1):
            last_attempt = attempt == max_retries
            try:
                response = self._client.request(
                    method,
                    url,
                    params=query,
                    json=json,
                    data=data,
                    files=files,
                    headers=request_headers,
                    timeout=_call_timeout(timeout, self._client.timeout),
                )
            except httpx.TimeoutException as e:
                if last_attempt or not _may_retry_timeout(method, e):
                    raise _timeout_error(method, e) from e
                _sleep(2**attempt)
                continue
            except httpx.ConnectError as e:
                if last_attempt:
                    raise _connect_error(e, self._config.base_url) from e
                _sleep(2**attempt)
                continue

            delay = None if last_attempt else _status_retry_delay(method, response, attempt)
            if delay is None:
                raise_for_status(response)
                return response
            response.close()
            _sleep(delay)

        raise RuntimeError("Unexpected end of the request retry loop")

    def get(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        """Make a GET request."""
        return self._request("GET", path, params=params)

    def post(
        self,
        path: str,
        *,
        json: Any | None = None,
        data: Mapping[str, Any] | None = None,
        files: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Make a POST request. ``timeout`` replaces the client timeout for this call."""
        try:
            return self._request(
                "POST", path, json=json, data=data, files=files, headers=headers, timeout=timeout
            )
        finally:
            self._cleanup_files(files)

    def post_keyed(
        self,
        path: str,
        *,
        idempotency_key: str | None,
        json: Any | None = None,
        multipart: Mapping[str, Any] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """POST a create request with its ``Idempotency-Key``; an error carries the key.

        ``multipart`` is the result of ``_build_multipart_data()``. A new UUID4 is the key
        when ``idempotency_key`` is ``None``.
        """
        key = _submission_key(idempotency_key)
        try:
            return self.post(
                path,
                json=json,
                **(multipart or {}),
                headers={IDEMPOTENCY_KEY_HEADER: key},
                timeout=timeout,
            )
        except ThreatZoneError as error:
            keyed = _keyed_error(error, key)
            if keyed is error:
                raise
            raise keyed from error
        except httpx.TransportError as error:
            raise _keyed_error(_transport_error(error), key) from error

    def put(self, path: str, *, json: Any | None = None) -> httpx.Response:
        """Make a PUT request."""
        return self._request("PUT", path, json=json)

    def patch(self, path: str, *, json: Any | None = None) -> httpx.Response:
        """Make a PATCH request. The transport does not retry it."""
        return self._request("PATCH", path, json=json)

    def delete(self, path: str) -> httpx.Response:
        """Make a DELETE request without a body."""
        return self._request("DELETE", path)

    def get_stream(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> DownloadResponse:
        """Make a GET request and return a streaming response.

        An error response is read before it is raised, so the error keeps its ``code``.
        Retries follow the rules of ``_request()`` for a ``GET``.
        """
        url = self._config.build_url(path)
        headers = self._config.get_headers()
        query = self._query_params(params)
        max_retries = self._config.max_retries

        for attempt in range(max_retries + 1):
            last_attempt = attempt == max_retries
            stream_context = self._client.stream("GET", url, params=query, headers=headers)
            try:
                response = stream_context.__enter__()
            except httpx.TimeoutException as e:
                if last_attempt:
                    raise TimeoutError(f"Request timed out: {e}") from e
                _sleep(2**attempt)
                continue
            except httpx.ConnectError as e:
                if last_attempt:
                    raise _connect_error(e, self._config.base_url) from e
                _sleep(2**attempt)
                continue

            if response.is_success:
                return DownloadResponse(response, stream_context=stream_context)
            try:
                response.read()
                delay = None if last_attempt else _status_retry_delay("GET", response, attempt)
                if delay is None:
                    raise_for_status(response)
                    return DownloadResponse(response, stream_context=stream_context)
            except BaseException:
                stream_context.__exit__(None, None, None)
                raise
            stream_context.__exit__(None, None, None)
            _sleep(delay)

        raise RuntimeError("Unexpected end of the download retry loop")


class AsyncHTTPClient(BaseClient):
    """Asynchronous HTTP client wrapper."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(config)
        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(config.timeout),
                follow_redirects=True,
                verify=_ssl_verify(config.verify_ssl),
            )
            self._owns_client = True

    async def close(self) -> None:
        """Close the HTTP client.

        If the client was supplied by the caller via ``http_client=``, the SDK does not
        close it — the caller retains ownership and is responsible for cleanup.
        """
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncHTTPClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
        data: Mapping[str, Any] | None = None,
        files: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Make an HTTP request with error handling and retries.

        Connection failures are retried for every method. A timeout is retried only for an
        idempotent method, or when the request was not sent (connect or pool timeout). A
        ``429`` or ``503`` response to an idempotent request is retried after its
        ``Retry-After`` wait when the wait is at most ``MAX_RETRY_AFTER_SECONDS``.
        """
        url = self._config.build_url(path)
        request_headers = {**self._config.get_headers(), **(headers or {})}
        query = self._query_params(params)
        max_retries = self._config.max_retries

        for attempt in range(max_retries + 1):
            last_attempt = attempt == max_retries
            try:
                response = await self._client.request(
                    method,
                    url,
                    params=query,
                    json=json,
                    data=data,
                    files=files,
                    headers=request_headers,
                    timeout=_call_timeout(timeout, self._client.timeout),
                )
            except httpx.TimeoutException as e:
                if last_attempt or not _may_retry_timeout(method, e):
                    raise _timeout_error(method, e) from e
                await _async_sleep(2**attempt)
                continue
            except httpx.ConnectError as e:
                if last_attempt:
                    raise _connect_error(e, self._config.base_url) from e
                await _async_sleep(2**attempt)
                continue

            delay = None if last_attempt else _status_retry_delay(method, response, attempt)
            if delay is None:
                raise_for_status(response)
                return response
            await response.aclose()
            await _async_sleep(delay)

        raise RuntimeError("Unexpected end of the request retry loop")

    async def get(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        """Make a GET request."""
        return await self._request("GET", path, params=params)

    async def post(
        self,
        path: str,
        *,
        json: Any | None = None,
        data: Mapping[str, Any] | None = None,
        files: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Make a POST request. ``timeout`` replaces the client timeout for this call."""
        try:
            return await self._request(
                "POST", path, json=json, data=data, files=files, headers=headers, timeout=timeout
            )
        finally:
            self._cleanup_files(files)

    async def post_keyed(
        self,
        path: str,
        *,
        idempotency_key: str | None,
        json: Any | None = None,
        multipart: Mapping[str, Any] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """POST a create request with its ``Idempotency-Key``; an error carries the key.

        ``multipart`` is the result of ``_build_multipart_data()``. A new UUID4 is the key
        when ``idempotency_key`` is ``None``.
        """
        key = _submission_key(idempotency_key)
        try:
            return await self.post(
                path,
                json=json,
                **(multipart or {}),
                headers={IDEMPOTENCY_KEY_HEADER: key},
                timeout=timeout,
            )
        except ThreatZoneError as error:
            keyed = _keyed_error(error, key)
            if keyed is error:
                raise
            raise keyed from error
        except httpx.TransportError as error:
            raise _keyed_error(_transport_error(error), key) from error

    async def put(self, path: str, *, json: Any | None = None) -> httpx.Response:
        """Make a PUT request."""
        return await self._request("PUT", path, json=json)

    async def patch(self, path: str, *, json: Any | None = None) -> httpx.Response:
        """Make a PATCH request. The transport does not retry it."""
        return await self._request("PATCH", path, json=json)

    async def delete(self, path: str) -> httpx.Response:
        """Make a DELETE request without a body."""
        return await self._request("DELETE", path)

    async def get_stream(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> AsyncDownloadResponse:
        """Make a GET request and return a streaming response.

        An error response is read before it is raised, so the error keeps its ``code``.
        Retries follow the rules of ``_request()`` for a ``GET``.
        """
        url = self._config.build_url(path)
        headers = self._config.get_headers()
        query = self._query_params(params)
        max_retries = self._config.max_retries

        for attempt in range(max_retries + 1):
            last_attempt = attempt == max_retries
            stream_context = self._client.stream("GET", url, params=query, headers=headers)
            try:
                response = await stream_context.__aenter__()
            except httpx.TimeoutException as e:
                if last_attempt:
                    raise TimeoutError(f"Request timed out: {e}") from e
                await _async_sleep(2**attempt)
                continue
            except httpx.ConnectError as e:
                if last_attempt:
                    raise _connect_error(e, self._config.base_url) from e
                await _async_sleep(2**attempt)
                continue

            if response.is_success:
                return AsyncDownloadResponse(response, stream_context=stream_context)
            try:
                await response.aread()
                delay = None if last_attempt else _status_retry_delay("GET", response, attempt)
                if delay is None:
                    raise_for_status(response)
                    return AsyncDownloadResponse(response, stream_context=stream_context)
            except BaseException:
                await stream_context.__aexit__(None, None, None)
                raise
            await stream_context.__aexit__(None, None, None)
            await _async_sleep(delay)

        raise RuntimeError("Unexpected end of the download retry loop")

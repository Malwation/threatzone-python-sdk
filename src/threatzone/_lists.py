"""Shared parsing of list responses."""

from __future__ import annotations

from typing import Any

import httpx

from ._exceptions import ThreatZoneError

_ENVELOPE_KEYS = frozenset({"items", "total", "page", "pageSize", "next"})


def envelope_page(response: httpx.Response) -> dict[str, Any]:
    """Return the list envelope ``{items, total, page, pageSize, next}`` of a response.

    Raises:
        ThreatZoneError: When the body is not a list envelope.
    """
    body = response.json()
    if isinstance(body, dict) and body.keys() >= _ENVELOPE_KEYS and isinstance(body["items"], list):
        return body
    raise ThreatZoneError(
        "Expected a list envelope {items, total, page, pageSize, next}, "
        f"got {type(body).__name__}"
    )

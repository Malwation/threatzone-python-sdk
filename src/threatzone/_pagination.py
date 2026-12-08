"""Follow the ``next`` link of the list envelope page by page."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Generic, Protocol, TypeVar
from urllib.parse import parse_qs, urlsplit

from ._exceptions import ThreatZoneError

RowT = TypeVar("RowT")
RowT_co = TypeVar("RowT_co", covariant=True)


class Page(Protocol[RowT_co]):
    """One page of a list: its rows and the link of the next page."""

    @property
    def items(self) -> Sequence[RowT_co]: ...

    @property
    def next(self) -> str | None: ...


@dataclass(frozen=True)
class Rows(Generic[RowT]):
    """The rows and the ``next`` link of a page whose rows are not in ``items``."""

    items: Sequence[RowT]
    next: str | None


PageFetcher = Callable[[Mapping[str, Any]], Page[RowT]]
AsyncPageFetcher = Callable[[Mapping[str, Any]], Awaitable[Page[RowT]]]


def next_params(next_link: str) -> dict[str, list[str]]:
    """Return the query parameters of a ``next`` link.

    The path of the link is ignored, so a server path prefix or a path alias never replaces
    the path of the SDK method.
    """
    return parse_qs(urlsplit(next_link).query, keep_blank_values=True)


def _follow(previous: str | None, current: str | None) -> Mapping[str, Any] | None:
    if current is None:
        return None
    if current == previous:
        raise ThreatZoneError(
            f"The server repeated the next page link {current!r}. Iteration stopped."
        )
    return next_params(current)


def iterate(fetch: PageFetcher[RowT], params: Mapping[str, Any]) -> Iterator[RowT]:
    """Yield every row of every page, from ``params`` to the page whose ``next`` is ``None``.

    Raises:
        ThreatZoneError: When the server sends the same ``next`` link twice in a row.
    """
    previous: str | None = None
    query: Mapping[str, Any] | None = params
    while query is not None:
        page = fetch(query)
        yield from page.items
        query = _follow(previous, page.next)
        previous = page.next


async def aiterate(fetch: AsyncPageFetcher[RowT], params: Mapping[str, Any]) -> AsyncIterator[RowT]:
    """Async form of ``iterate()``."""
    previous: str | None = None
    query: Mapping[str, Any] | None = params
    while query is not None:
        page = await fetch(query)
        for row in page.items:
            yield row
        query = _follow(previous, page.next)
        previous = page.next

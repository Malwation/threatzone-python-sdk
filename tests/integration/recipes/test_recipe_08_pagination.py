"""Recipe 08 — paginate through a large list.

Mirrors `docs/RECIPES.md#8-paginate-through-a-large-list`.
"""

from __future__ import annotations

import pytest

from threatzone import BadRequestError, ThreatZone
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import PaginatedSubmissions, SubmissionListItem


def _seed_n(fake_api: FakeThreatZoneAPI, sync_client: ThreatZone, n: int) -> None:
    for i in range(n):
        fake_api.register_sample(sha256=f"{i:064x}", advance_after_polls=1)
        sync_client.create_sandbox_submission(b"x")


def test_pagination_next_link(fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
    """``next`` links the following page and is ``None`` on the last page."""
    _seed_n(fake_api, sync_client, 5)

    response = sync_client.list_submissions(page=1, page_size=2)
    assert isinstance(response, PaginatedSubmissions)
    assert (response.total, response.page_size) == (5, 2)
    assert response.next is not None and "page=2" in response.next
    assert sync_client.list_submissions(page=3, page_size=2).next is None


def test_iterate_every_page(fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
    """Walking pages yields every seeded submission exactly once."""
    _seed_n(fake_api, sync_client, 7)

    seen: list[SubmissionListItem] = list(sync_client.iter_submissions(page_size=3))
    assert len(seen) == 7
    assert fake_api.requests_for("list_submissions") == 3
    assert len({item.uuid for item in seen}) == 7


def test_empty_list_when_no_submissions(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
) -> None:
    """A fresh fake returns an empty page."""
    del fake_api
    response = sync_client.list_submissions(page=1, page_size=10)
    assert response.items == []
    assert response.total == 0


def test_page_size_above_100_rejected(fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
    """``page_size`` must be between 1 and 100."""
    del fake_api
    with pytest.raises(BadRequestError):
        sync_client.list_submissions(page=1, page_size=500)

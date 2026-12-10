"""Flow — every list route returns the list envelope from the fake API."""

from __future__ import annotations

from threatzone import ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios
from threatzone.types import Connection, ListEnvelope, SubmissionListItem


def _submit(fake_api: FakeThreatZoneAPI, client: ThreatZone) -> str:
    scenarios.seed_malicious_pe(fake_api, sha256="b" * 64)
    created = client.create_sandbox_submission(b"PE")
    client.wait_for_completion(created.uuid, poll_interval=0.001, timeout=5)
    return created.uuid


def test_flat_lists_return_the_envelope(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
) -> None:
    uuid = _submit(fake_api, sync_client)
    first = sync_client.get_tcp_connections(uuid, page_size=2)
    assert isinstance(first, ListEnvelope)
    assert all(isinstance(row, Connection) for row in first.items)
    assert (len(first.items), first.total, first.page_size) == (2, 3, 2)
    assert first.next is not None and "skip=2" in first.next
    assert sync_client.get_environments()
    found = sync_client.search_by_sha256("b" * 64)
    assert all(isinstance(row, SubmissionListItem) for row in found.items)
    assert found.total == 1
    assert all("envelope" not in r.url.params for r in fake_api.request_log)


def test_paged_lists_carry_next(fake_api: FakeThreatZoneAPI, sync_client: ThreatZone) -> None:
    for i in range(3):
        fake_api.register_sample(sha256=f"{i:064x}", advance_after_polls=1)
        sync_client.create_sandbox_submission(b"x")
    page = sync_client.list_submissions(page_size=1)
    assert page.page_size == 1
    assert page.next is not None and "page=2" in page.next
    last = sync_client.list_submissions(page_size=50)
    assert last.next is None


def test_detail_routes_get_no_page_parameters(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
) -> None:
    uuid = _submit(fake_api, sync_client)
    sync_client.get_submission(uuid)
    detail = [r for r in fake_api.request_log if r.url.path.endswith(f"/submissions/{uuid}")]
    assert detail and all("pageSize" not in r.url.params for r in detail)

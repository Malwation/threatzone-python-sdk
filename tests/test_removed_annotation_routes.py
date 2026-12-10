"""The annotation methods, types and fake routes no longer exist."""

from __future__ import annotations

import pytest

import threatzone
import threatzone.types
from threatzone import AsyncThreatZone, NotFoundError, ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios

_REMOVED_METHODS = ("get_annotations", "pin_evidence", "unpin_evidence", "set_note")
_REMOVED_TYPES = ("Annotations", "AnnotationPin", "AnnotationNote", "AnnotationPinKind")


@pytest.mark.parametrize("name", _REMOVED_METHODS)
def test_annotation_methods_are_gone(name: str) -> None:
    assert not hasattr(ThreatZone, name)
    assert not hasattr(AsyncThreatZone, name)


@pytest.mark.parametrize("name", _REMOVED_TYPES)
def test_annotation_types_are_gone(name: str) -> None:
    assert not hasattr(threatzone, name)
    assert not hasattr(threatzone.types, name)


@pytest.mark.parametrize(
    ("method", "suffix"),
    [
        ("get", "annotations"),
        ("post", "annotations/pins"),
        ("put", "annotations/note"),
        ("delete", "annotations/pins/8f3a2c1e-5b6d-4e7f-9a0b-1c2d3e4f5a6b"),
    ],
)
def test_fake_has_no_annotation_route(
    fake_api: FakeThreatZoneAPI, sync_client: ThreatZone, method: str, suffix: str
) -> None:
    scenarios.seed_malicious_pe(fake_api)
    created = sync_client.create_sandbox_submission(b"PE")
    with pytest.raises(NotFoundError):
        getattr(sync_client._http, method)(f"/submissions/{created.uuid}/{suffix}")

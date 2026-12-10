"""Every response field that the API can send as ``null`` reads ``null`` without an error.

``NULLABLE_ROWS`` lists the fields that the API schema marks nullable while an earlier SDK
model rejected ``None`` (rule D-98). A scalar reads ``None``; a collection reads empty.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel

from tests.conftest import required_minimum
from threatzone.types import (
    ArtifactHashes,
    EmlAnalysisAttachment,
    EmlAnalysisHeaders,
    EmlAnalysisQrResult,
    FileInfo,
    Hashes,
    HttpRequest,
    KillchainDumpFile,
    NetworkThreat,
    ProcessNetworkItem,
    ProcessRef,
    SignatureCheckResult,
    StringItem,
    UrlAnalysisIntelDetection,
    UrlAnalysisThreatDetailItem,
    UrlAnalysisThreatOverviewItem,
)

NULLABLE_ROWS: list[tuple[type[BaseModel], str, Any]] = [
    (HttpRequest, "id", None),
    (NetworkThreat, "severity", None),
    (ProcessNetworkItem, "protocol", None),
    (Hashes, "md5", None),
    (Hashes, "sha1", None),
    (Hashes, "sha256", None),
    (EmlAnalysisHeaders, "messageId", None),
    (EmlAnalysisHeaders, "subject", None),
    (EmlAnalysisHeaders, "date", None),
    (EmlAnalysisHeaders, "fromEmail", None),
    (EmlAnalysisAttachment, "filename", None),
    (EmlAnalysisAttachment, "extension", None),
    (EmlAnalysisAttachment, "mimeType", None),
    (EmlAnalysisAttachment, "hash", {}),
    (EmlAnalysisQrResult, "data", None),
    (EmlAnalysisQrResult, "filename", None),
    (StringItem, "fromSource", None),
    (FileInfo, "name", None),
    (FileInfo, "mimeType", None),
    (ArtifactHashes, "md5", None),
    (ArtifactHashes, "sha1", None),
    (ArtifactHashes, "sha256", None),
    (KillchainDumpFile, "fileName", None),
    (SignatureCheckResult, "artifactId", None),
    (UrlAnalysisThreatOverviewItem, "source", None),
    (UrlAnalysisThreatDetailItem, "source", None),
    (UrlAnalysisIntelDetection, "source", None),
    (ProcessRef, "image", None),
]


def _field_name(model: type[BaseModel], alias: str) -> str:
    return next(
        name for name, field in model.model_fields.items() if (field.alias or name) == alias
    )


@pytest.mark.parametrize(
    ("model", "alias", "expected"),
    NULLABLE_ROWS,
    ids=[f"{model.__name__}.{alias}" for model, alias, _ in NULLABLE_ROWS],
)
def test_nullable_fields_accept_explicit_null(
    model: type[BaseModel], alias: str, expected: Any
) -> None:
    parsed = model.model_validate({**required_minimum(model), alias: None})

    assert getattr(parsed, _field_name(model, alias)) == expected


def test_required_minimum_builds_a_valid_payload_for_every_row_model() -> None:
    for model in {model for model, _, _ in NULLABLE_ROWS}:
        model.model_validate(required_minimum(model))


def test_required_minimum_keys_are_the_wire_aliases() -> None:
    assert set(required_minimum(EmlAnalysisHeaders)) >= {"toEmails", "ccEmails", "bccEmails"}

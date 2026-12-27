"""Response builders for the in-process fake Threat.Zone API.

Each builder constructs a Pydantic model instance from a ``SubmissionState``
via ``model_validate`` with camelCase alias dicts, and returns it.
``fake_api.py`` then serialises the instance via
``model_dump(mode='json', by_alias=True)`` so the wire contract automatically
tracks the SDK types.

Rationale: using ``model_validate`` with alias dicts sidesteps the missing
pydantic mypy plugin — strict mypy only sees ``Dict[str, Any]`` → ``Model``,
and pydantic enforces the contract at runtime.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

from threatzone.types import (
    LEVEL_PRIORITY,
    AiReport,
    AiReportPending,
    AiReportRegenerateResult,
    ApiVersion,
    Artifact,
    ArtifactJob,
    ArtifactsResponse,
    BehaviourFacets,
    BehaviourMatches,
    BehavioursResponse,
    BehaviourSummary,
    CdrResponse,
    CompactIndicatorsResponse,
    Connection,
    DevicePresetOption,
    DnsQuery,
    DynamicSession,
    EmlAnalysis,
    EnvironmentOption,
    ExtractedConfigsResponse,
    HttpRequest,
    IndicatorsResponse,
    IoCsResponse,
    Killchain,
    MediaFile,
    Message,
    MetafieldOption,
    Metafields,
    MitreResponse,
    NetworkConfigListResponse,
    NetworkEndpoints,
    NetworkExfilRequest,
    NetworkFlowPackets,
    NetworkHostFlows,
    NetworkHttpPackets,
    NetworkSummary,
    NetworkThreat,
    PaginatedSubmissions,
    PdfReportStatus,
    ProcessesResponse,
    ProcessTreeResponse,
    Quota,
    RunNotes,
    SessionState,
    SignatureCheckResponse,
    SimilarUrlAnalysis,
    StaticScanResponse,
    StringFacts,
    StringsPage,
    Submission,
    SubmissionCreated,
    SubmissionListItem,
    SubmissionMetrics,
    SyscallSearchResult,
    SyscallsResponse,
    TypedCredential,
    UrlAnalysisBrowserSection,
    UrlAnalysisIndicatorEvidence,
    UrlAnalysisIndicators,
    UrlAnalysisResponse,
    UrlAnalysisSession,
    UrlAnalysisSessionStop,
    UrlDownloadSubmission,
    UserInfo,
    Verdict,
    YaraRulesResponse,
)
from threatzone.types.indicators import OverviewSummary
from threatzone.types.network import ThreatAppProto, ThreatSeverity

from .state import IndicatorSeed, NetworkThreatSeed, SubmissionState


def all_rows(items: list[Any], *, total: int | None = None) -> dict[str, Any]:
    """The envelope fields of a route that returns every row on one page."""
    return {
        "items": items,
        "total": len(items) if total is None else total,
        "page": 1,
        "pageSize": len(items),
        "next": None,
    }


def page_rows(
    items: list[Any], *, page: int | None, page_size: int | None, default_size: int
) -> dict[str, Any]:
    """Cut one page of ``items``. The fake API sets ``next`` from the request URL."""
    number = page if page is not None else 1
    size = page_size if page_size is not None else default_size
    start = (number - 1) * size
    return {
        "items": items[start : start + size],
        "total": len(items),
        "page": number,
        "pageSize": size,
        "next": None,
    }


def _hashes_for(state: SubmissionState) -> dict[str, str]:
    return {
        "md5": "0" * 32,
        "sha1": "0" * 40,
        "sha256": state.sha256,
    }


def _file_info_for(state: SubmissionState) -> dict[str, Any]:
    extension = state.filename.rsplit(".", 1)[-1] if "." in state.filename else "bin"
    return {
        "name": state.filename,
        "sizeBytes": 1024,
        "mimeType": "application/octet-stream",
        "isMimetypeChecked": True,
        "declaredExtension": extension,
        "realExtension": extension,
        "isMimetypeMismatched": False,
        "entrypoint": None,
        "source": {"type": "upload", "url": None},
    }


_FAKE_REPORT_DURATION_SECONDS = 42.7
_TAGS: list[dict[str, Any]] = [
    {"type": "family", "value": "test", "origins": ["config_extractor"], "author": "system"}
]


def build_tags(state: SubmissionState) -> list[dict[str, Any]]:
    """Engine tags first, then the user tags of the submission."""
    user_tags: list[dict[str, Any]] = [
        {"type": "user", "value": value, "origins": [], "author": "user"}
        for value in state.user_tags
    ]
    return [dict(tag) for tag in _TAGS] + user_tags


def build_tag_list(state: SubmissionState) -> dict[str, Any]:
    """The tag list envelope of a submission."""
    tags = build_tags(state)
    return {"items": tags, "total": len(tags), "page": 1, "pageSize": len(tags), "next": None}


def _report_statuses(state: SubmissionState) -> list[dict[str, Any]]:
    statuses: list[dict[str, Any]] = []
    for report_type in state.report_types():
        raw_status = state.report_status_for(report_type)
        completed = raw_status == "completed"
        level: str | None = state.level if completed else None
        row: dict[str, Any] = {
            "type": report_type,
            "status": raw_status,
            "level": level,
            "score": None,
            "durationSeconds": _FAKE_REPORT_DURATION_SECONDS if completed else None,
            "format": None,
        }
        if report_type == "dynamic":
            row["operatingSystem"] = None
            row["region"] = None
        statuses.append(row)
    return statuses


def _indicator_level_counts(indicators: list[IndicatorSeed]) -> dict[str, int]:
    counts: dict[str, int] = {"malicious": 0, "suspicious": 0, "benign": 0}
    for ind in indicators:
        counts[ind.level] += 1
    return counts


def _indicator_rollup(state: SubmissionState) -> dict[str, Any]:
    return {
        "levels": _indicator_level_counts(state.indicators),
        "artifactCount": len(state.artifact_ids),
    }


def _submission_overview(state: SubmissionState) -> dict[str, Any]:
    status = state.current_status()
    report_types = state.report_types()
    total = max(len(report_types), 1)
    finished = total if status == "completed" else 0
    return {
        "status": status,
        "jobs": {
            "total": total,
            "succeeded": finished,
            "failed": 0,
            "skipped": 0,
            "finished": finished,
        },
    }


def _family_fields(state: SubmissionState) -> dict[str, Any]:
    return {
        "levelReasons": list(state.level_reasons),
        "family": state.family,
        "families": [
            {
                "name": family.name,
                "source": family.source,
                "artifacts": list(family.artifacts),
                "rules": list(family.rules),
            }
            for family in state.families
        ],
        "configExtracted": state.config_count > 0,
        "configCount": state.config_count,
    }


def _completion_fields(state: SubmissionState) -> dict[str, Any]:
    finalized = state.finalized()
    return {
        "finalized": finalized,
        "finalizedAt": state.updated_at.isoformat() if finalized else None,
    }


def _lifecycle_fields(state: SubmissionState) -> dict[str, Any]:
    return {"lifecycle": state.lifecycle(), **_completion_fields(state)}


def _live_score(state: SubmissionState) -> float | None:
    breakdown = _live_score_breakdown(state)
    return breakdown["score"] if breakdown is not None else None


def _submission_payload(state: SubmissionState) -> dict[str, Any]:
    return {
        **_family_fields(state),
        **_lifecycle_fields(state),
        "uuid": state.uuid,
        "type": state.type,
        "url": state.url if state.type == "url" else None,
        "hashes": _hashes_for(state) if state.type == "file" else None,
        "file": _file_info_for(state) if state.type == "file" else None,
        "level": state.level,
        "private": state.private,
        "tags": build_tags(state),
        "reports": _report_statuses(state),
        "overview": _submission_overview(state),
        "indicators": _indicator_rollup(state),
        "mitreTechniques": list(state.mitre_techniques),
        "createdAt": state.created_at.isoformat(),
        "updatedAt": state.updated_at.isoformat(),
    }


def _file_history(state: SubmissionState) -> dict[str, Any] | None:
    if len(state.filename_history) < 2:
        return None
    return {
        "filenames": list(state.filename_history),
        "lastReceivedAt": state.created_at.isoformat(),
    }


def _live_score_breakdown(state: SubmissionState) -> dict[str, Any] | None:
    if state.type != "file" or state.current_status() != "completed":
        return None
    return state.score_breakdown


def _submission_detail_payload(state: SubmissionState) -> dict[str, Any]:
    payload = _submission_payload(state)
    reports: list[dict[str, Any]] = payload["reports"]
    for report in reports:
        report["metafields"] = state.report_metafields.get(report["type"])
    durations = [r["durationSeconds"] for r in reports if r["durationSeconds"] is not None]
    payload["overview"]["durationSeconds"] = max(durations) if durations else None
    if payload["file"] is not None:
        payload["file"]["history"] = _file_history(state)
    payload["scoreBreakdown"] = _live_score_breakdown(state)
    payload["score"] = _live_score(state)
    payload["dynamicVerdict"] = _dynamic_verdict_brief(state)
    payload["availability"] = state.availability
    return payload


def _dynamic_verdict_brief(state: SubmissionState) -> dict[str, Any] | None:
    if not state.has_dynamic_report or state.report_status_for("dynamic") != "completed":
        return None
    level = state.level
    score = _SCORE_BY_LEVEL[level]
    return {
        "level": level,
        "score": score,
        "summary": _verdict_summary(level, score),
        "runNotes": [
            {
                "code": "sample_exited_early",
                "text": "The submitted program exited on its own 1.1 s after it started.",
            }
        ],
    }


def build_submission(state: SubmissionState) -> Submission:
    """Build the ``GET /submissions/{uuid}`` detail response for a state."""
    return Submission.model_validate(_submission_detail_payload(state))


def build_submission_search_row(state: SubmissionState) -> SubmissionListItem:
    """Build one ``GET /submissions/search/sha256/{sha256}`` row, the same row as the list."""
    return SubmissionListItem.model_validate(_submission_list_item_payload(state))


def _submission_list_item_payload(state: SubmissionState) -> dict[str, Any]:
    return {
        **_family_fields(state),
        **_lifecycle_fields(state),
        "uuid": state.uuid,
        "score": _live_score(state),
        "hashes": _hashes_for(state) if state.type == "file" else None,
        "aiReport": None,
        "updatedAt": state.updated_at.isoformat(),
        "filename": state.filename if state.type == "file" else None,
        "sha256": state.sha256 if state.type == "file" else None,
        "url": state.url if state.type == "url" else None,
        "level": state.level,
        "type": state.type,
        "private": state.private,
        "tags": build_tags(state),
        "reports": _report_statuses(state),
        "mimeType": "application/octet-stream" if state.type == "file" else None,
        "sizeBytes": 1024 if state.type == "file" else None,
        "overview": _submission_overview(state),
        "indicators": _indicator_rollup(state),
        "createdAt": state.created_at.isoformat(),
    }


def build_submission_list_item(state: SubmissionState) -> SubmissionListItem:
    """Build a ``SubmissionListItem`` for the paginated list endpoint."""
    return SubmissionListItem.model_validate(_submission_list_item_payload(state))


def build_paginated_submissions(
    items: list[SubmissionState],
    *,
    page: int,
    page_size: int,
) -> PaginatedSubmissions:
    """Build a ``PaginatedSubmissions`` envelope from a list of states."""
    payload = page_rows(
        [_submission_list_item_payload(s) for s in items],
        page=page,
        page_size=page_size,
        default_size=20,
    )
    return PaginatedSubmissions.model_validate(payload)


def build_submission_metrics(items: list[SubmissionState]) -> SubmissionMetrics:
    """Count the submissions of ``items`` for each level."""
    levels = dict.fromkeys(LEVEL_PRIORITY, 0)
    for state in items:
        levels[state.level] = levels.get(state.level, 0) + 1
    return SubmissionMetrics.model_validate({"total": len(items), "levels": levels})


def build_submission_created(state: SubmissionState) -> SubmissionCreated:
    """Build the ``SubmissionCreated`` POST response for a state."""
    return SubmissionCreated.model_validate(
        {
            "uuid": state.uuid,
            "message": "Submission created",
            "sha256": state.sha256 if state.type == "file" else None,
        }
    )


FAKE_URL_DOWNLOAD_BYTES = b"FAKE-URL-DOWNLOAD-BYTES"


def build_url_download_submission(
    state: SubmissionState, *, final_url: str, mimetype: str
) -> UrlDownloadSubmission:
    """Build the ``mode: "submit"`` response of ``POST /submissions/url-download``."""
    return UrlDownloadSubmission.model_validate(
        {
            "uuid": state.uuid,
            "message": "Submission created successfully",
            "sha256": state.sha256,
            "filename": state.filename,
            "detectedType": state.filename.rsplit(".", 1)[-1] if "." in state.filename else None,
            "mimeType": mimetype,
            "sizeBytes": len(FAKE_URL_DOWNLOAD_BYTES),
            "finalUrl": final_url,
            "tlsError": None,
        }
    )


def build_overview_summary(state: SubmissionState) -> OverviewSummary:
    """Build the ``OverviewSummary`` aggregate counts response."""
    network: dict[str, Any] | None = None
    if state.has_dynamic_report:
        network = {
            "dnsCount": 2,
            "httpCount": 1,
            "tcpCount": 3,
            "udpCount": 1,
            "threatCount": len(state.network_threats),
            "expiredCategories": [],
            "typedCredentialCount": len(build_typed_credentials(state)),
        }
    payload: dict[str, Any] = {
        **_family_fields(state),
        **_completion_fields(state),
        "score": _live_score(state),
        "level": state.level,
        "indicators": {
            "total": len(state.indicators),
            "levels": _indicator_level_counts(state.indicators),
        },
        "behaviorEventCount": len(state.indicators) * 4,
        "syscallCount": len(state.indicators) * 8,
        "iocCount": len(state.iocs),
        "yaraRuleCount": len(state.yara_rules),
        "artifactCount": len(state.artifact_ids),
        "mitreTechniqueCount": len(state.mitre_techniques),
        "network": network,
        "dynamicVerdict": _dynamic_verdict_brief(state),
    }
    return OverviewSummary.model_validate(payload)


def build_indicators_response(
    state: SubmissionState,
    *,
    level: str | None,
    category: str | None,
    pid: int | None,
    attack_code: str | None,
    page: int | None,
    page_size: int | None,
    in_verdict_chain: bool | None = None,
    compact: bool = False,
) -> IndicatorsResponse | CompactIndicatorsResponse:
    """Build the paginated indicators response, applying query filters."""
    items: list[dict[str, Any]] = []
    for idx, seed in enumerate(state.indicators):
        if level and seed.level != level:
            continue
        if in_verdict_chain is not None and (seed.level == "malicious") != in_verdict_chain:
            continue
        if attack_code and seed.attack_code != attack_code:
            continue
        if pid is not None and pid not in seed.pids:
            continue
        if category and category != "default":
            continue
        items.append(
            {
                "id": f"ind-{idx}",
                "source": "dynamic_scan",
                "name": f"Indicator {seed.attack_code}",
                "description": f"Triggered MITRE technique {seed.attack_code}",
                "category": ["default"],
                "level": seed.level,
                "score": _indicator_score(seed),
                "pids": list(seed.pids),
                "attackCodes": [seed.attack_code],
                "eventIds": [100 + idx],
                "syscallLineNumbers": [200 + idx],
                "inVerdictChain": seed.level == "malicious",
                "pidGens": [1 for _ in seed.pids],
                "tOffsetSeconds": 1.5 + idx,
                "occurrences": 1,
                "related": [
                    {
                        "eventId": 100 + idx,
                        "text": f"Process {seed.pids[0]} used {seed.attack_code}",
                    }
                ]
                if seed.pids
                else [],
                "actor": {
                    "image": "malware.exe",
                    "pid": seed.pids[0],
                    "pidGen": 1,
                    "lineage": "explorer.exe > malware.exe",
                }
                if seed.pids
                else None,
            }
        )
    payload = page_rows(items, page=page, page_size=page_size, default_size=20)
    model: type[IndicatorsResponse] | type[CompactIndicatorsResponse] = IndicatorsResponse
    if compact:
        model = CompactIndicatorsResponse
        payload["items"] = [
            {key: item.get(key) for key in COMPACT_INDICATOR_FIELDS} for item in payload["items"]
        ]
    payload["levels"] = _indicator_level_counts(state.indicators)
    return model.model_validate(payload)


COMPACT_INDICATOR_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "description",
    "level",
    "score",
    "attackCodes",
    "attemptedAttackCodes",
    "inVerdictChain",
    "actor",
    "target",
    "tOffsetSeconds",
    "eventIds",
    "artifacts",
)


IOC_SOURCES: frozenset[str] = frozenset(
    {"network", "file", "host", "config", "url_analysis", "static"}
)
IOC_GRADE_FILTERS: frozenset[str] = frozenset({"high", "medium", "low", "none"})
IOC_LABELLED_FILTERS: frozenset[str] = frozenset({"exclude", "include", "only"})
IOC_GROUPS: frozenset[str] = frozenset({"value", "file"})
IOC_SORTS: frozenset[str] = frozenset({"default", "grade"})
IOC_EXPORT_ROW_TYPES: frozenset[str] = frozenset(
    {
        "ip",
        "domain",
        "url",
        "email",
        "file",
        "hash",
        "mutex",
        "pipe",
        "scheduled_task",
        "service",
        "registry_value",
        "root_certificate",
        "config_hash",
    }
)
_NETWORK_IOC_TYPES: frozenset[str] = frozenset({"ip", "domain", "url"})
_HASH_IOC_TYPES: frozenset[str] = frozenset({"md5", "sha1", "sha256", "sha512"})
_GRADE_ORDER: dict[str | None, int] = {"high": 0, "medium": 1, "low": 2, None: 3}


@dataclass(frozen=True)
class IocQuery:
    """The ``/iocs`` filters that the fake API applies."""

    types: list[str] | None = None
    tier: str | None = None
    source: list[str] | None = None
    grade: list[str] | None = None
    exported: bool | None = None
    labelled: str | None = None
    group: str | None = None
    sort: str | None = None
    artifacts: list[str] | None = None
    pid: int | None = None
    search: str | None = None


def ioc_row_id(ioc_type: str, value: str) -> str:
    """The stable IoC row id: the first 16 hex digits of sha256(type NUL value)."""
    return hashlib.sha256(f"{ioc_type}\0{value.lower()}".encode()).hexdigest()[:16]


def _ioc_row(state: SubmissionState, ioc_type: str, value: str) -> dict[str, Any]:
    network = ioc_type in _NETWORK_IOC_TYPES
    artifact_ids = [state.artifact_ids[0]] if state.artifact_ids else []
    source = "network" if network else "static"
    return {
        "id": ioc_row_id(ioc_type, value),
        "source": source,
        "sources": [source],
        "state": "contacted" if network else "static",
        "binding": "exact" if network else None,
        "description": f"Process 1508 connected to {value}." if network else None,
        "recordedValue": None,
        "grade": "high" if network else "low",
        "reasons": [
            {
                "code": "contacted" if network else "static_string",
                "text": "Contacted by the sample." if network else "Found in a file.",
                "effect": "raises",
                "ref": None,
            }
        ],
        "label": None,
        "labelDetail": None,
        "exported": True,
        "notExportedReason": None,
        "firstSeenSeconds": 1.0 if network else None,
        "process": {"pid": 1508, "image": "malware.exe", "role": "sample"} if network else None,
        "foundIn": (
            [{"kind": "process", "name": "malware.exe", "pid": 1508}]
            if network
            else [{"kind": "file", "name": state.filename, "artifactId": artifact_ids[0]}]
            if artifact_ids
            else []
        ),
        "file": None,
        "resolvedIps": [],
        "family": None,
        "networkRefs": [],
    }


def _ioc_file_item(state: SubmissionState, hash_values: dict[str, str]) -> dict[str, Any]:
    sha256 = hash_values.get("sha256", state.sha256)
    item = _ioc_row(state, "file", sha256)
    item.update(
        {
            "type": "file",
            "value": sha256,
            "tier": "ioc",
            "source": "file",
            "sources": ["file"],
            "state": "submitted",
            "grade": "medium",
            "reasons": [{"code": "submitted_file", "text": None, "effect": "raises"}],
            "file": {
                "sha256": sha256,
                "sha1": hash_values.get("sha1"),
                "md5": hash_values.get("md5"),
                "sha512": hash_values.get("sha512"),
                "names": [state.filename],
                "writtenTo": [],
                "sizeBytes": 1024,
                "class": "submitted",
                "artifactId": state.artifact_ids[0] if state.artifact_ids else None,
            },
        }
    )
    return item


def _ioc_items(state: SubmissionState, group: str | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    hash_values: dict[str, str] = {}
    for seed in state.iocs:
        ioc_type = seed.type.lower()
        if group in (None, "file") and ioc_type in _HASH_IOC_TYPES:
            hash_values.setdefault(ioc_type, seed.value)
            continue
        item = _ioc_row(state, ioc_type, seed.value)
        item.update(
            {
                "type": ioc_type,
                "value": seed.value,
                "tier": "ioc",
            }
        )
        items.append(item)
    if hash_values:
        items.append(_ioc_file_item(state, hash_values))
    return items


def _ioc_matches(state: SubmissionState, item: dict[str, Any], query: IocQuery) -> bool:
    item_type = item["type"]
    if query.types is not None:
        file_types = _HASH_IOC_TYPES | {"file"} if "file" in query.types else set()
        if item_type not in set(query.types) | file_types:
            return False
    if query.tier == "strings":
        return False
    if query.source is not None and not set(query.source) & set(item["sources"]):
        return False
    if query.grade is not None and (item["grade"] or "none") not in query.grade:
        return False
    if query.exported is not None and item["exported"] != query.exported:
        return False
    if query.artifacts is not None and not (
        state.artifact_ids and state.artifact_ids[0] in query.artifacts
    ):
        return False
    if query.pid is not None and not any(
        entry.get("pid") == query.pid for entry in [item["process"] or {}, *item["foundIn"]]
    ):
        return False
    if query.search is not None and query.search.lower() not in item["value"].lower():
        return False
    return query.labelled != "only"


def build_iocs_response(
    state: SubmissionState,
    *,
    type_filter: str | None = None,
    page: int | None,
    page_size: int | None,
    tier_filter: str | None = None,
    query: IocQuery | None = None,
) -> IoCsResponse:
    """Build the paginated IoC list response. Every seeded IoC is in the ``ioc`` tier, has an
    IoC row and is exported; no seeded IoC is labelled."""
    if query is None:
        query = IocQuery(types=[type_filter] if type_filter else None, tier=tier_filter)
    all_items = _ioc_items(state, query.group)
    items = [item for item in all_items if _ioc_matches(state, item, query)]
    if query.sort == "grade":
        items.sort(key=lambda item: _GRADE_ORDER.get(item["grade"], 3))
    envelope = page_rows(items, page=page, page_size=page_size, default_size=20)
    envelope["labelledCount"] = sum(1 for item in all_items if item["label"] is not None)
    return IoCsResponse.model_validate(envelope)


def build_yara_rules_response(
    state: SubmissionState,
    *,
    level: str | None,
    page: int | None,
    page_size: int | None,
) -> YaraRulesResponse:
    """Build the paginated YARA rules response, applying the ``level`` filter."""
    items: list[dict[str, Any]] = []
    for seed in state.yara_rules:
        if level and seed.level != level:
            continue
        items.append(
            {
                "rule": seed.rule,
                "level": seed.level,
                "tag": None,
                "family": None,
                "artifacts": [state.artifact_ids[0]] if state.artifact_ids else [],
            }
        )
    return YaraRulesResponse.model_validate(
        page_rows(items, page=page, page_size=page_size, default_size=20)
    )


def build_extracted_configs_response(state: SubmissionState) -> ExtractedConfigsResponse:
    """Build the extracted configurations response."""
    items: list[dict[str, Any]] = []
    if state.level == "malicious":
        config = {"campaign": "fake", "version": "1.0"}
        items.append(
            {
                "family": "TestFamily",
                "configHash": hashlib.sha256(
                    json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest(),
                "config": config,
                "c2s": ["malware-c2.example.com:443"],
                "c2Details": [
                    {
                        "raw": "malware-c2.example.com:443",
                        "host": "malware-c2.example.com",
                        "port": 443,
                        "url": None,
                    }
                ],
                "artifacts": [state.artifact_ids[0]] if state.artifact_ids else [],
            }
        )
    return ExtractedConfigsResponse.model_validate(all_rows(items))


ARTIFACT_SOURCES: frozenset[str] = frozenset(
    {
        "dynamic_report",
        "static_report",
        "url_report",
        "unpacker",
        "config_extractor",
        "yara_generator",
        "user_upload",
        "manual",
    }
)


def _artifact_item(state: SubmissionState, idx: int, artifact_id: str) -> dict[str, Any]:
    return {
        "id": artifact_id,
        "filename": f"artifact-{idx}.bin",
        "sizeBytes": 2048,
        "type": "file_dump",
        "source": "dynamic_report",
        "hashes": {
            "md5": "1" * 32,
            "sha1": "1" * 40,
            "sha256": f"{idx:064x}",
        },
        "tags": ["test"],
        "analysisStatus": "analyzed",
        "analysisTrigger": "auto",
        "analysisReason": None,
        "downloadLink": f"/public-api/submissions/{state.uuid}/download/artifact/{artifact_id}",
        "writer": {
            "guestPath": f"C:\\Users\\test\\AppData\\Local\\Temp\\artifact-{idx}.bin",
            "process": {
                "pid": 1508,
                "pidGen": None,
                "name": "malware.exe",
                "image": None,
                "cwd": None,
            },
        },
        "dumpOrigins": [],
    }


def build_artifact(state: SubmissionState, artifact_id: str) -> Artifact | None:
    """Build one artifact of the submission, or ``None`` when the submission has no artifact
    with this ID."""
    if artifact_id not in state.artifact_ids:
        return None
    return Artifact.model_validate(
        _artifact_item(state, state.artifact_ids.index(artifact_id), artifact_id)
    )


def build_artifacts_response(
    state: SubmissionState,
    *,
    source: str | None = None,
    types: set[str] | None = None,
    analysis_statuses: set[str] | None = None,
    page: int | None = None,
    page_size: int | None = None,
) -> ArtifactsResponse:
    """Build the artifacts response, applying the ``source``, ``type`` and
    ``analysisStatus`` filters. Without ``page`` and ``page_size`` it holds every artifact,
    as the API does."""
    items: list[dict[str, Any]] = []
    for idx, artifact_id in enumerate(state.artifact_ids):
        item = _artifact_item(state, idx, artifact_id)
        if source is not None and source != item["source"]:
            continue
        if types is not None and item["type"] not in types:
            continue
        if analysis_statuses is not None and item["analysisStatus"] not in analysis_statuses:
            continue
        items.append(item)
    if page is None and page_size is None:
        return ArtifactsResponse.model_validate(all_rows(items))
    return ArtifactsResponse.model_validate(
        page_rows(items, page=page, page_size=page_size, default_size=20)
    )


def build_artifact_jobs() -> list[ArtifactJob]:
    """Build the engine jobs of one artifact, oldest first. Every artifact has the same jobs."""
    return [
        ArtifactJob.model_validate(
            {"engineType": "static_scan", "status": "success", "errorCode": None}
        ),
        ArtifactJob.model_validate(
            {"engineType": "config_extractor", "status": "skipped", "errorCode": "JOB_SKIPPED"}
        ),
    ]


def build_eml_analysis(state: SubmissionState) -> list[EmlAnalysis]:
    """Build the EML analysis response (empty by default)."""
    if not state.extra.get("eml"):
        return []
    payload: dict[str, Any] = {
        "headers": {
            "messageId": "<test@example.com>",
            "subject": "Test phishing",
            "date": "2024-01-01T00:00:00Z",
            "fromEmail": "attacker@example.com",
            "toEmails": ["victim@example.com"],
            "ccEmails": [],
            "bccEmails": [],
        },
        "otherHeaders": {},
        "attachments": [],
        "qrResults": [],
        "artifact": state.artifact_ids[0] if state.artifact_ids else "artifact-0",
        "authentication": {
            "spf": {
                "result": "fail",
                "detail": "sender not allowed",
                "smtpMailfrom": "example.com",
                "clientIp": "192.0.2.25",
            },
            "dkim": {
                "result": "none",
                "detail": "no signature",
                "selector": None,
                "domain": None,
                "algorithm": None,
                "signatureExpired": None,
                "expiryDate": None,
            },
            "dmarc": {
                "result": "fail",
                "detail": "no aligned pass",
                "fromDomain": "example.com",
                "policy": "reject",
                "spfAligned": False,
                "dkimAligned": False,
            },
        },
        "links": [{"url": "https://example.com/login", "text": "Verify your account"}],
        "senderDomain": "example.com",
    }
    return [EmlAnalysis.model_validate(payload)]


_MITRE_TACTIC_NAMES: dict[str, str] = {
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0011": "Command and Control",
}

_MITRE_CATALOG: dict[str, tuple[str, list[str]]] = {
    "T1055": ("Process Injection", ["TA0004", "TA0005"]),
    "T1059": ("Command and Scripting Interpreter", ["TA0002"]),
    "T1059.001": ("PowerShell", ["TA0002"]),
    "T1071": ("Application Layer Protocol", ["TA0011"]),
    "T1112": ("Modify Registry", ["TA0005"]),
    "T1547.001": ("Registry Run Keys / Startup Folder", ["TA0003", "TA0004"]),
}


def _indicator_score(seed: IndicatorSeed) -> int:
    return 80 if seed.level == "malicious" else 50


def _mitre_items(state: SubmissionState) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for technique_id in sorted(set(state.mitre_techniques)):
        catalog_entry = _MITRE_CATALOG.get(technique_id)
        if catalog_entry is None:
            continue
        name, tactic_ids = catalog_entry
        carriers = [
            (idx, seed)
            for idx, seed in enumerate(state.indicators)
            if seed.attack_code == technique_id
        ]
        items.append(
            {
                "techniqueId": technique_id,
                "name": name,
                "tacticIds": tactic_ids,
                "tacticNames": [_MITRE_TACTIC_NAMES.get(tactic_id) for tactic_id in tactic_ids],
                "score": max((_indicator_score(seed) for _, seed in carriers), default=0),
                "inVerdictChain": any(seed.level == "malicious" for _, seed in carriers),
                "attempted": False,
                "indicatorIds": [f"ind-{idx}" for idx, _ in carriers],
            }
        )
    return items


def build_mitre_response(state: SubmissionState) -> MitreResponse:
    """Build the MITRE techniques response. ``items`` holds the seeded techniques that are in
    the small catalog of the fake, as a server leaves out codes that are not in its catalog."""
    return MitreResponse.model_validate(
        {
            **all_rows(_mitre_items(state)),
            "attackVersion": "20.0",
            "domain": "enterprise",
        }
    )


def build_static_scan_response(state: SubmissionState) -> StaticScanResponse:
    """Build the per-format static analysis report singleton."""
    return StaticScanResponse.model_validate(
        {
            "submission": state.uuid,
            "status": "completed",
            "format": "exe",
            "level": state.level,
            "score": 92.0,
            "fileInfo": {
                "md5": "0" * 32,
                "sha1": "0" * 40,
                "sha256": state.sha256,
                "ssdeep": "3:aaaa:aaaa",
                "mimeType": "application/x-dosexec",
                "fileType": "PE32",
                "entropy": 7.1,
                "sizeBytes": 1048576,
                "realFilename": None,
                "realSha256": None,
            },
            "strings": {"totalCount": 1234},
            "dieResults": [{"name": "PE", "string": "PE32", "type": "exe", "version": None}],
            "analysisTimeSeconds": 2.0,
            "imports": {
                "files": ["kernel32.dll"],
                "entries": [
                    {
                        "address": "0x402000",
                        "name": "VirtualAlloc",
                        "blacklist": True,
                        "filename": "kernel32.dll",
                    }
                ],
            },
            "peExeSections": [{"name": ".text", "entropy": 6.5}],
        }
    )


def build_static_scan_strings(state: SubmissionState) -> dict[str, Any]:
    """Build the canned extracted-strings JSON payload streamed by the fake."""
    return {
        "submission": state.uuid,
        "totalCount": 2,
        "strings": ["VirtualAlloc", "kernel32.dll"],
    }


_FAKE_BOT_TOKEN_URL = (
    "https://api.telegram.org/bot123456789:AAFabcdefghijklmnopqrstuvwxyz012345/sendMessage"
)

_FAKE_STRING_ITEMS: tuple[dict[str, Any], ...] = (
    {"value": "IsDebuggerPresent", "fromSource": "ascii", "blacklist": True, "hint": "anti-debug"},
    {"value": "kernel32.dll", "fromSource": "ascii", "blacklist": False, "hint": None},
    {"value": "VirtualAlloc", "fromSource": "ascii", "blacklist": False, "hint": None},
    {
        "value": f'url = "{_FAKE_BOT_TOKEN_URL}"',
        "fromSource": "utf16",
        "blacklist": False,
        "hint": None,
    },
    {
        "value": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "fromSource": "ascii",
        "blacklist": True,
        "hint": "persistence",
    },
)

STRINGS_WINDOW_MAX_SPAN = 1000
STRINGS_SEARCH_MAX_LENGTH = 200


def build_static_scan_string_facts(state: SubmissionState) -> StringFacts:
    """Build the string facts: observables (full secret values) and facts."""
    del state
    return StringFacts.model_validate(
        {
            "observables": [
                {
                    "kind": "bot-token",
                    "value": _FAKE_BOT_TOKEN_URL,
                    "count": 1,
                    "host": "api.telegram.org",
                    "detail": "Telegram",
                    "source": _FAKE_STRING_ITEMS[3]["value"],
                    "secret": True,
                    "artifactId": None,
                    "offset": 4096,
                },
                {
                    "kind": "registry",
                    "value": _FAKE_STRING_ITEMS[4]["value"],
                    "count": 1,
                    "host": None,
                    "detail": None,
                    "source": _FAKE_STRING_ITEMS[4]["value"],
                    "secret": False,
                    "artifactId": None,
                    "offset": None,
                },
            ],
            "facts": [
                {
                    "code": "anti-debug",
                    "value": "Debugger checks",
                    "capability": "anti-analysis",
                    "matches": ["IsDebuggerPresent"],
                    "count": 1,
                    "names": [],
                },
                {
                    "code": "run-key",
                    "value": "Run key persistence",
                    "capability": "persistence",
                    "matches": [_FAKE_STRING_ITEMS[4]["value"]],
                    "count": 1,
                    "names": [],
                },
            ],
            "total": len(_FAKE_STRING_ITEMS),
            "truncated": False,
        }
    )


def build_static_scan_strings_page(
    state: SubmissionState,
    *,
    start: int | None,
    end: int | None,
    search: str | None,
) -> StringsPage:
    """Apply the API window rule: filter by ``search`` first, then slice ``start:end``."""
    needle = (search or "").strip().lower()
    matched = [item for item in _FAKE_STRING_ITEMS if needle in str(item["value"]).lower()]
    window_start = start if start is not None else 0
    window_limit = window_start + STRINGS_WINDOW_MAX_SPAN
    window_end = max(window_start, min(end if end is not None else window_limit, window_limit))
    span = window_end - window_start
    page_size = max(span, 1)
    next_query = {**({"search": search} if search else {}), "start": window_end}
    next_query["end"] = window_end + page_size
    return StringsPage.model_validate(
        {
            "items": matched[window_start:window_end],
            "total": len(matched),
            "page": window_start // page_size + 1,
            "pageSize": page_size,
            "next": f"/submissions/{state.uuid}/static-scan/strings/items?{urlencode(next_query)}"
            if span > 0 and window_end < len(matched)
            else None,
            "start": window_start,
            "end": window_end,
            "downloadLink": f"/public-api/submissions/{state.uuid}/static-scan/strings",
        }
    )


def build_cdr_response(state: SubmissionState) -> CdrResponse:
    """Build the per-submission CDR transformation result."""
    return CdrResponse.model_validate(
        {
            "submission": state.uuid,
            "status": "completed",
            "sanitized": ["doc.pdf"],
            "removed": ["macro1"],
            "sanitizedFileInfo": {
                "description": "Sanitized",
                "fileType": "PDF",
                "sizeBytes": 1024,
                "md5": "0" * 32,
                "sha1": "0" * 40,
                "sha256": "ab" * 32,
                "name": "doc.pdf",
                "downloadLink": f"/public-api/submissions/{state.uuid}/download/cdr",
                "details": [
                    {
                        "name": "Macros",
                        "action": "removed",
                        "data": ["AutoOpen"],
                        "count": 1,
                        "sha256": None,
                        "description": "VBA macros",
                        "fileName": None,
                        "details": [],
                    },
                    {
                        "name": "Archive member",
                        "action": "sanitized",
                        "data": None,
                        "count": 1,
                        "sha256": ["cd" * 32],
                        "description": "Inner document",
                        "fileName": "invoice.docx",
                        "details": [
                            {
                                "name": "External links",
                                "action": "removed",
                                "data": ["https://example.invalid/payload"],
                                "count": 1,
                                "sha256": None,
                                "description": None,
                                "fileName": None,
                                "details": [],
                            }
                        ],
                    },
                ],
            },
            "elapsedSeconds": 43.0,
        }
    )


def build_signature_check_response(state: SubmissionState) -> SignatureCheckResponse:
    """Build the signature check results envelope."""
    artifact = state.artifact_ids[0] if state.artifact_ids else "artifact-0"
    items: list[dict[str, Any]] = [
        {
            "artifactId": artifact,
            "data": {
                "signed": False,
                "verified": False,
                "verificationStatus": "unsigned",
                "tags": ["unsigned"],
            },
        }
    ]
    return SignatureCheckResponse.model_validate(all_rows(items))


def build_processes_response(state: SubmissionState) -> ProcessesResponse:
    """Build the dynamic processes response."""
    items: list[dict[str, Any]] = []
    if state.has_dynamic_report:
        items.append(
            {
                "pid": 1508,
                "ppid": 1,
                "pidGen": 0,
                "origin": "sample",
                "name": "malware.exe",
                "cmd": "C:\\Users\\test\\malware.exe",
                "cwd": "C:\\Users\\test",
                "image": "C:\\Users\\test\\malware.exe",
                "method": "spawn",
                "startedAt": "2023-11-14T22:13:20.250Z",
                "exitedAt": None,
                "network": {
                    "items": [{"ip": "192.0.2.10", "port": 443, "protocol": "tcp", "ipVersion": 4}],
                    "count": 1,
                },
                "events": {
                    "items": [
                        {
                            "type": "file",
                            "path": "C:\\Users\\test\\dropped.exe",
                            "mode": "write",
                        }
                    ],
                    "count": 1,
                },
            }
        )
    return ProcessesResponse.model_validate(all_rows(items))


def build_process_tree_response(state: SubmissionState) -> ProcessTreeResponse:
    """Build the dynamic process tree response."""
    nodes: list[dict[str, Any]] = []
    if state.has_dynamic_report:
        nodes.append(
            {
                "pid": 1508,
                "ppid": 1,
                "pidGen": 0,
                "origin": "sample",
                "name": "malware.exe",
                "cmd": "C:\\Users\\test\\malware.exe",
                "cwd": "C:\\Users\\test",
                "children": [],
            }
        )
    return ProcessTreeResponse.model_validate({"nodes": nodes})


_MALWARE_PROCESS: dict[str, Any] = {
    "pid": 1508,
    "pidGen": 0,
    "name": "malware.exe",
    "image": "C:\\Users\\test\\malware.exe",
    "cwd": None,
}


def build_killchain_response(state: SubmissionState) -> Killchain:
    """Build the kill chain response of a dynamic report.

    The dropped file links to the first stored artifact. The memory dump has no stored
    artifact, so its ``artifactId`` and analysis fields are null.
    """
    artifact_id = state.artifact_ids[0] if state.artifact_ids else None
    return Killchain.model_validate(
        {
            "dumpCollectorEnabled": True,
            "artifactInventoryCoverage": {
                "sourceStatus": "available",
                "sourceError": None,
                "unretainedRowsOmitted": 0,
            },
            "createdProcesses": [
                {
                    "pid": 1508,
                    "pidGen": 0,
                    "origin": "sample",
                    "ppid": 1,
                    "name": "malware.exe",
                    "image": "C:\\Users\\test\\malware.exe",
                    "cmd": "C:\\Users\\test\\malware.exe",
                    "method": "spawn",
                    "cwd": "C:\\Users\\test",
                    "startedAt": "2023-11-14T22:13:20.250Z",
                    "exitedAt": None,
                    "events": {
                        "items": [
                            {
                                "type": "file",
                                "path": "C:\\Users\\test\\dropped.exe",
                                "mode": "write",
                            }
                        ],
                        "count": 1,
                    },
                    "network": {
                        "items": [
                            {"ip": "192.0.2.10", "port": 443, "protocol": "tcp", "ipVersion": 4}
                        ],
                        "count": 1,
                    },
                }
            ],
            "droppedFiles": [
                {
                    "process": _MALWARE_PROCESS,
                    "files": [
                        {
                            "path": "C:\\Users\\test\\dropped.exe",
                            "sha256": f"{0:064x}",
                            "sizeBytes": 2048,
                            "droppedAt": "2023-11-14T22:13:21.500Z",
                            "artifactId": artifact_id,
                            "analysisStatus": "analyzed" if artifact_id else "not_applicable",
                            "analysisReason": None,
                            "retention": "retained",
                            "retentionDetail": None,
                            "pidGen": 0,
                            "eventSeq": 42,
                        }
                    ],
                }
            ],
            "memDumps": [
                {
                    "process": _MALWARE_PROCESS,
                    "regions": [
                        {
                            "offsetStart": "0x400000",
                            "offsetEnd": "0x401000",
                            "protection": "PAGE_EXECUTE_READWRITE",
                            "regionDetail": None,
                            "dumps": [
                                {
                                    "fileName": "1508_malware.exe_0x400000-0x401000.bin",
                                    "sha256": None,
                                    "sizeBytes": 4096,
                                    "dumpedAt": "2023-11-14T22:13:22.000Z",
                                    "artifactId": None,
                                    "analysisStatus": "not_applicable",
                                    "analysisReason": None,
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )


@dataclass(frozen=True)
class BehaviourFilter:
    """The behaviour filters of one fake request, parsed from the query string."""

    event_type: str | None = None
    pid: int | None = None
    operation: str | None = None
    process_name: str | None = None
    event_ids: list[int] | None = None
    pids: list[int] | None = None
    parent_pids: list[int] | None = None
    types: list[str] | None = None
    operations: list[str] | None = None
    statuses: list[str] | None = None
    process_name_contains: str | None = None
    from_timestamp: float | None = None
    to_timestamp: float | None = None
    syscall_line_from: int | None = None
    syscall_line_to: int | None = None
    text: str | None = None
    fields: dict[str, list[str]] = field(default_factory=dict)

    def matches(self, event: dict[str, Any]) -> bool:
        """Apply every set filter. The values of one list match as any of."""
        details: dict[str, Any] = event["details"]
        timestamp = float(event["timestamp"])
        line = event["syscallLineNumber"]
        process = event["process"]
        process_name = str(process["name"]).lower()
        checks = [
            self.event_type is None or event["type"] == self.event_type,
            self.pid is None or process["pid"] == self.pid,
            self.operation is None or event["operation"] == self.operation,
            self.process_name is None or process["name"] == self.process_name,
            self.event_ids is None or event["eventId"] in self.event_ids,
            self.pids is None or process["pid"] in self.pids,
            self.parent_pids is None or event["ppid"] in self.parent_pids,
            self.types is None or event["type"] in self.types,
            self.operations is None
            or event["operation"].lower() in {op.lower() for op in self.operations},
            self.statuses is None or details.get("status") in self.statuses,
            self.process_name_contains is None
            or self.process_name_contains.lower() in process_name,
            self.from_timestamp is None or (timestamp > 0 and timestamp >= self.from_timestamp),
            self.to_timestamp is None or (timestamp > 0 and timestamp <= self.to_timestamp),
            self.syscall_line_from is None or (line is not None and line >= self.syscall_line_from),
            self.syscall_line_to is None or (line is not None and line <= self.syscall_line_to),
            self.text is None or self.text.lower() in _behaviour_search_text(event),
        ]
        checks.extend(
            any(value.lower() in str(details.get(key, "")).lower() for value in values)
            for key, values in self.fields.items()
        )
        return all(checks)


def _behaviour_search_text(event: dict[str, Any]) -> str:
    parts = [
        str(event["process"]["name"]),
        str(event["process"]["pid"]),
        str(event["ppid"]),
        str(event["operation"]),
        str(event["timestamp"]),
        *(str(value) for value in event["details"].values()),
    ]
    return " ".join(parts).lower()


_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"


def _behaviour_process(pid: int, name: str) -> dict[str, Any]:
    return {"pid": pid, "pidGen": 0, "name": name, "image": None, "cwd": None}


def _behaviour_events(state: SubmissionState) -> list[dict[str, Any]]:
    if not state.has_dynamic_report:
        return []
    return [
        {
            "type": "file",
            "process": _behaviour_process(1508, "malware.exe"),
            "ppid": 1,
            "operation": "write",
            "eventId": 1,
            "eventCount": 1,
            "syscallLineNumber": 10,
            "timestamp": 1700000000,
            "subject": "C:\\Users\\test\\dropped.exe",
            "details": {"path": "C:\\Users\\test\\dropped.exe", "status": "success"},
        },
        {
            "type": "registry",
            "process": _behaviour_process(2044, "cmd.exe"),
            "ppid": 1508,
            "operation": "RegSetValue",
            "eventId": 2,
            "eventCount": 1,
            "syscallLineNumber": 12,
            "timestamp": 1700000001.5,
            "subject": _RUN_KEY,
            "details": {"key": _RUN_KEY, "value": "dropped.exe", "status": "success"},
        },
    ]


def build_behaviours_response(
    state: SubmissionState,
    *,
    behaviour_filter: BehaviourFilter,
    uses_index: bool,
    sort: str | None,
    page: int | None,
    page_size: int | None,
) -> BehavioursResponse:
    """Build the paginated behaviour events response."""
    events = [event for event in _behaviour_events(state) if behaviour_filter.matches(event)]
    if sort == "time":
        events.sort(key=lambda event: float(event["timestamp"]))
    payload = page_rows(events, page=page, page_size=page_size, default_size=100)
    if uses_index:
        payload["sortedBy"] = "time" if sort == "time" else "eventId"
        payload["manyProcessesMatch"] = False
    return BehavioursResponse.model_validate(payload)


def _value_counts(values: list[str]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"value": value, "count": count} for value, count in ranked]


def build_behaviour_summary(state: SubmissionState) -> BehaviourSummary:
    """Build the behaviour index counts response."""
    events = _behaviour_events(state)
    timestamps = [float(event["timestamp"]) for event in events]
    by_process: dict[int, dict[str, Any]] = {}
    for event in events:
        row = by_process.setdefault(
            event["process"]["pid"],
            {
                "process": event["process"],
                "count": 0,
                "firstTimestamp": float(event["timestamp"]),
                "lastTimestamp": float(event["timestamp"]),
            },
        )
        row["count"] += 1
        row["lastTimestamp"] = float(event["timestamp"])
    return BehaviourSummary.model_validate(
        {
            "total": len(events),
            "firstTimestamp": min(timestamps) if timestamps else None,
            "lastTimestamp": max(timestamps) if timestamps else None,
            "byType": _value_counts([event["type"] for event in events]),
            "byOperation": _value_counts([event["operation"] for event in events]),
            "byProcess": sorted(by_process.values(), key=lambda row: -int(row["count"])),
            "exits": [],
        }
    )


def _behaviour_facet_value(event: dict[str, Any], facet_field: str) -> object:
    if facet_field == "function":
        return event["details"].get("function")
    if facet_field == "processName":
        return event["process"]["name"]
    return event.get(facet_field)


def build_behaviour_facets(
    state: SubmissionState,
    *,
    facet_field: str,
    behaviour_filter: BehaviourFilter,
    contains: str | None,
    first: int | None,
) -> BehaviourFacets:
    """Build the value counts of one behaviour field."""
    events = [event for event in _behaviour_events(state) if behaviour_filter.matches(event)]
    values: list[str] = []
    for event in events:
        value = _behaviour_facet_value(event, facet_field)
        if isinstance(value, str) and (contains is None or contains.lower() in value.lower()):
            values.append(value)
    counts = _value_counts(values)[: first if first is not None else 200]
    return BehaviourFacets.model_validate(
        {**all_rows(counts), "complete": True, "scannedRows": len(events)}
    )


def _syscall_lines(state: SubmissionState) -> list[str]:
    if not state.has_dynamic_report:
        return []
    read = "ntdll!NtReadFile(FileHandle=0x1c4, Status=0x0) // Process Name:malware.exe PID:1508 TID:1600"
    create = (
        'ntdll!NtCreateFile(ObjectAttributes="C:\\Users\\test\\dropped.exe", '
        "Status=0xC0000034) // Process Name:cmd.exe PID:2044 TID:2050"
    )
    return [read if index % 2 == 0 else create for index in range(12)]


def build_behaviour_matches(state: SubmissionState, texts: list[str]) -> BehaviourMatches:
    """Count the events whose subject contains each text, without case. A repeated text gives
    one entry; texts that differ only in case get the same counts."""
    events = _behaviour_events(state)
    if not events:
        return BehaviourMatches.model_validate(all_rows([]))
    items: list[dict[str, Any]] = []
    for text in dict.fromkeys(texts):
        needle = text.lower()
        matched = [
            event
            for event in events
            if isinstance(event.get("subject"), str) and needle in event["subject"].lower()
        ]
        items.append(
            {
                "needle": text,
                "count": len(matched),
                "firstEventId": min((event["eventId"] for event in matched), default=None),
                "samples": list(dict.fromkeys(event["subject"] for event in matched))[:3],
                "complete": True,
                "scannedRows": len(events),
            }
        )
    return BehaviourMatches.model_validate(all_rows(items))


def build_artifact_yara_rule(state: SubmissionState, artifact_id: str) -> bytes:
    """Build the generated YARA rule text of one artifact."""
    rule_name = re.sub(r"[^A-Za-z0-9_]", "_", f"artifact_{artifact_id}")
    return (
        f"rule {rule_name} {{\n"
        f'  meta:\n    submission = "{state.uuid}"\n'
        f'  strings:\n    $a = "FAKE-ARTIFACT-BYTES"\n'
        "  condition:\n    $a\n}\n"
    ).encode()


def build_syscalls_response(
    state: SubmissionState,
    *,
    page: int | None,
    page_size: int | None,
) -> SyscallsResponse:
    """Build the raw syscall log lines response."""
    payload = page_rows(_syscall_lines(state), page=page, page_size=page_size, default_size=500)
    first_line = (payload["page"] - 1) * payload["pageSize"] + 1
    payload["firstLine"] = first_line if payload["items"] else None
    return SyscallsResponse.model_validate(payload)


def build_raw_behaviour_file(state: SubmissionState) -> bytes:
    """Build the raw ``behaviour.json`` file of the fake run. The raw file keeps the flat
    ``pid``, ``pidGen`` and ``processName`` keys of the stored events."""
    stored = [
        {
            "type": event["type"],
            "pid": event["process"]["pid"],
            "ppid": event["ppid"],
            "pidGen": event["process"]["pidGen"],
            "processName": event["process"]["name"],
            **{k: v for k, v in event.items() if k not in {"type", "process", "ppid"}},
        }
        for event in _behaviour_events(state)
    ]
    return json.dumps(stored).encode("utf-8")


def build_raw_syscall_log(state: SubmissionState) -> bytes:
    """Build the raw ``syscalls.txt`` file of the fake run."""
    return "\n".join(_syscall_lines(state)).encode("utf-8")


_SYSCALL_STATUS = re.compile(r"(?:Status|NtStatus|ExitStatus|ErrorStatus)=(0x[0-9a-fA-F]+)")
_SYSCALL_PID = re.compile(r"(?:^|\s)PID:(\d+)")


def _syscall_line_matches(
    raw: str,
    *,
    query: str,
    pids: list[int] | None,
    failed_only: bool,
    apis: list[str] | None,
) -> bool:
    if query.lower() not in raw.lower():
        return False
    if pids is not None:
        _, _, trailer = raw.partition("//")
        pid_match = _SYSCALL_PID.search(trailer)
        if pid_match is None or int(pid_match.group(1)) not in pids:
            return False
    if failed_only:
        status = _SYSCALL_STATUS.search(raw)
        if status is None or int(status.group(1), 16) < 0x80000000:
            return False
    if apis is not None:
        call = raw.split("(", 1)[0]
        if call not in apis and call.rsplit("!", 1)[-1] not in apis:
            return False
    return True


def build_syscall_search_result(
    state: SubmissionState,
    *,
    query: str,
    pids: list[int] | None,
    failed_only: bool,
    apis: list[str] | None,
    after_line: int,
    page: int,
    page_size: int,
    next_link: Callable[[int], str],
) -> SyscallSearchResult:
    """Build one page of syscall search hits. The fake never reaches a scan limit.
    ``next_link`` makes the ``next`` link from the ``afterLine`` of the next page."""
    lines = _syscall_lines(state)
    total = len(lines)
    hits: list[dict[str, Any]] = []
    last_line = total
    for number in range(after_line + 1, total + 1):
        raw = lines[number - 1]
        if _syscall_line_matches(raw, query=query, pids=pids, failed_only=failed_only, apis=apis):
            hits.append({"line": number, "raw": raw})
            if len(hits) >= page_size:
                last_line = number
                break
    done = last_line >= total
    return SyscallSearchResult.model_validate(
        {
            "scannedTo": last_line,
            "totalCount": total,
            "done": done,
            "truncated": False,
            "busy": False,
            "retryAfterSeconds": None,
            "items": hits,
            "total": None,
            "page": page,
            "pageSize": page_size,
            "next": None if done else next_link(max(last_line, after_line)),
        }
    )


def _sample_source_counts(count: int) -> dict[str, int]:
    return {"sample": count, "sampleChild": 0, "sensorOnly": 0, "windowsBackground": 0}


def build_network_summary(state: SubmissionState) -> NetworkSummary:
    """Build the network activity summary response."""
    return NetworkSummary.model_validate(
        {
            "dnsCount": 2,
            "httpCount": 1,
            "tcpCount": 3,
            "udpCount": 1,
            "threatCount": len(state.network_threats),
            "expiredCategories": [],
            "pcapAvailable": state.has_dynamic_report,
            "exfilRequestCount": len(_exfil_request_payloads(state)),
            "typedCredentialCount": len(build_typed_credentials(state)),
            "httpsPcapAvailable": state.has_dynamic_report and state.https_pcap_available,
            "hasHttpsInspection": state.https_pcap_available,
            "unattributedPcapAvailable": False,
            "attributionCounts": {
                "dns": _sample_source_counts(2),
                "http": _sample_source_counts(1),
                "tcp": _sample_source_counts(3),
                "udp": _sample_source_counts(1),
                "threats": _sample_source_counts(len(state.network_threats)),
            },
            "unattributedCounts": None,
            "submissionOnlyAlerts": None,
        }
    )


def build_dns_queries(state: SubmissionState) -> list[DnsQuery]:
    """Build the captured DNS queries response."""
    if not state.has_dynamic_report:
        return []
    items: list[dict[str, Any]] = [
        {
            "id": "dns-1",
            "host": "malware-c2.example.com",
            "type": "A",
            "rcode": "NOERROR",
            "records": ["192.0.2.10"],
            "answered": True,
            "timeshiftMs": 500,
            "timeshiftSeconds": 0.5,
        },
        {
            "id": "dns-2",
            "host": "benign.example.com",
            "type": "A",
            "rcode": "NOERROR",
            "records": ["198.51.100.1"],
            "answered": True,
            "timeshiftMs": 1000,
            "timeshiftSeconds": 1.0,
        },
    ]
    return [DnsQuery.model_validate(item) for item in items]


def build_http_requests(state: SubmissionState) -> list[HttpRequest]:
    """Build the captured HTTP requests response (slim shape)."""
    if not state.has_dynamic_report:
        return []
    items: list[dict[str, Any]] = [
        {
            "id": "http-1",
            "host": "malware-c2.example.com",
            "ip": "192.0.2.10",
            "port": 443,
            "country": "US",
            "answered": True,
            "method": None,
            "path": None,
            "apis": [],
            "requestsSent": None,
        }
    ]
    return [HttpRequest.model_validate(item) for item in items]


def build_typed_credentials(state: SubmissionState) -> list[TypedCredential]:
    """Build the sends of the fake Human Simulation identity to another site."""
    if not state.has_dynamic_report:
        return []
    rows: list[dict[str, Any]] = [
        {
            "pageOrigin": "https://login.example.com",
            "sentTo": _C2_HOST,
            "channel": "https",
            "method": "POST",
            "target": "/gate.php",
            "fields": ["email", "password"],
            "passwordSent": True,
            "serverIp": _C2_IP,
            "serverPort": 443,
            "firstSeenAt": state.created_at + timedelta(seconds=12),
            "score": 80,
            "level": "malicious",
            "text": "The sample sent the typed password to malware-c2.example.com.",
        },
        {
            "pageOrigin": "window:stealer.exe",
            "sentTo": _C2_HOST,
            "channel": "dns",
            "method": None,
            "target": "jane.malware-c2.example.com",
            "fields": ["email"],
            "passwordSent": False,
            "serverIp": None,
            "serverPort": None,
            "firstSeenAt": None,
            "score": 80,
            "level": "malicious",
            "text": "The sample sent the typed email address in a DNS name.",
        },
    ]
    return [TypedCredential.model_validate(row) for row in rows]


_LOCAL_IP = "10.0.2.15"
_C2_HOST = "malware-c2.example.com"
_C2_IP = "192.0.2.10"


def _build_connection_payload(proto: str, identifier: str, ip: str, port: int) -> dict[str, Any]:
    is_c2 = ip == _C2_IP
    return {
        "id": identifier,
        "protocol": proto,
        "ipVersion": 4,
        "sourceIp": _LOCAL_IP,
        "sourcePort": 49712,
        "destinationIp": ip,
        "destinationPort": port,
        "domain": _C2_HOST if is_c2 else None,
        "ptrDomain": "server-10.hosting.example.net" if is_c2 else None,
        "asn": "AS64500",
        "country": "US",
        "packets": {"sent": 10, "received": 20, "empty": False},
        "appProto": "tls" if port == 443 else None,
        "hostname": _C2_HOST if is_c2 else None,
        "pktsToServer": 10,
        "pktsToClient": 20,
        "bytesToServer": 1832,
        "bytesToClient": 6120,
        "packetsTotal": 30,
        "packetsOmitted": 0,
        "connectOutcome": "established",
        "timeshiftMs": 500,
        "timeshiftSeconds": 0.5,
    }


def build_tcp_connections(state: SubmissionState) -> list[Connection]:
    """Build the TCP connections response."""
    if not state.has_dynamic_report:
        return []
    payloads = [
        _build_connection_payload("tcp", "tcp-1", "192.0.2.10", 443),
        _build_connection_payload("tcp", "tcp-2", "192.0.2.11", 80),
        _build_connection_payload("tcp", "tcp-3", "192.0.2.12", 8080),
    ]
    return [Connection.model_validate(p) for p in payloads]


def build_udp_connections(state: SubmissionState) -> list[Connection]:
    """Build the UDP connections response."""
    if not state.has_dynamic_report:
        return []
    payloads = [_build_connection_payload("udp", "udp-1", "192.0.2.13", 53)]
    return [Connection.model_validate(p) for p in payloads]


def build_network_threats(state: SubmissionState) -> list[NetworkThreat]:
    """Build the Suricata network threats response."""
    return [
        NetworkThreat.model_validate(_network_threat_payload(seed))
        for seed in state.network_threats
    ]


_THREAT_PRIORITIES: dict[str, int] = {"high": 1, "medium": 2, "low": 3, "info": 4}


def _network_threat_payload(seed: NetworkThreatSeed) -> dict[str, Any]:
    severity: ThreatSeverity = seed.severity
    app_proto: ThreatAppProto = seed.app_proto.upper()
    return {
        "signature": seed.signature,
        "description": seed.signature,
        "severity": severity,
        "priority": _THREAT_PRIORITIES[seed.severity],
        "protocol": "tcp",
        "ipVersion": 4,
        "appProto": app_proto,
        "sourceIp": _LOCAL_IP,
        "sourcePort": 49712,
        "destinationIp": _C2_IP,
        "destinationPort": 443,
        "timeshiftMs": 500,
        "timeshiftSeconds": 0.5,
        "details": {"sid": 1},
        "tls": None,
        "capture": "decrypted_https" if seed.app_proto == "tls" else None,
    }


def _exfil_request_payloads(state: SubmissionState) -> list[dict[str, Any]]:
    if not state.has_dynamic_report or state.level != "malicious":
        return []
    return [
        {
            "api": "telegram_bot",
            "kind": "send_file",
            "host": "api.telegram.org",
            "method": "POST",
            "apiMethod": "sendDocument",
            "targetId": "123456789",
            "target": "/bot123456789:FAKE-TOKEN-FOR-TESTS/sendDocument",
            "requestBytes": 1051,
            "replyStatus": None,
            "requestCount": 1,
            "capture": "decrypted_https",
            "firstSeenAt": "2026-10-08T15:12:46.875Z",
            "score": 80,
            "level": "malicious",
            "process": None,
            "text": "A file was uploaded to the Telegram bot 123456789.",
        }
    ]


def build_network_exfil_requests(
    state: SubmissionState,
    *,
    page_size: int | None,
    skip: int | None,
) -> list[NetworkExfilRequest]:
    """Build the chat bot and webhook requests response."""
    payloads = _exfil_request_payloads(state)[skip or 0 :]
    if page_size is not None:
        payloads = payloads[:page_size]
    return [NetworkExfilRequest.model_validate(item) for item in payloads]


def _packet_data(payload: bytes) -> dict[str, Any]:
    return {
        "trimmed": False,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "md5": None,
        "sha1": None,
        "ssdeep": None,
        "data": base64.b64encode(payload).decode("ascii"),
    }


def build_http_request_packets(
    state: SubmissionState, request_id: str
) -> NetworkHttpPackets | None:
    """Build the request and response pairs of one HTTP row, or ``None`` for an unknown ID."""
    if request_id not in {row.id for row in build_http_requests(state)}:
        return None
    pairs: list[dict[str, Any]] = [
        {
            "timeshiftMs": 750,
            "timeshiftSeconds": 0.75,
            "url": f"http://{_C2_HOST}/gate.php",
            "method": "POST",
            "destinationIp": _C2_IP,
            "destinationPort": 443,
            "portKnown": True,
            "headers": {"Host": _C2_HOST, "Content-Type": "text/plain"},
            "body": _packet_data(b"bot=fake&token=FAKE-TOKEN-FOR-TESTS"),
            "response": {
                "timeshiftMs": 900,
                "timeshiftSeconds": 0.9,
                "destinationIp": _LOCAL_IP,
                "destinationPort": 49712,
                "headers": {"Content-Type": "text/html"},
                "statusCode": 200,
                "body": None,
            },
        }
    ]
    return NetworkHttpPackets.model_validate(
        {**all_rows(pairs), "truncated": False, "sourceScope": None}
    )


def build_connection_packets(
    state: SubmissionState, protocol: str, connection_id: str
) -> NetworkFlowPackets | None:
    """Build the packets of one TCP or UDP row, or ``None`` when the row is not on the list."""
    rows = build_tcp_connections(state) if protocol == "tcp" else build_udp_connections(state)
    row = next((item for item in rows if item.id == connection_id), None)
    if row is None:
        return None
    return NetworkFlowPackets.model_validate(
        {
            "protocol": protocol,
            "sourceIp": row.source_ip,
            "sourcePort": row.source_port,
            "destinationIp": row.destination_ip,
            "destinationPort": row.destination_port,
            **all_rows(
                [
                    {"type": "send", "data": _packet_data(b"\x16\x03\x01\x00\x01")},
                    {"type": "receive", "data": None},
                ]
            ),
            "truncated": False,
            "sourceScope": None,
        }
    )


def _endpoint_row(
    key: str,
    *,
    ips: list[str],
    ports: list[int],
    protocols: list[str],
    timeshift: float,
    request_count: int = 1,
    alert_count: int = 0,
    max_alert_severity: str | None = None,
    group: str = "sample",
    grade: str | None = "low",
) -> dict[str, Any]:
    is_address = key in ips
    shared = group == "shared"
    return {
        "key": key,
        "host": None if is_address else key,
        "ips": ips,
        "ports": ports,
        "protocols": protocols,
        "source": "sample",
        "firstTimeshiftMs": timeshift,
        "lastTimeshiftMs": timeshift,
        "requestCount": request_count,
        "alertCount": alert_count,
        "maxAlertSeverityLevel": int(max_alert_severity) if max_alert_severity else None,
        "processIds": [],
        "attributionNote": None,
        "group": group,
        "grade": None if shared else grade,
        "reasons": [
            {
                "code": "label_shared_infrastructure" if shared else "contacted",
                "text": "A public DNS service." if shared else "Contacted by the sample.",
                "effect": "lowers" if shared else "raises",
            }
        ],
        "label": "shared_infrastructure" if shared else None,
        "labelDetail": "public_dns" if shared else None,
        "detectionLevel": "malicious" if alert_count else None,
        "patterns": ["beacon"] if request_count > 1 else [],
        "iocId": ioc_row_id("ip" if is_address else "domain", key),
        "rank": 0,
    }


NETWORK_ENDPOINT_SORTS: frozenset[str] = frozenset(
    {"default", "priority", "first_contact", "last_contact"}
)
NETWORK_HOST_GROUPS: frozenset[str] = frozenset({"sample", "shared", "background"})


def _endpoint_rows(state: SubmissionState) -> list[dict[str, Any]]:
    if not state.has_dynamic_report:
        return []
    severities = sorted(_THREAT_PRIORITIES[seed.severity] for seed in state.network_threats)
    rows = [
        _endpoint_row(
            _C2_HOST,
            ips=[_C2_IP],
            ports=[443],
            protocols=["DNS", "HTTP", "TCP"],
            timeshift=500,
            request_count=3,
            alert_count=len(severities),
            max_alert_severity=str(severities[0]) if severities else None,
            grade="high",
        ),
        _endpoint_row(
            "benign.example.com",
            ips=["198.51.100.1"],
            ports=[],
            protocols=["DNS"],
            timeshift=1000,
            group="shared",
        ),
    ]
    for connection in [*build_tcp_connections(state), *build_udp_connections(state)]:
        if connection.destination_ip != _C2_IP:
            rows.append(
                _endpoint_row(
                    connection.destination_ip,
                    ips=[connection.destination_ip],
                    ports=[connection.destination_port],
                    protocols=[connection.protocol.upper()],
                    timeshift=round((connection.timeshift_seconds or 0.0) * 1000),
                )
            )
    priority = sorted(rows, key=lambda row: (row["group"] == "shared", row["firstTimeshiftMs"]))
    for rank, row in enumerate(priority):
        row["rank"] = rank
    return rows


def _host_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    sample = [row for row in rows if row["group"] == "sample"]
    return {
        "hostCount": len(sample),
        "ratedCount": sum(1 for row in sample if row["detectionLevel"] is not None),
        "protocols": sorted({protocol for row in sample for protocol in row["protocols"]})[:4],
        "sharedCount": sum(1 for row in rows if row["group"] == "shared"),
        "backgroundCount": sum(1 for row in rows if row["group"] == "background"),
        "backgroundWithAlerts": sum(
            1 for row in rows if row["group"] == "background" and row["alertCount"]
        ),
        "truncated": False,
    }


def build_network_endpoints(
    state: SubmissionState,
    *,
    page_size: int,
    page: int | None = None,
    sort: str | None = None,
    groups: list[str] | None = None,
) -> NetworkEndpoints:
    """Build one page of the endpoints of the network map. Without ``sort`` they are in the
    Hosts order (``priority``), as on Threat.Zone v3.9.0. The fake API sets ``next``."""
    every_row = _endpoint_rows(state)
    rows = [row for row in every_row if groups is None or row["group"] in groups]
    if sort in (None, "priority"):
        rows.sort(key=lambda row: row["rank"])
    elif sort == "first_contact":
        rows.sort(key=lambda row: row["firstTimeshiftMs"])
    elif sort == "last_contact":
        rows.sort(key=lambda row: row["lastTimeshiftMs"], reverse=True)
    return NetworkEndpoints.model_validate(
        {
            **page_rows(rows, page=page, page_size=page_size, default_size=page_size),
            "truncated": len(rows) > page_size,
            "summary": _host_summary(every_row),
        }
    )


def _host_flow_payloads(state: SubmissionState, host: str) -> list[dict[str, Any]]:
    key = host.lower()
    empty_http: dict[str, Any] = {"methods": [], "samplePaths": []}
    if key == _C2_HOST:
        return [
            {
                "protocol": "tcp",
                "ipVersion": 4,
                "remoteIp": _C2_IP,
                "remotePort": 443,
                "localPort": 49712,
                "count": 1,
                "bytesSent": 1832,
                "bytesReceived": 6120,
                "firstTimeshiftMs": 500,
                "lastTimeshiftMs": 500,
                "processIds": [],
                **empty_http,
            },
            {
                "protocol": "http",
                "ipVersion": 4,
                "remoteIp": _C2_IP,
                "remotePort": 443,
                "localPort": None,
                "count": 1,
                "bytesSent": None,
                "bytesReceived": None,
                "firstTimeshiftMs": 750,
                "lastTimeshiftMs": 750,
                "processIds": [],
                "methods": [{"method": "POST", "count": 1}],
                "samplePaths": [f"http://{_C2_HOST}/gate.php"],
            },
            {
                "protocol": "dns",
                "ipVersion": None,
                "remoteIp": None,
                "remotePort": None,
                "localPort": None,
                "count": 1,
                "bytesSent": None,
                "bytesReceived": None,
                "firstTimeshiftMs": 500,
                "lastTimeshiftMs": 500,
                "processIds": [],
                **empty_http,
            },
        ]
    endpoint = next((row for row in _endpoint_rows(state) if row["key"] == key), None)
    if endpoint is None:
        return []
    protocol = endpoint["protocols"][0].lower()
    is_flow = protocol in ("tcp", "udp")
    return [
        {
            "protocol": protocol,
            "ipVersion": 4 if protocol != "dns" else None,
            "remoteIp": endpoint["ips"][0] if protocol != "dns" else None,
            "remotePort": endpoint["ports"][0] if endpoint["ports"] else None,
            "localPort": 49712 if is_flow else None,
            "count": 1,
            "bytesSent": 1832 if is_flow else None,
            "bytesReceived": 6120 if is_flow else None,
            "firstTimeshiftMs": endpoint["firstTimeshiftMs"],
            "lastTimeshiftMs": endpoint["lastTimeshiftMs"],
            "processIds": [],
            **empty_http,
        }
    ]


def _host_alert_payloads(state: SubmissionState, host: str) -> list[dict[str, Any]]:
    if host.lower() != _C2_HOST:
        return []
    groups: dict[tuple[str, int], int] = {}
    for seed in state.network_threats:
        group = (seed.signature, _THREAT_PRIORITIES[seed.severity])
        groups[group] = groups.get(group, 0) + 1
    ordered = sorted(groups.items(), key=lambda item: item[0][1])
    return [
        {
            "signature": signature,
            "severity": severity,
            "count": count,
            "firstTimeshiftMs": 500,
        }
        for (signature, severity), count in ordered
    ]


def build_network_host_flows(
    state: SubmissionState,
    host: str,
    *,
    first: int,
    offset: int,
    next_link: Callable[[str], str],
) -> NetworkHostFlows:
    """Build one page of the flows of one endpoint. ``offset`` is the decoded cursor.
    ``next_link`` makes the ``next`` link from the cursor of the next page."""
    flows = _host_flow_payloads(state, host)
    page = flows[offset : offset + first]
    end = offset + len(page)
    totals = {"dnsQueries": 0, "httpRequests": 0, "tcpFlows": 0, "udpFlows": 0}
    total_keys = {"dns": "dnsQueries", "http": "httpRequests", "tcp": "tcpFlows", "udp": "udpFlows"}
    for flow in flows:
        totals[total_keys[flow["protocol"]]] += flow["count"]
    return NetworkHostFlows.model_validate(
        {
            "totals": totals,
            "alerts": _host_alert_payloads(state, host),
            "truncated": False,
            "items": page,
            "total": None,
            "page": offset // first + 1,
            "pageSize": first,
            "next": next_link(encode_host_flow_cursor(end)) if end < len(flows) else None,
        }
    )


def encode_host_flow_cursor(offset: int) -> str:
    """Encode a host flow page offset as an opaque cursor."""
    return base64.urlsafe_b64encode(f"hf:{offset}".encode()).decode("ascii").rstrip("=")


def decode_host_flow_cursor(cursor: str) -> int | None:
    """Decode a cursor of ``encode_host_flow_cursor()``. ``None`` when it is not valid."""
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    prefix, _, value = text.partition(":")
    if prefix != "hf" or not value.isdigit():
        return None
    return int(value)


def build_pdf_report_status(state: SubmissionState) -> PdfReportStatus:
    """Build the PDF report status response."""
    if state.current_status() != "completed":
        return PdfReportStatus.model_validate(
            {
                "status": "analysis_in_progress",
                "message": "Please wait for the analysis to finish before generating the PDF report.",
            }
        )
    if not state.pdf_report_ready:
        return PdfReportStatus.model_validate({"status": "queued", "retryAfterSeconds": 3})
    return PdfReportStatus.model_validate({"status": "ready"})


def _ai_level(submission_level: str) -> str:
    """The AI analyst level: the server sends an AI ``benign`` verdict as ``informative``."""
    return "informative" if submission_level == "benign" else submission_level


def build_ai_report(state: SubmissionState) -> AiReport | AiReportPending:
    """Build the AI report: pending until the analysis completes.

    After ``regenerate_ai_report()`` the next read answers ``queued`` once, and
    the read after that returns the report with ``reason == "regenerate"``.
    """
    if state.current_status() != "completed":
        return AiReportPending.model_validate({"status": "waiting_for_analysis"})
    if state.ai_report_queued:
        state.ai_report_queued = False
        return AiReportPending.model_validate({"status": "queued"})
    evidence = {"source": "submission", "ref": state.uuid, "label": "Submission"}
    ai_level = _ai_level(state.level)
    return AiReport.model_validate(
        {
            "status": "completed",
            "level": ai_level,
            "confidence": "high",
            "agreesWithEngine": True,
            "family": None,
            "familyStatus": "none",
            "report": {
                "summary": {
                    "level": ai_level,
                    "confidence": "high",
                    "text": f"The fake AI report for {state.filename}.",
                    "engineVerdict": state.level,
                    "agreesWithEngine": True,
                    "disagreementReason": None,
                },
                "classification": {
                    "family": {"name": None, "status": "none", "evidence": []},
                    "category": "other",
                    "impersonatedBrand": None,
                },
                "iocs": [
                    {
                        "value": seed.value,
                        "kind": seed.type,
                        "status": "confirmed",
                        "reason": "The IoC engine extracted the value.",
                        "evidence": [{"source": "ioc", "ref": seed.value, "label": "IoC"}],
                    }
                    for seed in state.iocs
                ],
                "techniques": [
                    {
                        "id": technique,
                        "name": technique,
                        "tactic": "Execution",
                        "origin": "engine",
                        "confidence": "high",
                        "evidence": [evidence],
                    }
                    for technique in state.mitre_techniques
                ],
                "attackFlow": {
                    "nodes": [
                        {
                            "id": "n1",
                            "kind": "process",
                            "label": state.filename,
                            "phase": "execution",
                            "evidence": evidence,
                        }
                    ],
                    "edges": [],
                },
                "narrative": [
                    {
                        "phase": "execution",
                        "text": f"{state.filename} started.",
                        "evidence": [evidence],
                    }
                ],
                "screenshots": [],
                "engineAgreement": [
                    {"engine": "dynamic", "reported": state.level, "agrees": True, "note": None}
                ],
                "recommendations": [{"kind": "hunting", "text": "Search for the file hash."}],
                "iocReview": None,
            },
            "updatedAt": state.updated_at.isoformat(),
            "reason": state.ai_report_reason,
            "error": None,
            "analysisFinalized": True,
        }
    )


def build_ai_report_regenerate_result() -> AiReportRegenerateResult:
    """Build the 202 answer of the AI report regenerate route."""
    return AiReportRegenerateResult.model_validate(
        {"status": "queued", "message": "AI report regeneration queued"}
    )


def _next_ai_report_quota_reset() -> datetime:
    tomorrow = datetime.now(timezone.utc).date() + timedelta(days=1)
    return datetime.combine(tomorrow, time.min, tzinfo=timezone.utc)


def build_url_analysis_response(state: SubmissionState) -> UrlAnalysisResponse:
    """Build the URL analysis report response."""
    target_url = state.url or "https://example.com"
    payload: dict[str, Any] = {
        "level": state.level,
        "status": state.current_status(),
        "generalInfo": {
            "url": target_url,
            "domain": _domain_from_url(target_url),
            "websiteTitle": "Test Page",
        },
        "screenshot": {"available": state.screenshot_available},
        "ipInfo": {
            "ip": "192.0.2.20",
            "asn": "AS64501",
            "city": "Test City",
            "country": "US",
            "isp": "Test ISP",
            "organization": "Test Org",
        },
        "dnsRecords": [{"type": "A", "records": ["192.0.2.20"]}],
        "whois": {
            "domainName": _domain_from_url(target_url),
            "domainId": None,
            "nameServers": ["ns1.example.com"],
            "creationDate": "2020-01-01",
            "updatedDate": "2024-01-01",
            "expirationDate": "2025-01-01",
            "registrar": "Test Registrar",
            "registrarIanaId": None,
            "email": None,
            "phone": None,
        },
        "sslCertificate": {
            "subject": f"CN={_domain_from_url(target_url)}",
            "issuer": "CN=Fake CA",
            "validFrom": "2026-01-01T00:00:00.000Z",
            "validTo": "2027-01-01T00:00:00.000Z",
            "serialNumber": "0fae1234567890abcdef1234567890ab",
            "fingerprint": "aa:bb:cc:dd:ee:ff:00:11",
        },
        "responseHeaders": {"server": "fake"},
        "downloadedFiles": _url_downloaded_files(state, target_url),
        "threatAnalysis": {
            "blacklist": state.level == "malicious",
            "urlResults": [
                {
                    "id": hashlib.sha256(target_url.encode("utf-8")).hexdigest()[:16],
                    "parentId": None,
                    "hop": 0,
                    "via": "submitted",
                    "redirectStatus": None,
                    "url": target_url,
                    "overview": [
                        {
                            "source": "fake_feed",
                            "sourceLabel": "Fake Feed",
                            "title": "Fake source",
                            "description": state.threat_analysis_summary or "Test verdict",
                            "verdict": state.level,
                        }
                    ],
                    "blacklist": state.level == "malicious",
                    "threatDetails": [],
                    "navigationContext": None,
                }
            ],
        },
        "sitemapUrls": [state.final_url] if state.final_url else [target_url],
        "threatScore": _THREAT_SCORE_BY_LEVEL[state.level],
        "scoreState": "scored",
        "riskBand": _RISK_BAND_BY_LEVEL[state.level],
        "privacyScore": 35,
        "privacyRiskBand": "medium",
        "privacyBreakdown": [
            {
                "factor": "trackers",
                "label": "Third-party trackers",
                "delta": 20,
                "detail": "5 trackers",
            }
        ],
        "impersonationTarget": (
            {
                "brandName": "PayPal",
                "canonicalDomain": "paypal.com",
                "signals": ["favicon_match"],
                "confidence": "high",
            }
            if state.level == "malicious"
            else None
        ),
        "completeness": {
            "measuredSources": ["dns", "tls", "intel"],
            "skippedSources": [] if state.session_active() else ["browser"],
            "unavailableSources": [],
            "browserCollection": "complete" if state.session_active() else None,
            "browserCollectionNote": None,
        },
        "intelDetections": (
            [
                {
                    "source": "urlhaus",
                    "detectionType": "malware_url",
                    "level": "malicious",
                    "details": state.threat_analysis_summary or "listed",
                }
            ]
            if state.level == "malicious"
            else []
        ),
        "metafields": url_metafields(state),
        "scoredAt": state.updated_at.isoformat(),
    }
    return UrlAnalysisResponse.model_validate(payload)


def url_metafields(state: SubmissionState) -> dict[str, dict[str, Any]]:
    """Build the metafield map of a URL run from the options of the create request."""
    entries: dict[str, dict[str, Any]] = {
        key: {"value": value, "label": None} for key, value in state.metafields.items()
    }
    duration = state.session_duration_seconds
    if duration is not None:
        entries["timeout"] = {"value": duration, "label": f"{duration} Seconds"}
    if state.session_device_preset_id is not None:
        entries["device_preset"] = {
            "value": state.session_device_preset_id,
            "label": state.session_device_preset_name,
        }
    if state.session_network_config_id is not None:
        entries["network_config"] = {
            "value": state.session_network_config_id,
            "label": _network_config_name(state.session_network_config_id),
            "source": "submit",
        }
    return entries


def _url_downloaded_files(state: SubmissionState, target_url: str) -> list[dict[str, Any]]:
    """One completed browser download for each stored artifact of the URL run."""
    return [
        {
            "id": f"download-{artifact_id}",
            "artifactId": artifact_id,
            "filename": f"download-{index + 1}.exe",
            "detectedType": "exe",
            "mimeType": "application/vnd.microsoft.portable-executable",
            "sizeBytes": len(b"FAKE-ARTIFACT-BYTES"),
            "receivedBytes": None,
            "sha256": hashlib.sha256(artifact_id.encode("utf-8")).hexdigest(),
            "sourceUrl": f"{target_url.rstrip('/')}/download-{index + 1}.exe",
            "initiator": "navigation",
            "state": "completed",
            "limitReason": None,
            "capturedAt": state.created_at.isoformat(),
            "suggestedFilename": f"download-{index + 1}.exe",
            "frameUrl": target_url,
            "capturedBy": "browser",
            "childSubmissionUuid": None,
        }
        for index, artifact_id in enumerate(state.artifact_ids)
    ]


_THREAT_SCORE_BY_LEVEL: dict[str, int] = {
    "unknown": 0,
    "benign": 5,
    "suspicious": 45,
    "malicious": 88,
}

_RISK_BAND_BY_LEVEL: dict[str, str] = {
    "unknown": "minimal",
    "benign": "minimal",
    "suspicious": "medium",
    "malicious": "high",
}


FAKE_ANALYSIS_SECONDS = 300
FAKE_EXTENSION_SECONDS = 300
FAKE_EXTENSIONS_MAX = 3


def build_dynamic_session(state: SubmissionState, *, can_open_live_view: bool) -> DynamicSession:
    """Build the live sandbox view state of a file submission.

    The view is ``running`` only while the dynamic report is ``in_progress``, as on the real
    API. The link token is derived from the submission UUID and never equals it. The real API
    makes a random token for each run.
    """
    if not dynamic_session_running(state):
        return DynamicSession.model_validate(
            {"state": "unavailable", "vncAvailable": False, "link": None, "expiresAt": None}
        )
    token = uuid.uuid5(uuid.NAMESPACE_URL, f"fake-vnc-token:{state.uuid}")
    expires_at = _dynamic_session_expires_at(state)
    remaining = (expires_at - datetime.now(timezone.utc)).total_seconds()
    return DynamicSession.model_validate(
        {
            "state": "running",
            "vncAvailable": True,
            "link": f"wss://fake.threat.zone/cloudvnc?token={token}"
            if can_open_live_view
            else None,
            "expiresAt": expires_at,
            "remainingSeconds": max(0, int(remaining)),
            "extensionsUsed": state.dynamic_extensions_used,
            "extensionsMax": FAKE_EXTENSIONS_MAX,
        }
    )


def dynamic_report_in_progress(state: SubmissionState) -> bool:
    """True while the dynamic report is ``in_progress``."""
    return state.has_dynamic_report and state.report_status_for("dynamic") == "in_progress"


def dynamic_session_running(state: SubmissionState) -> bool:
    """True while the dynamic report is ``in_progress`` and the VM was not stopped."""
    return dynamic_report_in_progress(state) and state.dynamic_session_stopped_at is None


def _dynamic_session_expires_at(state: SubmissionState) -> datetime:
    return state.created_at + timedelta(
        seconds=FAKE_ANALYSIS_SECONDS + state.dynamic_extensions_used * FAKE_EXTENSION_SECONDS
    )


def _session_state(*, state_value: str, expires_at: datetime, extensions_used: int) -> SessionState:
    seconds = (
        0
        if state_value == "stopped"
        else max(0, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    )
    return SessionState.model_validate(
        {
            "state": state_value,
            "expiresAt": expires_at,
            "remainingSeconds": seconds,
            "extensionsUsed": extensions_used,
            "extensionsMax": FAKE_EXTENSIONS_MAX,
        }
    )


def build_dynamic_session_state(state: SubmissionState) -> SessionState:
    """Build the body that the dynamic session extend and stop routes answer."""
    stopped_at = state.dynamic_session_stopped_at
    return _session_state(
        state_value="running" if stopped_at is None else "stopped",
        expires_at=stopped_at if stopped_at is not None else _dynamic_session_expires_at(state),
        extensions_used=state.dynamic_extensions_used,
    )


def build_url_session_state(state: SubmissionState) -> SessionState:
    """Build the body that the URL session extend route answers."""
    return _session_state(
        state_value="running",
        expires_at=_url_session_expires_at(state),
        extensions_used=state.session_extensions_used,
    )


def _url_session_expires_at(state: SubmissionState) -> datetime:
    duration = (state.session_duration_seconds or 120) + (
        state.session_extensions_used * FAKE_EXTENSION_SECONDS
    )
    return state.created_at + timedelta(seconds=duration)


def build_url_analysis_session(state: SubmissionState) -> UrlAnalysisSession:
    """Build the interactive browser session state for a URL submission."""
    active = state.session_active()
    stopped_at = state.session_stop_requested_at
    live = active and stopped_at is None
    started_at = state.created_at
    expires_at = stopped_at if stopped_at is not None else _url_session_expires_at(state)
    payload: dict[str, Any] = {
        "state": ("running" if live else "finished") if active else "unavailable",
        "collectionStatus": ("collecting" if live else "completed") if active else "unavailable",
        "recordingStatus": ("recording" if live else "available") if active else "unavailable",
        "queuePosition": None,
        "queueReason": None,
        "vncAvailable": live,
        "reportAvailable": state.current_status() == "completed",
        "startedAt": started_at if active else None,
        "readyAt": started_at + timedelta(seconds=4) if active else None,
        "expiresAt": expires_at if active else None,
        "finishedAt": stopped_at if active else None,
        "failureCode": None,
        "extensionsUsed": state.session_extensions_used,
        "extensionsMax": FAKE_EXTENSIONS_MAX,
        "stopRequestedAt": stopped_at if active else None,
        "metafields": url_metafields(state),
        "link": (f"wss://fake.threat.zone/vnc/{state.uuid}?token=fake-session-token")
        if live
        else None,
        "expired": not live,
        "navigations": [{"url": state.url or "https://example.com", "committedAt": started_at}]
        if active
        else [],
        "analystActions": [],
    }
    return UrlAnalysisSession.model_validate(payload)


def build_similar_url_analyses(state: SubmissionState) -> list[SimilarUrlAnalysis]:
    """Build the pages of other URL analyses with the same page fingerprints."""
    host = _domain_from_url(state.url or "https://example.com")
    return [
        SimilarUrlAnalysis.model_validate(
            {
                "submissionUuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"similar:{state.uuid}:{n}")),
                "host": host,
                "level": state.level,
                "scoredAt": state.created_at - timedelta(days=n + 1),
                "matchedDimensions": ["dom", "favicon"] if n == 0 else ["title"],
            }
        )
        for n in range(2)
    ]


def build_url_analysis_session_stop(
    *, expires_at: datetime, already_ending: bool
) -> UrlAnalysisSessionStop:
    """Build the result of a stop request for the interactive browser session."""
    message = (
        "Interactive browser session is already ending"
        if already_ending
        else "Interactive browser session stop requested"
    )
    return UrlAnalysisSessionStop.model_validate(
        {"message": message, "expiresAt": expires_at, "alreadyEnding": already_ending}
    )


def _network_config_name(config_id: str | None) -> str | None:
    if config_id is None:
        return None
    for item in build_network_configs().items:
        if item.id == config_id:
            return item.name
    return None


URL_SCORE_EVIDENCE_TEXT_LIMIT = 8192
URL_BROWSER_PUBLIC_SECTIONS: tuple[str, ...] = ("overview", "findings", "tls", "network-summary")
_URL_BROWSER_NETWORK_SUMMARY_FIELDS: tuple[str, ...] = ("redirects", "domainTable", "ipTable")
FAKE_BROWSER_COOKIE_VALUE = "fake-session-cookie-value"
FAKE_BROWSER_BODY_TEXT = "<html>fake response body</html>"


def url_analysis_job_id(state: SubmissionState) -> str:
    """Return the job ID of the current URL analysis run. A restart starts a new run."""
    seed = f"url-job::{state.uuid}::{state.report_restarts}"
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:24]


def url_analysis_scored_at(state: SubmissionState) -> str:
    """Return the scoring time of the current run as the API writes it."""
    return state.updated_at.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def url_score_revision(state: SubmissionState) -> str:
    """Return the revision of the current score explanation: 32 hex characters of a hash of
    the run and its scoring time."""
    seed = f"{url_analysis_job_id(state)}:{url_analysis_scored_at(state)}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _browser_manifest_hash(state: SubmissionState) -> str:
    return _deterministic_hex(f"url-browser::{url_analysis_job_id(state)}")


def _deterministic_hex(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _url_score_evidence_values(state: SubmissionState) -> dict[tuple[str, str], dict[str, Any]]:
    target_url = state.url or "https://example.com"
    values: dict[tuple[str, str], dict[str, Any]] = {
        ("domain-age", "whois"): {
            "domainName": _domain_from_url(target_url),
            "registrar": "Test Registrar",
            "creationDate": "2020-01-01",
        },
    }
    if state.level == "malicious":
        values[("intel-hit", "intel-urlhaus")] = {
            "source": "urlhaus",
            "detectionType": "malware_url",
            "level": "malicious",
        }
    return values


def _url_score_indicators(state: SubmissionState) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = [
        {
            "id": "domain-age",
            "source": "whois",
            "family": "reputation",
            "title": "Domain age",
            "reason": "The domain was registered before the analysis.",
            "availability": "measured",
            "confidence": "high",
            "disposition": "contributing",
            "evidenceRefs": [
                {"kind": "report", "id": "whois", "available": True, "label": "WHOIS record"}
            ],
            "evidence": [
                {
                    "kind": "observed",
                    "label": "Domain age",
                    "value": "3 days",
                    "ref": {
                        "kind": "report",
                        "id": "whois",
                        "available": True,
                        "label": "WHOIS record",
                    },
                }
            ],
            "evidenceTotal": 1,
        }
    ]
    if state.level == "malicious":
        indicators.append(
            {
                "id": "intel-hit",
                "source": "intel",
                "family": "intel",
                "title": "Threat intelligence hit",
                "reason": "URLhaus lists the URL.",
                "availability": "measured",
                "confidence": "high",
                "disposition": "contributing",
                "evidenceRefs": [
                    {"kind": "intel", "id": "intel-urlhaus", "available": True},
                    {"kind": "network", "id": "net-0", "available": False},
                ],
                "evidence": [
                    {
                        "kind": "observed",
                        "label": "Listed URL",
                        "value": state.url or "",
                        "ref": {
                            "kind": "intel",
                            "id": "intel-urlhaus",
                            "available": True,
                            "label": "Malware URL feed entry",
                        },
                    },
                    {
                        "kind": "would_confirm",
                        "label": "Engine verdict of the download",
                        "value": "Not measured",
                        "ref": None,
                    },
                ],
                "evidenceTotal": 2,
            }
        )
    return indicators


def build_url_analysis_indicators(
    state: SubmissionState, dispositions: frozenset[str] | None = None
) -> UrlAnalysisIndicators:
    """Build the URL score explanation. A run that is not complete reports ``pending``.
    ``dispositions`` keeps only the indicators with these dispositions."""
    return UrlAnalysisIndicators.model_validate(
        url_analysis_indicators_payload(state, dispositions)
    )


def url_analysis_indicators_payload(
    state: SubmissionState, dispositions: frozenset[str] | None = None
) -> dict[str, Any]:
    """The JSON body of the URL score explanation. ``scoredAt`` is the stored text, so the
    evidence route can compare it character by character."""
    if state.current_status() != "completed":
        return {"state": "pending", "unavailableReason": None, "snapshot": None}
    score = _THREAT_SCORE_BY_LEVEL[state.level]
    indicators = [
        indicator
        for indicator in _url_score_indicators(state)
        if dispositions is None or indicator["disposition"] in dispositions
    ]
    payload: dict[str, Any] = {
        "state": "available",
        "unavailableReason": None,
        "snapshot": {
            "revision": url_score_revision(state),
            "scoredAt": url_analysis_scored_at(state),
            "browserSnapshot": {"manifestHash": _browser_manifest_hash(state)},
            "threatScore": score,
            "verdict": state.level,
            "indicators": indicators,
            "aggregation": {
                "highScore": score,
                "heuristicScore": 0,
                "reputationCredits": [],
                "creditScope": "heuristic",
                "effectiveCredit": 0,
                "scoreBeforeClamp": score,
                "scoreAfterClamp": score,
                "roundingAdjustment": 0,
                "impersonationFloorAdjustment": 0,
            },
            "verdictAdjustments": [],
        },
    }
    return payload


def url_score_evidence_ref_available(
    state: SubmissionState, indicator_id: str, reference_id: str
) -> bool | None:
    """Return the ``available`` flag of the reference, or None when the reference is unknown."""
    for indicator in _url_score_indicators(state):
        if indicator["id"] != indicator_id:
            continue
        for ref in indicator["evidenceRefs"]:
            if ref["id"] == reference_id:
                return bool(ref["available"])
    return None


def build_url_analysis_indicator_evidence(
    state: SubmissionState, indicator_id: str, reference_id: str
) -> UrlAnalysisIndicatorEvidence:
    """Build one evidence item as pretty-printed JSON, cut at the API text limit."""
    value = _url_score_evidence_values(state).get((indicator_id, reference_id))
    if value is None:
        return UrlAnalysisIndicatorEvidence.model_validate(
            {"state": "unavailable", "text": None, "truncated": False}
        )
    text = json.dumps(value, indent=2)
    return UrlAnalysisIndicatorEvidence.model_validate(
        {
            "state": "available",
            "text": text[:URL_SCORE_EVIDENCE_TEXT_LIMIT],
            "truncated": len(text) > URL_SCORE_EVIDENCE_TEXT_LIMIT,
        }
    )


def _url_browser_stored_sections(state: SubmissionState) -> dict[str, dict[str, Any]]:
    target_url = state.final_url or state.url or "https://example.com"
    domain = _domain_from_url(target_url)
    return {
        "overview": {
            "finalUrl": target_url,
            "pageTitle": "Test Page",
            "stats": {"requests": 3, "domains": 1},
            "technologies": [],
        },
        "findings": {"securityFindings": [], "jsFindings": [], "browserChecks": []},
        "tls": {"tls": {"protocol": "TLS 1.3", "issuer": "Fake CA", "sanList": [domain]}},
        "network-summary": {
            "redirects": [
                {
                    "fromUrl": f"http://{domain}/",
                    "toUrl": target_url,
                    "status": 301,
                    "method": "GET",
                }
            ],
            "domainTable": [
                {
                    "domain": domain,
                    "requests": 3,
                    "bytes": 1200,
                    "ips": ["192.0.2.20"],
                    "isThirdParty": False,
                    "isTracker": False,
                }
            ],
            "ipTable": [
                {
                    "ip": "192.0.2.20",
                    "requests": 3,
                    "bytes": 1200,
                    "domains": [domain],
                    "country": None,
                    "countryCode": None,
                    "org": None,
                }
            ],
            "entries": [
                {
                    "url": target_url,
                    "responseBody": FAKE_BROWSER_BODY_TEXT,
                    "requestHeaders": {"cookie": f"sid={FAKE_BROWSER_COOKIE_VALUE}"},
                }
            ],
            "cookies": [{"name": "sid", "value": FAKE_BROWSER_COOKIE_VALUE}],
        },
    }


def build_url_analysis_browser_section(
    state: SubmissionState, section: str
) -> UrlAnalysisBrowserSection:
    """Build one approved browser section. ``network-summary`` keeps only the summary tables."""
    data = _url_browser_stored_sections(state)[section]
    if section == "network-summary":
        data = {
            field_name: data.get(field_name, [])
            for field_name in _URL_BROWSER_NETWORK_SUMMARY_FIELDS
        }
    return UrlAnalysisBrowserSection.model_validate(
        {
            "section": section,
            "manifestHash": _browser_manifest_hash(state),
            "updatedAt": state.updated_at,
            "data": data,
        }
    )


def build_message(text: str) -> Message:
    """Build a one-line acknowledgement returned by an action endpoint."""
    return Message.model_validate({"message": text})


DEVICE_PRESETS: list[dict[str, Any]] = [
    {
        "value": "68b0000000000000000000a2",
        "name": "Desktop",
        "category": "desktop",
        "baseKey": "desktop-chrome",
        "default": True,
        "accessible": True,
    },
    {
        "value": "68b0000000000000000000a1",
        "name": "iPhone 15 Pro",
        "category": "mobile",
        "baseKey": "iphone-15-pro",
        "default": False,
        "accessible": True,
    },
]


def build_device_presets() -> list[DevicePresetOption]:
    """Build the device-preset catalog served by /config/device-presets."""
    return [DevicePresetOption.model_validate(item) for item in DEVICE_PRESETS]


def device_preset_name_for(preset_id: str | None) -> str | None:
    """Resolve a device-preset id to its display name."""
    return _device_preset_field(preset_id, "name")


def _device_preset_field(preset_id: str | None, key: str) -> str | None:
    if preset_id is None:
        return None
    for item in DEVICE_PRESETS:
        if item["value"] == preset_id:
            return str(item[key])
    return None


def _domain_from_url(url: str) -> str:
    stripped = url.split("://", 1)[-1]
    return stripped.split("/", 1)[0]


def build_media_files(state: SubmissionState, source: str | None = None) -> list[MediaFile]:
    """Build the list of available media files for a submission."""
    query = f"?source={source}" if source is not None else ""
    return [
        MediaFile.model_validate(
            {
                "id": mid,
                "name": f"{mid}.png",
                "sizeBytes": 68,
                "kind": "screenshot",
                "downloadLink": f"/public-api/submissions/{state.uuid}/media/{mid}{query}",
                "url": state.url if state.type == "url" else None,
                "ordinal": index + 1 if state.type == "url" else None,
            }
        )
        for index, mid in enumerate(state.media_ids)
    ]


def build_quota() -> Quota:
    """Build a stable ``Quota`` payload for the /quota endpoint."""
    payload: dict[str, Any] = {
        "period": "2026-12",
        "resetsAt": "2027-01-01T00:00:00.000Z",
        "groups": [
            {
                "group": "create",
                "monthly": {"limit": 500, "used": 412, "remaining": 88},
                "perMinute": {"limit": 30},
            },
            {
                "group": "status",
                "monthly": {"limit": -1, "used": 9120, "remaining": -1},
                "perMinute": {"limit": 600},
            },
            {
                "group": "read",
                "monthly": {"limit": 10000, "used": 2310, "remaining": 7690},
                "perMinute": {"limit": 600},
            },
            {
                "group": "list_search",
                "monthly": {"limit": 1000, "used": 87, "remaining": 913},
                "perMinute": {"limit": 60},
            },
            {
                "group": "download",
                "monthly": {"limit": 1000, "used": 0, "remaining": 1000},
                "perMinute": {"limit": 60},
            },
            {"group": "free", "monthly": None, "perMinute": {"limit": 120}},
        ],
    }
    return Quota.model_validate(payload)


def build_user_info() -> UserInfo:
    """Build a stable ``UserInfo`` payload for the /me endpoint."""
    payload: dict[str, Any] = {
        "userInfo": {
            "email": "test@example.com",
            "fullName": "Test User",
            "workspace": {
                "name": "Test Workspace",
                "alias": "test-workspace",
                "private": False,
                "type": "organization",
            },
            "limitsCount": {
                "apiRequestCount": 0,
                "dailySubmissionCount": 0,
                "concurrentSubmissionCount": 0,
                "aiReportCount": 0,
                "aiReportResetsAt": _next_ai_report_quota_reset().isoformat(),
            },
        },
        "plan": {
            "planName": "Enterprise",
            "startsAt": "2024-01-01T00:00:00.000Z",
            "endsAt": "2099-01-01T00:00:00.000Z",
            "subsTime": "monthly",
            "fileLimits": {
                "extensions": ["exe", "dll", "pdf"],
                "fileSizeBytes": 104857600,
            },
            "submissionLimits": {
                "apiLimit": 1000,
                "dailyLimit": 100,
                "concurrentLimit": 10,
                "aiReportLimit": 20,
            },
            "permissions": {
                "downloadSample": True,
                "htmlReport": True,
                "stixReport": True,
                "pdfReport": True,
                "downloadReport": True,
                "aiReport": True,
                "urlDownload": True,
            },
        },
        "modules": [
            {
                "moduleName": "csi",
                "startsAt": "2024-01-01T00:00:00.000Z",
                "endsAt": "2099-01-01T00:00:00.000Z",
            }
        ],
    }
    return UserInfo.model_validate(payload)


def build_metafields() -> Metafields:
    """Build a stable Metafields payload for /config/metafields."""
    sandbox_options: list[dict[str, Any]] = [
        {
            "key": "timeout",
            "label": "Timeout",
            "description": "Analysis timeout in seconds",
            "shortDescription": "Analysis timeout in seconds",
            "longDescription": None,
            "type": "number",
            "default": 120,
            "active": True,
            "accessible": True,
            "options": None,
        },
        {
            "key": "internet_connection",
            "label": "Internet Connection",
            "description": "Allow internet connection",
            "type": "boolean",
            "default": True,
            "active": True,
            "accessible": True,
            "options": None,
        },
    ]
    static_options: list[dict[str, Any]] = [
        {
            "key": "deep_scan",
            "label": "Deep Scan",
            "description": "Enable deep static scan",
            "type": "boolean",
            "default": False,
            "active": True,
            "accessible": True,
            "options": None,
        }
    ]
    return Metafields.model_validate(
        {
            "sandbox": sandbox_options,
            "static": static_options,
            "cdr": [],
            "url_analysis": [],
            "open_in_browser": [],
        }
    )


def build_metafields_for(scan_type: str) -> list[MetafieldOption]:
    """Build the metafields for a single scan type."""
    metafields = build_metafields()
    mapping: dict[str, list[MetafieldOption]] = {
        "sandbox": metafields.sandbox,
        "static": metafields.static,
        "cdr": metafields.cdr,
        "url_analysis": metafields.url_analysis,
        "open_in_browser": metafields.open_in_browser,
    }
    return mapping.get(scan_type, [])


def build_environments() -> list[EnvironmentOption]:
    """Build the available sandbox environments."""
    items: list[dict[str, Any]] = [
        {
            "key": "w10_64",
            "name": "Windows 10 x64",
            "platform": "windows",
            "default": True,
            "active": True,
            "accessible": True,
            "formats": ["dynamic"],
            "architecture": "x64",
            "defaultFor": ["dynamic"],
        },
        {
            "key": "w11_64",
            "name": "Windows 11 x64",
            "platform": "windows",
            "default": False,
            "active": True,
            "accessible": True,
            "formats": ["dynamic"],
            "architecture": "x64",
            "defaultFor": [],
        },
        {
            "key": "ub22",
            "name": "Ubuntu 22.04",
            "platform": "linux",
            "default": False,
            "active": True,
            "accessible": True,
            "formats": ["dynamic"],
            "architecture": "x64",
            "defaultFor": [],
        },
    ]
    return [EnvironmentOption.model_validate(item) for item in items]


def build_network_configs() -> NetworkConfigListResponse:
    """Build the workspace's available network configurations."""
    return NetworkConfigListResponse.model_validate(
        all_rows(
            [
                {
                    "id": "cfg1",
                    "name": "Corp Proxy",
                    "type": "proxy",
                    "protocol": "socks5",
                    "host": "1.2.3.4",
                    "port": 1080,
                    "username": "u",
                    "hasConfigFile": False,
                    "createdAt": "2026-06-01T00:00:00.000Z",
                    "updatedAt": "2026-06-01T00:00:00.000Z",
                }
            ]
        )
    )


_SCORE_BY_LEVEL: dict[str, int] = {"malicious": 92, "suspicious": 45, "benign": 5, "unknown": 0}


def _verdict_summary(level: str, score: int) -> str:
    return f"Rated {level} ({score}/100): the sample connected to a remote host."


def build_verdict(state: SubmissionState) -> Verdict:
    """Build the Windows V2 verdict narrative and story of a dynamic report."""
    level = state.level
    score = _SCORE_BY_LEVEL[level]
    return Verdict.model_validate(
        {
            "score": score,
            "level": level,
            "summary": _verdict_summary(level, score),
            "narrative": {
                "sequence": [
                    {
                        "seq": 3,
                        "tOffsetSeconds": 1.2,
                        "process": {
                            "pid": 1508,
                            "pidGen": None,
                            "name": "malware.exe",
                            "image": None,
                            "cwd": None,
                        },
                        "text": "Connected to 192.0.2.10:443.",
                    }
                ],
                "decisive": [
                    {
                        "source": "policy:win.network.c2_policy",
                        "indicatorId": "ind-0",
                        "text": "Remote connection.",
                    }
                ],
                "notObserved": ["no persistence request"],
                "wouldRaise": ["an upload of collected data"],
                "wouldLower": [],
                "coverageNote": None,
            },
            "story": {
                "summary": ["malware.exe connected to 192.0.2.10:443."],
                "truncated": False,
                "headline": {
                    "text": "malware.exe connected to a remote host",
                    "parts": [{"type": "process", "value": "malware.exe"}],
                },
                "steps": [
                    {
                        "tOffsetSeconds": 1.5,
                        "process": {
                            "pid": 1508,
                            "pidGen": None,
                            "name": "malware.exe",
                            "image": None,
                            "cwd": None,
                        },
                        "category": "network",
                        "text": "Connected to 192.0.2.10:443.",
                        "count": 3,
                        "evidenceSeqs": [12, 13],
                        "key": True,
                        "parts": [
                            {"type": "text", "value": "Connected to "},
                            {"type": "constant", "value": "192.0.2.10:443"},
                        ],
                        "command": "C:\\Users\\test\\malware.exe --connect 192.0.2.10",
                    }
                ],
            },
        }
    )


def build_run_notes(state: SubmissionState) -> RunNotes:
    """Build the run notes of a dynamic report. The Java output is the full stored text."""
    return RunNotes.model_validate(
        {
            "javaOutput": {
                "summary": "The Java program stopped with an uncaught exception: no config",
                "error": "java.lang.IllegalStateException: no config",
                "cause": None,
                "text": (
                    "Starting loader\nbot token 123456:ABCDEF\n"
                    'Exception in thread "main" java.lang.IllegalStateException: no config\n'
                ),
                "sizeBytes": 96,
                "truncated": False,
            },
            "analysisCutShort": {
                "basis": "unfinished_download",
                "endedAtSeconds": 540,
                "requestedWindowSeconds": 540,
                "text": "The analysis window ended while the sample was still downloading.",
                "transfer": {
                    "url": "cdn.example.com/payload.bin",
                    "receivedBytes": 1048576,
                    "declaredBytes": 4194304,
                },
            },
            "networkNotes": [
                {
                    "code": "outgoing_mail_refused",
                    "text": "The sandbox network refused 3 outgoing mail connections.",
                }
            ],
            "submissionHints": [],
            "runNotes": [
                {
                    "code": "sample_exited_early",
                    "text": "The submitted program exited on its own 1.1 s after it started.",
                    "atSeconds": 0.0,
                    "untilSeconds": 1.1,
                }
            ],
            "dumpCollectorEnabled": bool(state.metafields.get("dump_collector", False)),
            "humanSimulation": {
                "on": True,
                "identity": {
                    "name": "Jane Doe",
                    "email": "jane.doe@example.com",
                    "password": "Summer2025!",
                    "culture": "en-US",
                },
                "extensionSeconds": 60,
                "loginDetection": "https+local",
                "pointerMoves": 18,
                "actions": [
                    {
                        "code": "login_form_filled",
                        "text": "Human Simulation typed the identity into a login page.",
                        "atSeconds": 11.2,
                    }
                ],
            },
        }
    )


IOC_EXPORT_FORMATS: frozenset[str] = frozenset({"csv", "text", "stix", "misp"})
_IOC_EXPORT_TYPES: tuple[str, ...] = ("ip", "domain", "url", "sha256")


@dataclass(frozen=True)
class IocExportFile:
    """One IoC export file of the fake download route."""

    content: bytes
    content_type: str
    filename: str


@dataclass(frozen=True)
class IocExportFilter:
    """The ``/download/iocs`` filters that the fake API applies."""

    types: list[str] | None = None
    artifacts: list[str] | None = None
    search: str | None = None


def _ioc_export_rows(
    state: SubmissionState, export_filter: IocExportFilter | None = None
) -> list[tuple[str, str]]:
    export_filter = export_filter or IocExportFilter()
    rows: list[tuple[str, str]] = []
    for seed in state.iocs:
        ioc_type = seed.type.lower()
        row = (ioc_type, seed.value)
        if ioc_type not in _IOC_EXPORT_TYPES or row in rows:
            continue
        row_type = "file" if ioc_type in _HASH_IOC_TYPES else ioc_type
        if export_filter.types is not None and row_type not in export_filter.types:
            continue
        if export_filter.artifacts is not None and not (
            state.artifact_ids and state.artifact_ids[0] in export_filter.artifacts
        ):
            continue
        if export_filter.search is not None and export_filter.search.lower() not in (
            seed.value.lower()
        ):
            continue
        rows.append(row)
    return rows


def _defang(ioc_type: str, value: str) -> str:
    if ioc_type == "sha256":
        return value
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


def build_ioc_export(
    state: SubmissionState, export_format: str, export_filter: IocExportFilter | None = None
) -> IocExportFile:
    """Build the IoC export file in one of the four formats."""
    rows = _ioc_export_rows(state, export_filter)
    if export_format == "csv":
        lines = ["type,value,defanged,sources"]
        lines += [f"{kind},{value},{_defang(kind, value)},dynamic" for kind, value in rows]
        return IocExportFile(
            content=("\n".join(lines) + "\n").encode("utf-8"),
            content_type="text/csv; charset=utf-8",
            filename=f"threatzone_iocs_{state.uuid}.csv",
        )
    if export_format == "text":
        text = "".join(f"{_defang(kind, value)}\n" for kind, value in rows)
        return IocExportFile(
            content=text.encode("utf-8"),
            content_type="text/plain; charset=utf-8",
            filename=f"threatzone_iocs_{state.uuid}.txt",
        )
    if export_format == "stix":
        bundle = {
            "type": "bundle",
            "id": f"bundle--{state.uuid}",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{_deterministic_hex(f'{state.uuid}:{kind}:{value}')[:32]}",
                    "pattern_type": "stix",
                    "pattern": f"[{kind}:value = '{value}']",
                }
                for kind, value in rows
            ],
        }
        return IocExportFile(
            content=json.dumps(bundle).encode("utf-8"),
            content_type="application/json",
            filename=f"threatzone_iocs_stix-2.1_{state.uuid}.json",
        )
    event = {
        "Event": {
            "uuid": state.uuid,
            "info": f"Threat.Zone IoCs of {state.uuid}",
            "Attribute": [
                {"type": "ip-dst" if kind == "ip" else kind, "value": value} for kind, value in rows
            ],
        }
    }
    return IocExportFile(
        content=json.dumps(event).encode("utf-8"),
        content_type="application/json",
        filename=f"threatzone_iocs_misp_{state.uuid}.json",
    )


FAKE_SERVICE_BUILD = "fake-build"
FAKE_API_VERSION = "3.9.6"


def build_api_version() -> ApiVersion:
    """Build the ``GET /version`` response."""
    return ApiVersion.model_validate(
        {"version": FAKE_SERVICE_BUILD, "apiVersion": FAKE_API_VERSION}
    )

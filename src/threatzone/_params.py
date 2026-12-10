"""Query parameter builders that the sync and async clients share."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from .types import (
    AiReportStatusFilter,
    ArchivePart,
    NetworkAttributionFilter,
    ReportStatusFilter,
    ReportTypeFilter,
    SortOrder,
    SubmissionScopeFilter,
    SubmissionSort,
    SubmissionTypeFilter,
)


def _join(name: str, values: Sequence[int | str] | None) -> str | None:
    if values is None:
        return None
    if not values:
        raise ValueError(f"{name} must not be empty. Pass None to leave out the filter.")
    if isinstance(values, str):
        return values
    return ",".join(str(value) for value in values)


def _field_value(key: str, value: str | Sequence[str]) -> str | list[str]:
    if isinstance(value, str):
        return value
    if not value:
        raise ValueError(f"fields[{key!r}] must not be empty. Leave out the key instead.")
    return list(value)


def behaviour_filter_params(
    *,
    event_ids: Sequence[int] | None,
    pids: Sequence[int] | None,
    parent_pids: Sequence[int] | None,
    types: Sequence[str] | None,
    operations: Sequence[str] | None,
    statuses: Sequence[str] | None,
    process_name_contains: str | None,
    from_timestamp: float | None,
    to_timestamp: float | None,
    syscall_line_from: int | None,
    syscall_line_to: int | None,
    fields: Mapping[str, str | Sequence[str]] | None,
) -> dict[str, Any]:
    """Build the behaviour index filter parameters. Unset filters are left out."""
    params: dict[str, Any] = {
        "eventIds": _join("event_ids", event_ids),
        "pids": _join("pids", pids),
        "parentPids": _join("parent_pids", parent_pids),
        "types": _join("types", types),
        "operations": _join("operations", operations),
        "statuses": _join("statuses", statuses),
        "processNameContains": process_name_contains,
        "fromTimestamp": from_timestamp,
        "toTimestamp": to_timestamp,
        "syscallLineFrom": syscall_line_from,
        "syscallLineTo": syscall_line_to,
    }
    for key, value in (fields or {}).items():
        params[f"field.{key}"] = _field_value(key, value)
    return {name: value for name, value in params.items() if value is not None}


def syscall_search_params(
    *,
    search: str,
    pids: Sequence[int] | None,
    failed_only: bool | None,
    apis: Sequence[str] | None,
    after_line: int | None,
    page: int | None,
    page_size: int | None,
) -> dict[str, Any]:
    """Build the syscall search parameters. Unset parameters are left out."""
    params: dict[str, Any] = {
        "search": search,
        "pids": _join("pids", pids),
        "failedOnly": None if failed_only is None else str(failed_only).lower(),
        "apis": _join("apis", apis),
        "afterLine": after_line,
        "page": page,
        "pageSize": page_size,
    }
    return {name: value for name, value in params.items() if value is not None}


def behaviour_match_params(texts: str | Sequence[str]) -> dict[str, Any]:
    """Build the behaviour match parameters. Each text is one ``search`` parameter."""
    values = [texts] if isinstance(texts, str) else list(texts)
    if not values:
        raise ValueError("texts must not be empty.")
    return {"search": values}


def _bool(value: bool | None) -> str | None:
    return None if value is None else str(value).lower()


def _repeat(name: str, values: Sequence[str] | None) -> list[str] | None:
    if values is None:
        return None
    if not values:
        raise ValueError(f"{name} must not be empty. Pass None to leave out the filter.")
    if isinstance(values, str):
        return [values]
    return list(values)


def _drop_unset(params: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in params.items() if value is not None}


def indicator_params(
    *,
    level: str | None,
    category: str | None,
    pid: int | None,
    attack_code: str | None,
    in_verdict_chain: bool | None,
    page: int | None,
    page_size: int | None,
) -> dict[str, Any]:
    """Build the ``/indicators`` parameters. Unset parameters are left out."""
    return _drop_unset(
        {
            "level": level,
            "category": category,
            "pid": pid,
            "attackCode": attack_code,
            "inVerdictChain": _bool(in_verdict_chain),
            "page": page,
            "pageSize": page_size,
        }
    )


def ioc_params(
    *,
    types: Sequence[str] | None,
    tier: str | None,
    source: Sequence[str] | None,
    grade: Sequence[str] | None,
    exported: bool | None,
    labelled: str | None,
    group: str | None,
    sort: str | None,
    artifacts: Sequence[str] | None,
    pid: int | None,
    search: str | None,
    page: int | None,
    page_size: int | None,
) -> dict[str, Any]:
    """Build the ``/iocs`` parameters. Unset parameters are left out."""
    return _drop_unset(
        {
            "types": _repeat("types", types),
            "tier": tier,
            "source": _join("source", source),
            "grade": _join("grade", grade),
            "exported": _bool(exported),
            "labelled": labelled,
            "group": group,
            "sort": sort,
            "artifacts": _repeat("artifacts", artifacts),
            "pid": pid,
            "search": search,
            "page": page,
            "pageSize": page_size,
        }
    )


def ioc_export_params(
    *,
    format: str,
    types: Sequence[str] | None,
    artifacts: Sequence[str] | None,
    search: str | None,
) -> dict[str, Any]:
    """Build the ``/download/iocs`` parameters. Unset filters are left out."""
    return _drop_unset(
        {
            "format": format,
            "types": _join("types", types),
            "artifacts": _join("artifacts", artifacts),
            "search": search,
        }
    )


def network_endpoint_params(
    *,
    attribution: Sequence[NetworkAttributionFilter] | None,
    sort: str | None,
    group: Sequence[str] | None,
    page: int | None,
    page_size: int | None,
) -> dict[str, Any]:
    """Build the ``/network/endpoints`` parameters. Unset parameters are left out."""
    return _drop_unset(
        {
            "attribution": _attribution(attribution),
            "sort": sort,
            "group": _join("group", group),
            "page": page,
            "pageSize": page_size,
        }
    )


def page_params(*, page: int | None, page_size: int | None, **filters: object) -> dict[str, Any]:
    """Build the parameters of a paged route: ``page``, ``pageSize`` and the set filters."""
    return _drop_unset({**filters, "page": page, "pageSize": page_size})


def artifact_params(
    *,
    source: str | None,
    type: Sequence[str] | None,
    analysis_status: Sequence[str] | None,
    page: int | None,
    page_size: int | None,
) -> dict[str, Any]:
    """Build the ``/artifacts`` parameters. Unset parameters are left out."""
    return _drop_unset(
        {
            "source": source,
            "type": _join("type", type),
            "analysisStatus": _join("analysis_status", analysis_status),
            "page": page,
            "pageSize": page_size,
        }
    )


def url_indicator_params(*, disposition: str | None) -> dict[str, Any]:
    """Build the ``/url-analysis/indicators`` parameters. Unset parameters are left out."""
    return _drop_unset({"disposition": disposition})


def _date(value: datetime | str | None) -> str | None:
    if not value:
        return None
    return value.isoformat() if isinstance(value, datetime) else value


def submission_list_params(
    *,
    page: int | None,
    page_size: int | None,
    level: Sequence[str] | None,
    type: SubmissionTypeFilter | None,
    sha256: str | None,
    start_date: datetime | str | None,
    end_date: datetime | str | None,
    private: bool | None,
    tags: list[str] | None,
    sort: SubmissionSort | None,
    order: SortOrder | None,
    family: Sequence[str] | None,
    config_extracted: bool | None,
    scope: SubmissionScopeFilter | None,
    report_type: ReportTypeFilter | None,
    report_status: ReportStatusFilter | None,
    environment: str | None,
    ai_report_status: AiReportStatusFilter | None,
    search: str | None,
    min_score: float | None,
    max_score: float | None,
) -> dict[str, Any]:
    """Build the ``/submissions`` parameters. Unset and empty filters are left out."""
    return _drop_unset(
        {
            "page": page,
            "pageSize": page_size,
            "level": list(level) if level else None,
            "type": type or None,
            "sha256": sha256 or None,
            "startDate": _date(start_date),
            "endDate": _date(end_date),
            "private": private,
            "tags": tags or None,
            "sort": sort,
            "order": order,
            "family": list(family) if family else None,
            "configExtracted": config_extracted,
            "scope": scope,
            "reportType": report_type,
            "reportStatus": report_status,
            "environment": environment or None,
            "aiReportStatus": ai_report_status,
            "search": search or None,
            "minScore": min_score,
            "maxScore": max_score,
        }
    )


def archive_params(*, parts: Sequence[ArchivePart]) -> dict[str, Any]:
    """Build the ``/download/archive`` parameters. ``parts`` is sent comma-separated."""
    return {"parts": _join("parts", parts)}


def behaviour_page_params(
    *,
    page: int | None,
    page_size: int | None,
    search: str | None,
    sort: str | None,
    event_ids: Sequence[int] | None,
    pids: Sequence[int] | None,
    parent_pids: Sequence[int] | None,
    types: Sequence[str] | None,
    operations: Sequence[str] | None,
    statuses: Sequence[str] | None,
    process_name_contains: str | None,
    from_timestamp: float | None,
    to_timestamp: float | None,
    syscall_line_from: int | None,
    syscall_line_to: int | None,
    fields: Mapping[str, str | Sequence[str]] | None,
) -> dict[str, Any]:
    """Build the ``/behaviours`` page, index filter, ``search`` and ``sort`` parameters."""
    params = page_params(page=page, page_size=page_size)
    params.update(
        behaviour_filter_params(
            event_ids=event_ids,
            pids=pids,
            parent_pids=parent_pids,
            types=types,
            operations=operations,
            statuses=statuses,
            process_name_contains=process_name_contains,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            syscall_line_from=syscall_line_from,
            syscall_line_to=syscall_line_to,
            fields=fields,
        )
    )
    return {**params, **_drop_unset({"search": search, "sort": sort})}


def _attribution(attribution: Sequence[NetworkAttributionFilter] | None) -> str | None:
    return ",".join(attribution) if attribution is not None else None


def network_list_params(
    *,
    page_size: int | None,
    skip: int | None,
    attribution: Sequence[NetworkAttributionFilter] | None,
) -> dict[str, Any]:
    """Build the parameters of the network row lists. Unset parameters are left out."""
    return _drop_unset(
        {"pageSize": page_size, "skip": skip, "attribution": _attribution(attribution)}
    )


def host_flow_params(
    *,
    attribution: Sequence[NetworkAttributionFilter] | None,
    page_size: int | None,
    after: str | None,
) -> dict[str, Any]:
    """Build the ``/network/endpoints/{host}/flows`` parameters. Unset parameters are left
    out."""
    return _drop_unset(
        {"attribution": _attribution(attribution), "pageSize": page_size, "after": after}
    )

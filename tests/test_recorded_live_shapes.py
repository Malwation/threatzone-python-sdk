"""Shapes that the staging API (3.10.0) sent in the recorded runs of ``fixtures/recorded``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, get_args

import pytest

from tests.conftest import RequestRecorder
from threatzone import ThreatZone
from threatzone.types import (
    BehaviourFacets,
    ListEnvelope,
    NetworkThreat,
    ProcessesResponse,
    UrlAnalysisBrowserSection,
)
from threatzone.types.processes import ProcessEventMode

RECORDED = Path(__file__).parent / "fixtures" / "recorded"


def _body(run: str, route: str) -> Any:
    return json.loads((RECORDED / run / f"{route}.json").read_text(encoding="utf-8"))


def _section(name: str) -> dict[str, Any]:
    section = UrlAnalysisBrowserSection.model_validate(_body("url", f"url-analysis_browser_{name}"))
    assert section.section == name
    return section.data


class TestUrlBrowserSectionNulls:
    def test_overview(self) -> None:
        data = _section("overview")
        stats = data["stats"]
        for key in (
            "uniqueHosts",
            "redirects",
            "links",
            "forms",
            "externalScripts",
            "inlineScripts",
        ):
            assert key in stats and stats[key] is None, key
        assert any(row["evidence"] is None for row in data["technologyDetails"])
        truncation = data["truncation"]
        for key in (
            "consoleEntries",
            "cookies",
            "runtimeEvents",
            "javascriptFindings",
            "links",
            "redirects",
        ):
            assert key in truncation and truncation[key] is None, key

    def test_findings(self) -> None:
        data = _section("findings")
        assert any(row["evidence"] is None for row in data["javascriptFindings"])
        verdicts = data["browserVerdicts"]
        assert any(row["detail"] is None for row in verdicts)
        assert any(row["scope"] is None for row in verdicts)
        html = data["htmlAnalysis"]
        for key in (
            "passwordFields",
            "externalStylesheets",
            "metaTags",
            "linksExternal",
            "hasCspMeta",
            "generator",
            "findings",
        ):
            assert key in html and html[key] is None, key

    def test_network_summary(self) -> None:
        data = _section("network-summary")
        assert any(row["host"] is None for row in data["domainTable"])
        assert any(row["isIpv6"] is None for row in data["ipTable"])


RUNS = sorted(path.name for path in RECORDED.iterdir() if path.is_dir())
DYNAMIC_RUNS = [run for run in RUNS if run != "url"]


class TestBehaviourFacetsPageSize:
    @pytest.mark.parametrize("run", DYNAMIC_RUNS)
    def test_recorded_page_honours_first(self, run: str) -> None:
        facets = BehaviourFacets.model_validate(_body(run, "behaviours_facets_operation_first_5"))
        assert facets.page_size == 5
        assert len(facets.items) == 5

    def test_sdk_sends_first(self, recorder: RequestRecorder[ThreatZone]) -> None:
        recorder.answer_next(200, _body("windows-wannacry", "behaviours_facets_operation_first_5"))
        facets = recorder.client.get_behaviour_facets(recorder.uuid, "operation", first=5)
        params = recorder.last.url.params
        assert params["first"] == "5"
        assert "pageSize" not in params
        assert len(facets.items) == 5


class TestNullTimeshift:
    @pytest.mark.parametrize("run", ["windows-wannacry", "java-strrat", "android-apk"])
    def test_threat_row_with_null_timeshift(self, run: str) -> None:
        body = _body(run, "network_threats_limit_10")
        rows = [row for row in body["items"] if row["timeshiftMs"] is None]
        assert rows
        threats = ListEnvelope[NetworkThreat].model_validate({**body, "items": rows}).items
        assert all(t.timeshift_ms is None and t.timeshift_seconds is None for t in threats)


class TestRawProcessEventMode:
    @pytest.mark.parametrize("run", ["windows-wannacry", "windows-cryptbot", "java-strrat"])
    def test_raw_mode_values_parse(self, run: str) -> None:
        body = _body(run, "processes")
        sent = [event["mode"] for row in body["items"] for event in row["events"]["items"]]
        raw = set(sent) - set(get_args(ProcessEventMode))
        assert "NtOpenKey" in raw
        processes = ProcessesResponse.model_validate(body).items
        parsed = [event.mode for process in processes for event in process.events.items]
        assert parsed == sent

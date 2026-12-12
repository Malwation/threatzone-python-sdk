#!/usr/bin/env python3
"""Smoke run of the SDK against a real Threat.Zone API.

Default mode creates submissions from a test file. ``--record <dir> --uuid <uuid> ...`` is
read-only: it calls the read routes of each existing submission and writes every raw response
body to ``<dir>/<uuid>/<route>.json``, the layout that ``scrub-recorded-responses.py`` reads.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from threatzone import NotFoundError, PermissionDeniedError, ThreatZone, ThreatZoneError
from threatzone.types import UrlAnalysisBrowserSectionName


def env(name: str, default: str | None = None) -> str | None:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v


def normalize_base_url(base_url: str) -> str:
    b = base_url.rstrip("/")
    if not b.endswith("/public-api"):
        return f"{b}/public-api"
    return b


class Recorder:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.target: Path | None = None

    def hook(self, response: httpx.Response) -> None:
        if self.target is None or self.target.exists() or response.status_code != 200:
            return
        if "json" not in response.headers.get("content-type", ""):
            return
        response.read()
        self.target.parent.mkdir(parents=True, exist_ok=True)
        self.target.write_text(json.dumps(response.json(), indent=1) + "\n", encoding="utf-8")


def _dynamic_routes(client: ThreatZone, uuid: str) -> dict[str, Callable[[], Any]]:
    return {
        "summary": lambda: client.get_overview_summary(uuid),
        "indicators_limit_100": lambda: client.get_indicators(uuid, page_size=100),
        "iocs_limit_50": lambda: client.get_iocs(uuid, page_size=50),
        "yara-rules": lambda: client.get_yara_rules(uuid),
        "extracted-configs": lambda: client.get_extracted_configs(uuid),
        "artifacts": lambda: client.get_artifacts(uuid),
        "mitre": lambda: client.get_mitre_techniques(uuid),
        "static-scan": lambda: client.get_static_scan_results(uuid),
        "static-scan_string-facts": lambda: client.get_static_scan_string_facts(uuid),
        "signature-check": lambda: client.get_signature_check_results(uuid),
        "processes": lambda: client.get_processes(uuid),
        "processes_tree": lambda: client.get_process_tree(uuid),
        "killchain": lambda: client.get_killchain(uuid),
        "behaviours_limit_5": lambda: client.get_behaviours(uuid, page_size=5),
        "behaviours_summary": lambda: client.get_behaviour_summary(uuid),
        "behaviours_facets_operation_first_5": lambda: client.get_behaviour_facets(
            uuid, "operation", first=5
        ),
        "syscalls_limit_3": lambda: client.get_syscalls(uuid, page_size=3),
        "verdict": lambda: client.get_verdict(uuid),
        "run": lambda: client.get_run(uuid),
        "network_summary": lambda: client.get_network_summary(uuid),
        "network_endpoints_limit_5": lambda: client.get_network_endpoints(uuid, page_size=5),
        "network_dns_limit_20": lambda: client.get_dns_queries(uuid, page_size=20),
        "network_http_limit_5": lambda: client.get_http_requests(uuid, page_size=5),
        "network_tcp_limit_5": lambda: client.get_tcp_connections(uuid, page_size=5),
        "network_udp_limit_3": lambda: client.get_udp_connections(uuid, page_size=3),
        "network_threats_limit_10": lambda: client.get_network_threats(uuid, page_size=10),
        "network_exfil-requests": lambda: client.get_network_exfil_requests(uuid),
        "eml-analysis": lambda: client.get_eml_analysis(uuid),
    }


def _url_routes(client: ThreatZone, uuid: str) -> dict[str, Callable[[], Any]]:
    routes: dict[str, Callable[[], Any]] = {
        "summary": lambda: client.get_overview_summary(uuid),
        "indicators": lambda: client.get_indicators(uuid),
        "iocs": lambda: client.get_iocs(uuid),
        "url-analysis": lambda: client.get_url_analysis(uuid),
        "url-analysis_indicators": lambda: client.get_url_analysis_indicators(uuid),
        "url-analysis_session": lambda: client.get_url_analysis_session(uuid),
    }
    sections: tuple[UrlAnalysisBrowserSectionName, ...] = (
        "overview",
        "findings",
        "tls",
        "network-summary",
    )
    for section in sections:
        routes[f"url-analysis_browser_{section}"] = _browser_section(client, uuid, section)
    return routes


def _browser_section(
    client: ThreatZone, uuid: str, section: UrlAnalysisBrowserSectionName
) -> Callable[[], Any]:
    return lambda: client.get_url_analysis_browser_section(uuid, section)


def record(client: ThreatZone, recorder: Recorder, uuids: list[str]) -> int:
    failures = 0
    for uuid in uuids:
        recorder.target = recorder.root / uuid / "root.json"
        submission = client.get_submission(uuid)
        print(f"{uuid} root OK")
        routes = _url_routes if submission.type == "url" else _dynamic_routes
        for route, call in routes(client, uuid).items():
            recorder.target = recorder.root / uuid / f"{route}.json"
            try:
                call()
            except NotFoundError as exc:
                print(f"{uuid} {route} not found: {exc}")
                continue
            except ThreatZoneError as exc:
                failures += 1
                print(f"{uuid} {route} FAILED: {type(exc).__name__}: {exc}")
                continue
            print(f"{uuid} {route} OK")
    recorder.target = None
    return failures


def smoke(client: ThreatZone, file_path: Path) -> None:
    me = client.get_user_info()
    print(f"/me OK: {me.email} ({me.workspace.name})")

    envs = client.get_environments()
    default_env = next((e for e in envs if e.default), envs[0])
    print(f"/config/environments OK: default={default_env.key}")

    static_created = client.create_static_submission(str(file_path), private=False)
    print(f"Created static: uuid={static_created.uuid} sha256={static_created.sha256}")
    client.get_submission(static_created.uuid)
    client.get_overview_summary(static_created.uuid)
    client.get_network_summary(static_created.uuid)
    with client.download_sample(static_created.uuid) as resp:
        print(f"download_sample OK: {resp.size} bytes")

    cdr_created = client.create_cdr_submission(str(file_path), private=False)
    print(f"Created cdr: uuid={cdr_created.uuid}")
    with client.download_sample(cdr_created.uuid) as resp:
        print(f"cdr download_sample OK: {resp.size} bytes")

    try:
        sandbox_meta = client.get_metafields("sandbox")
        sandbox_meta_list = []
        if sandbox_meta:
            sandbox_meta_list = [{"key": sandbox_meta[0].key, "value": sandbox_meta[0].default}]

        sandbox_created = client.create_sandbox_submission(
            str(file_path),
            environment=default_env.key,
            metafields=sandbox_meta_list or None,
            private=True,
            configurations={},
        )
        print(f"Created sandbox: uuid={sandbox_created.uuid} (enqueued)")
        client.get_submission(sandbox_created.uuid)
        client.get_network_summary(sandbox_created.uuid)

        auto_submission = client.create_sandbox_submission(
            str(file_path),
            auto_select_environment=True,
        )
        print(f"Auto-select sandbox: uuid={auto_submission.uuid} (enqueued)")
        client.get_submission(auto_submission.uuid)
    except PermissionDeniedError:
        print("Sandbox submission not allowed by plan (403)")

    if env("THREATZONE_E2E_ENABLE_URL", "0") == "1":
        test_url = env("THREATZONE_E2E_TEST_URL", "https://example.com") or "https://example.com"
        try:
            url_created = client.create_url_submission(test_url, private=False)
            print(f"Created url: uuid={url_created.uuid} (enqueued)")
            try:
                screenshot = client.get_screenshot(url_created.uuid)
                print(f"screenshot OK: {len(screenshot)} bytes")
            except NotFoundError:
                print("screenshot not found yet (expected without workers)")
        except PermissionDeniedError:
            print("URL submission not allowed by plan (403)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=env("THREATZONE_E2E_BASE_URL"))
    parser.add_argument("--record", type=Path, help="write raw read responses to this directory")
    parser.add_argument("--uuid", action="append", default=[], help="submission to record")
    args = parser.parse_args()

    api_key = env("THREATZONE_API_KEY")
    base_url = args.base_url or "http://localhost:8002/public-api"
    if not api_key:
        print("Missing THREATZONE_API_KEY", file=sys.stderr)
        return 2
    if args.record and not args.uuid:
        print("--record needs at least one --uuid", file=sys.stderr)
        return 2

    print(f"Base URL: {base_url}")

    if args.record:
        recorder = Recorder(args.record)
        http = httpx.Client(timeout=120, event_hooks={"response": [recorder.hook]})
        with (
            http,
            ThreatZone(
                api_key=api_key, base_url=normalize_base_url(base_url), http_client=http
            ) as client,
        ):
            failures = record(client, recorder, args.uuid)
        print(f"Recorded into {args.record} ({failures} failures)")
        return 1 if failures else 0

    test_file = env(
        "THREATZONE_E2E_TEST_FILE",
        str(Path(__file__).resolve().parents[1] / "tests/fixtures/sample.pdf"),
    )
    file_path = Path(test_file or "")
    if not file_path.exists():
        print(f"Test file not found: {file_path}", file=sys.stderr)
        return 2
    print(f"Test file: {file_path}")
    with ThreatZone(api_key=api_key, base_url=normalize_base_url(base_url)) as client:
        smoke(client, file_path)

    print("SDK smoke completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

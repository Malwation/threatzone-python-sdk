# Threat.Zone Python SDK Recipes

Self-contained, copy-pasteable examples. All recipes assume the following boilerplate:

```python
from threatzone import ThreatZone

client = ThreatZone(api_key="<your-api-key>")
```

## Table of contents

1. [Submit a file and wait for completion](#1-submit-a-file-and-wait-for-completion)
2. [Submit a URL and get the URL analysis report](#2-submit-a-url-and-get-the-url-analysis-report)
3. [Get all malicious indicators for a submission](#3-get-all-malicious-indicators)
4. [Download all artifacts from a submission](#4-download-all-artifacts)
5. [Search submissions by SHA256](#5-search-by-sha256)
6. [Export network IoCs for a submission](#6-export-network-iocs)
7. [Handle the ReportUnavailableError exception](#7-handle-the-reportunavailableerror-exception)
8. [Paginate through a large list](#8-paginate-through-a-large-list)
9. [Discriminate errors by their `code` field](#9-discriminate-errors-by-their-code-field)
10. [Use the async client](#10-use-the-async-client)
11. [Build a daily report summary](#11-build-a-daily-report-summary)
12. [Cross-reference MITRE techniques with indicators](#12-cross-reference-mitre-techniques-with-indicators)
13. [Control Magika filename canonicalisation per submission (`dynamic_mimetype_check`)](#13-control-dynamic_mimetype_check)
14. [Auto-select sandbox environment](#14-auto-select-sandbox-environment)
15. [Analyse the files that a URL downloaded](#15-analyse-the-files-that-a-url-downloaded)
16. [Fetch a file from a URL](#16-fetch-a-file-from-a-url)
17. [Watch the live sandbox view](#17-watch-the-live-sandbox-view)

---

### 1. Submit a file and wait for completion

**Goal.** Upload a binary for sandbox analysis, wait for the final verdict, and print what
the analysis found: the behaviour verdict and its summary, the run notes, the key detections
and the IoCs.

```python
from pathlib import Path

from threatzone import (
    AnalysisTimeoutError,
    ReportUnavailableError,
    ThreatZone,
)
from threatzone.types import IoC

def get_indicator_iocs(client: ThreatZone, uuid: str) -> list[IoC]:
    return list(client.iter_iocs(uuid, tier="ioc"))

def submit_and_wait(sample: Path) -> None:
    with ThreatZone() as client:
        created = client.create_sandbox_submission(
            sample,
            environment="w10_x64",
            private=True,
        )
        print(f"Created submission {created.uuid}")

        try:
            final = client.wait_for_completion(created.uuid, poll_interval=10)
        except AnalysisTimeoutError as exc:
            print(f"Still running after {exc.elapsed:.0f}s. UUID={exc.uuid}")
            return

        print(f"Lifecycle: {final.lifecycle}")
        print(f"Verdict: {final.level} ({final.score}/100)")

        try:
            verdict = client.get_verdict(created.uuid)
            run = client.get_run(created.uuid)
        except ReportUnavailableError:
            print("No dynamic report for this submission.")
        else:
            print(f"Behaviour verdict: {verdict.level} ({verdict.score}/100)")
            print(verdict.summary)
            for note in run.run_notes:
                print(f"Run note: {note.text}")

        rows = list(client.iter_indicators(created.uuid))
        for row in [row for row in rows if row.in_verdict_chain]:
            print(f"[{row.level} {row.score:g}] {row.name} {', '.join(row.attack_codes)}")
            print(f"  {row.description}")

        for ioc in get_indicator_iocs(client, created.uuid):
            print(f"IoC {ioc.type}: {ioc.value}")

submit_and_wait(Path("./sample.exe"))
```

`get_iocs()` sets:

| Set | Request | Items |
|---|---|---|
| Report set (default) | `get_iocs(uuid)` | One item per IoC row in the `ioc` tier without a label. `total` equals `OverviewSummary.ioc_count`. |
| Every stored value | `get_iocs(uuid, tier="all", group="value")` | One item per stored type and value, strings tier included. |
| Export set | `get_iocs(uuid, group="file", exported=True)` | The rows of the IoC exports (`download_iocs()`). |

`get_iocs()` values of `tier`, `group`, `labelled` and `binding`:

| Parameter or field | Value | Meaning |
|---|---|---|
| `tier` | `ioc` (default) | Indicators. |
| `tier` | `strings` | Values that only strings found in the files of the submission hold. |
| `tier` | `all` | Both tiers, each item with its `tier`. |
| `group` | `file` (default) | One item per IoC row. A file is one item of `type` `file`. |
| `group` | `value` | One item per stored type and value. Each hash of a file is its own item. |
| `labelled` | `exclude` (default) | Leaves out labelled values. `IoCsResponse.labelled_count` counts them. |
| `labelled` | `include` | Lists labelled values too. |
| `labelled` | `only` | Lists only labelled values. |
| `binding` (item field) | `exact` | The network evidence joins the process's own record. |
| `binding` (item field) | `actor` | The network evidence names the process by its endpoint or name, without that proof. |
| `binding` (item field) | `inferred` | The network evidence comes from another connection of the process. |
| `binding` (item field) | `None` | The value has no network evidence. |

**Notes.**

- `wait_for_completion()` polls `GET /submissions/:uuid` until
  `submission.is_complete()` is `True`: `finalized` is `True`, or `lifecycle` is `done` or
  `failed`. Then the score, the indicators, the IoCs and the artifacts are final. A
  `failed` submission is returned, not raised; read `final.lifecycle`.
- The default deadline is the requested analysis time of the dynamic report plus 600
  seconds, or 600 seconds when the submission has no dynamic report. Pass `timeout=` to set
  your own deadline.
- `final.level` and `final.score` are the submission verdict: static analysis, YARA and the
  behaviour run together. `get_verdict()` describes the behaviour run alone, so the two can
  differ.
- Show the `text` of a run note. `note.code` is a stable code for automation.
- `in_verdict_chain` marks the detections that decided the verdict. `tier="ioc"` leaves out
  the values that only strings found in the files hold; those are never exported.
- Use `create_static_submission()` for static-only analysis, `create_cdr_submission()` for
  CDR sanitization, and `create_open_in_browser_submission(url=...)` for
  URL + browser dynamic analysis.
- The `environment` key comes from `client.get_environments()`.

---

### 2. Submit a URL and get the URL analysis report

**Goal.** Analyse a suspicious URL and pull the full URL analysis report
(general info, IP geo, DNS records, WHOIS, TLS cert, threat intelligence).

```python
from threatzone import ReportUnavailableError, ThreatZone

def analyse_url(url: str) -> None:
    with ThreatZone() as client:
        created = client.create_url_submission(url, private=True)
        final = client.wait_for_completion(created.uuid, timeout=300)

        try:
            report = client.get_url_analysis(final.uuid)
        except ReportUnavailableError as exc:
            print(f"URL analysis not ready: {exc.current_status}")
            return

        print(f"URL:       {report.general_info.url}")
        print(f"Domain:    {report.general_info.domain}")
        print(f"Title:     {report.general_info.website_title}")
        print(f"Verdict:   {report.level}")

        if report.ip_info is not None:
            print(f"IP:        {report.ip_info.ip} ({report.ip_info.country})")
            print(f"ISP:       {report.ip_info.isp}")

        if report.ssl_certificate is not None:
            print(f"TLS issuer: {report.ssl_certificate.issuer}")
            print(f"TLS valid until: {report.ssl_certificate.valid_to}")

        for dns in report.dns_records:
            print(f"DNS {dns.type}: {', '.join(dns.records)}")

        for item in report.downloaded_files:
            print(f"Download:  {item.filename} ({item.state}, artifact {item.artifact_id})")

        if report.threat_analysis is not None and any(
            node.blacklist for node in report.threat_analysis.url_results
        ):
            print("URL appears on at least one blacklist.")

analyse_url("https://example-phish.test/login")
```

**Interactive session and scoring.**

Every URL analysis starts an interactive browser session. Poll `get_url_analysis_session()`
for the viewer link, then read the scored report.

```python
presets = client.get_device_presets()
mobile = next(p for p in presets if p.category == "mobile")

created = client.create_url_submission(
    url,
    private=True,
    metafields={"timeout": 240, "device_preset": mobile.value},
    configurations={"networkConfig": "<network-config-id>"},
)

session = client.get_url_analysis_session(created.uuid)
if session.state == "queued":
    print(f"Queued at position {session.queue_position}")
if session.vnc_available:
    print(f"Viewer: {session.link}")

client.wait_for_completion(created.uuid, timeout=300)
report = client.get_url_analysis(created.uuid)

print(f"Score:   {report.threat_score} ({report.risk_band})")
print(f"Privacy: {report.privacy_score} ({report.privacy_risk_band})")
if report.impersonation_target is not None:
    print(f"Brand:   {report.impersonation_target.brand_name}")
for hit in report.intel_detections:
    print(f"Intel:   {hit.source} {hit.level}")

for item in client.list_media_files(created.uuid, source="url_analysis"):
    print(item.id, item.kind)
```

**Notes.**

- `screenshot.available` is `True` when a page screenshot is available. Fetch the bytes
  via `client.get_screenshot(uuid)`.
- `whois` and `ssl_certificate` are both `Optional` &mdash; always null-check.
- The scoring fields are `None` (or `[]` for `intel_detections`) until scoring finishes.
- `start_url_analysis_session(uuid)` opens a session on an existing submission.
  `restart_url_analysis_session(uuid)` gives a clean session with the same configuration.
  `stop_url_analysis_session(uuid)` ends the running session now, and the browser report is
  built from what the browser collected so far. None of these calls consumes daily
  submission quota.
- `restart_url_analysis(uuid)` re-runs the analysis. It counts against the
  concurrent-submission quota.
- A session over capacity is queued, not rejected. Read `queue_reason`:
  `workspace_queue` sets `queue_position`, `cluster_capacity` leaves it `None`.
- Use `create_open_in_browser_submission(url, environment="w10_x64")` instead if you
  need the full dynamic + browser capture on top of the URL analysis.

---

### 3. Get all malicious indicators

**Goal.** Stream every indicator with severity `malicious` and print the MITRE technique
IDs it maps to.

```python
from threatzone import ThreatZone

def dump_malicious_indicators(submission_uuid: str) -> None:
    with ThreatZone() as client:
        for indicator in client.iter_indicators(submission_uuid, level="malicious"):
            attack = ", ".join(indicator.attack_codes) or "-"
            pids = ", ".join(str(pid) for pid in indicator.pids) or "-"
            print(f"[{indicator.score:>3}] {indicator.name}")
            print(f"    category: {indicator.category}")
            print(f"    attack:   {attack}")
            print(f"    pids:     {pids}")

        levels = client.get_indicators(submission_uuid, level="malicious", page_size=1).levels
        print(f"Rollup: {levels.malicious} malicious, "
              f"{levels.suspicious} suspicious, "
              f"{levels.benign} benign")

dump_malicious_indicators("00000000-0000-0000-0000-000000000000")
```

**Notes.**

- Filter by MITRE technique with `attack_code="T1055"`, or by process id with `pid=1508`.
- `levels` reflects **filtered** counts, not the unfiltered totals. Call without `level`
  if you need the total rollup.
- Endpoint is dynamic-gated &mdash; wrap the call in
  [recipe 7](#7-handle-the-reportunavailableerror-exception) to handle static-only submissions.

---

### 4. Download all artifacts

**Goal.** Enumerate every artifact on a completed submission and save each to disk, keyed
by its SHA-256.

```python
from pathlib import Path

from threatzone import ThreatZone

def download_artifacts(submission_uuid: str, target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)

    with ThreatZone() as client:
        response = client.get_artifacts(submission_uuid)
        print(f"Found {response.total} artifacts.")

        for artifact in response.items:
            out = target_dir / f"{artifact.hashes.sha256 or artifact.id}_{artifact.filename}"
            with client.download_artifact(submission_uuid, artifact.id) as download:
                download.save(out)
            print(f"  [{artifact.type:<18}] {artifact.filename} -> {out}")

download_artifacts(
    "00000000-0000-0000-0000-000000000000",
    Path("./artifacts"),
)
```

**Notes.**

- `artifact.hashes.sha256` is the SHA-256 of the artifact, or `None` when it was not computed; the file name then uses `artifact.id`.
- `DownloadResponse` is a context manager; always use `with` so the underlying HTTP stream
  is closed on every path, including exceptions.
- Very large artifacts stream in 64KB chunks (no buffering in memory). Use
  `download.iter_bytes()` if you need manual chunk-by-chunk processing.

---

### 5. Search by SHA256

**Goal.** Given a hash you pulled from an IOC feed, find every submission in your
workspace that ever analysed that file.

```python
from threatzone import ThreatZone

def find_by_sha256(sha256: str) -> None:
    with ThreatZone() as client:
        matches = client.search_by_sha256(sha256)
        if not matches.items:
            print(f"No submissions found for {sha256}.")
            return

        print(f"{matches.total} submissions, first page:")
        for submission in matches.items:
            print(f"{submission.uuid}  level={submission.level}  "
                  f"type={submission.type}  created={submission.created_at.isoformat()}")

find_by_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
```

**Notes.**

- `search_by_sha256()` is a workspace-scoped search. Private submissions in other
  workspaces are not returned.
- If you want to search across a broader hash list, use `list_submissions(sha256=...)`
  instead &mdash; it shares the same workspace scoping but supports pagination.
- `search_by_sha256()` returns one page as `ListEnvelope[SubmissionListItem]`. Read the rows from
  `matches.items`. Pass `page=` and `page_size=` for the other pages.

---

### 6. Export network IoCs

**Goal.** Produce a flat, SIEM-friendly list of every network IoC the sandbox observed:
DNS queries, HTTP hosts, Suricata alerts.

```python
from dataclasses import dataclass
from typing import List

from threatzone import ThreatZone

@dataclass
class NetIoc:
    kind: str
    value: str
    context: str

def export_network_iocs(submission_uuid: str) -> List[NetIoc]:
    rows: List[NetIoc] = []
    with ThreatZone() as client:
        summary = client.get_network_summary(submission_uuid)
        print(f"PCAP available: {summary.pcap_available}")
        print(f"DNS: {summary.dns_count}, HTTP: {summary.http_count}, "
              f"TCP: {summary.tcp_count}, UDP: {summary.udp_count}, "
              f"Threats: {summary.threat_count}")

        for dns in client.iter_dns_queries(submission_uuid):
            rows.append(NetIoc("dns", dns.host, f"{dns.type}/{dns.rcode}"))

        for http in client.iter_http_requests(submission_uuid):
            if http.host is None or http.port is None:
                continue
            rows.append(NetIoc("http", f"{http.host}:{http.port}", http.ip or "-"))

        for conn in client.iter_tcp_connections(submission_uuid):
            target = f"{conn.destination_ip}:{conn.destination_port}"
            rows.append(NetIoc("tcp", target, conn.country or "-"))

        for threat in client.iter_network_threats(submission_uuid):
            target = f"{threat.destination_ip}:{threat.destination_port}"
            rows.append(NetIoc("threat", target, threat.signature))

    return rows

for row in export_network_iocs("00000000-0000-0000-0000-000000000000"):
    print(f"{row.kind:<7} {row.value:<48} {row.context}")
```

**Notes.**

- The HTTP request list returns only `host`, `ip`, `port` and `country`. If you need raw payloads, download the PCAP via
  `client.download_pcap(uuid)` and inspect it in Wireshark or Zeek.
- The `iter_*` methods yield every row. The `get_*` network lists return one page as
  `ListEnvelope[Row]`: read the rows from `.items`, and set the window with `page_size`
  and `skip`.
- For Suricata TLS alerts, `threat.tls` carries the JA3 fingerprint block.

---

### 7. Handle the ReportUnavailableError exception

**Goal.** Call a dynamic-report-gated endpoint on a freshly submitted sample, gracefully
retry while the report is still cooking, and give up once the report is known to be in a
terminal error state.

```python
import time
from typing import Optional

from threatzone import ReportUnavailableError, ThreatZone
from threatzone.types import IndicatorsResponse

POLL_SLEEP_SECONDS = 10
TERMINAL_ERROR_STATUSES = {"error"}

def fetch_indicators_with_retry(
    client: ThreatZone,
    submission_uuid: str,
    max_attempts: int = 30,
) -> Optional[IndicatorsResponse]:
    for attempt in range(max_attempts):
        try:
            return client.get_indicators(submission_uuid)
        except ReportUnavailableError as exc:
            if exc.current_status in TERMINAL_ERROR_STATUSES:
                print(f"Dynamic report errored out: {exc.message}")
                return None

            print(
                f"Attempt {attempt + 1}: dynamic report "
                f"{exc.current_status or 'unscheduled'}; "
                f"available now: {exc.available_reports}"
            )
            time.sleep(POLL_SLEEP_SECONDS)

    return None

with ThreatZone() as client:
    response = fetch_indicators_with_retry(
        client,
        "00000000-0000-0000-0000-000000000000",
    )
    if response is not None:
        print(f"Got {response.total} indicators.")
```

**Notes.**

- `ReportUnavailableError.code` is one of `DYNAMIC_REPORT_UNAVAILABLE`,
  `STATIC_REPORT_UNAVAILABLE`, `CDR_REPORT_UNAVAILABLE`, or
  `URL_ANALYSIS_REPORT_UNAVAILABLE`. Branch on this if you're wrapping several endpoints.
  A `409` with another code, for example `SESSION_NOT_RUNNING`, raises `ConflictError`, not
  `ReportUnavailableError`.
- `.current_status` is `None` when the report has not even been scheduled yet (e.g.
  a static-only submission's dynamic report). Treat `None` as "never coming" and exit
  early.
- `.available_reports` tells you which report types you **can** successfully query for
  this submission right now &mdash; use it to offer graceful fallback UX.

---

### 8. Paginate through a large list

**Goal.** Iterate every submission in a workspace without ever holding more than one page
in memory.

```python
from threatzone import ThreatZone

with ThreatZone() as client:
    for i, submission in enumerate(client.iter_submissions(page_size=100), start=1):
        print(f"{i:>5}  {submission.uuid}  {submission.level:<10}  {submission.filename}")

    # One page at a time: next is None on the last page.
    page = client.list_submissions(page=1, page_size=100)
    print(page.total, page.page, page.page_size, page.next)
```

**Notes.**

- `list_submissions()` also accepts `level`, `type`, `sha256`, `start_date`, `end_date`,
  `private`, `tags`, `scope`, `report_type`, `report_status`, `environment`,
  `ai_report_status`, `search`, `min_score` and `max_score` for server-side filtering. Use
  `search` to find a file name.
  `get_submission_metrics()` takes the same filters and returns the counts.
- Each `SubmissionListItem` carries the full indicator rollup
  (`item.indicators.levels.malicious`) and the aggregated `item.overview.status`, so
  you rarely need to call `get_submission()` afterwards just to filter.
- `iter_submissions()` follows the `next` link of each page. It does not send the filters
  again, because `next` carries them. The other paged lists have the same iterators, for
  example `iter_indicators()`, `iter_iocs()`, `iter_yara_rules()`, `iter_behaviours()`,
  `iter_syscalls()` and the network `iter_*` methods.
- An iterator raises `ThreatZoneError` when the server sends the same `next` twice.

---

### 9. Discriminate errors by their `code` field

**Goal.** Implement robust error handling that reacts differently to each failure mode
without string-matching on the human-readable `message`.

```python
from threatzone import (
    APIError,
    AuthenticationError,
    BadRequestError,
    NotFoundError,
    PaymentRequiredError,
    PermissionDeniedError,
    RateLimitError,
    ReportUnavailableError,
    ServiceUnavailableError,
    ThreatZone,
)

def fetch_indicators_safely(client: ThreatZone, submission_uuid: str) -> None:
    try:
        response = client.get_indicators(submission_uuid)
    except AuthenticationError:
        print("Invalid API key.")
    except PaymentRequiredError:
        # WORKSPACE_INACTIVE
        print("The workspace is not active. Renew the plan or contact the workspace owner.")
    except PermissionDeniedError as exc:
        if exc.code == "PLAN_API_ACCESS_DENIED":
            print("The plan has no API access. Upgrade the plan; a retry does not help.")
        elif exc.code == "LICENSE_INVALID":
            print("The self-hosted deployment has no valid license.")
        else:
            print(f"Access denied (plan permission or module): {exc.message}")
    except NotFoundError as exc:
        # A private submission of another workspace gives the same NOT_FOUND as a missing one.
        print(f"Not found ({exc.code}).")
    except BadRequestError as exc:
        if exc.code == "INVALID_QUERY_PARAM":
            print(f"Parameter {exc.field or '?'} is not valid: {exc.message}")
        else:
            print(f"Bad request: {exc.message}")
    except ReportUnavailableError as exc:
        if exc.code == "DYNAMIC_REPORT_UNAVAILABLE":
            print(f"Dynamic report state: {exc.current_status}")
    except RateLimitError as exc:
        wait = exc.retry_after or 60
        print(f"Rate limited ({exc.code}); retry after {wait}s.")
    except ServiceUnavailableError as exc:
        print(f"Service unavailable ({exc.code}); retry after {exc.retry_after}s.")
    except APIError as exc:
        print(f"Unhandled API error {exc.status_code}: {exc.message}")
    else:
        print(f"Got {response.total} indicators.")

with ThreatZone() as client:
    fetch_indicators_safely(client, "00000000-0000-0000-0000-000000000000")
```

**Notes.**

- `APIError.code` is the machine-readable discriminator. It's one of the values
  in the `ApiErrorCode` literal union in `threatzone.types.errors`, or a code that the server adds later. Every code is stable across releases; the `message` is not. `code` is `None`
  only when the response has no JSON error body, for example a proxy error page.
- `PaymentRequiredError` (402) has the code `WORKSPACE_INACTIVE`. `PermissionDeniedError`
  (403) has `FORBIDDEN`, `PLAN_API_ACCESS_DENIED` or `LICENSE_INVALID`.
- `BadRequestError.field` names the first field that failed validation (`details.field`).
- `RateLimitError.code` is `RATE_LIMIT_EXCEEDED` (heavy-route limit, monthly API request
  limit), `SUBMISSION_LIMIT_EXCEEDED` (daily or concurrent submission limit) or
  `AI_REPORT_QUOTA_EXCEEDED`. `RateLimitError.retry_after` is parsed from the `Retry-After`
  response header, then from `details.retryAfterSeconds`. It is `None` when both are absent.
  `RateLimitError.limit` is `details.limit` when it is a string (`heavy_route`, or `monthly_api`
  from older servers), and `None` when it is a number. For `QuotaExceededError` and
  `MinuteRateLimitError`, `details.limit` is a number: read `limit_value`.
- `QuotaExceededError` (`QUOTA_EXCEEDED`, the monthly limit of a request group) and
  `MinuteRateLimitError` (`RATE_LIMITED`, the per-minute limit) are subclasses of `RateLimitError`.
  Both have `group` and `limit_value`. `QuotaExceededError.resets_at` is the start of the next UTC
  month. The SDK never retries `QUOTA_EXCEEDED`. It retries `RATE_LIMITED` for an idempotent
  request when `Retry-After` is 60 seconds or less. `QuotaGroupNotInPlanError` (403,
  `QUOTA_GROUP_NOT_IN_PLAN`) means that the plan has no such group.
- Every `503` raises `ServiceUnavailableError` (a subclass of `InternalServerError`) with
  `retry_after`. The create routes raise its subclass `QuotaUnavailableError`
  (`QUOTA_UNAVAILABLE`) when the server cannot check the submission quota. Retry after
  `retry_after` seconds.
- `RetentionExpiredError` (410, `RETENTION_EXPIRED`) means that the data expired. Do not retry it.
  `RetentionUnresolvedError` (503, `RETENTION_UNRESOLVED`) means that the server cannot tell now if
  the data is available. Try again after `retry_after` seconds. `RETENTION_NOT_PRODUCED` is a
  `NotFoundError`: the analysis did not make the data.
- `StoragePressureError` (`STORAGE_PRESSURE`) and `StorageUnavailableError` (`STORAGE_UNAVAILABLE`)
  have different waits. Always read `retry_after`.
- The SDK already retries `GET`, `PUT` and `DELETE` requests on `429` and `503` when the wait
  is at most 60 seconds, so these errors reach your code only after the retries or for a
  longer wait. It never retries a `POST` after a timeout or a `429` or `503`.
- The API never sends `SUBMISSION_PRIVATE` or `INVALID_UUID`. Code that checked them must
  check `NotFoundError` with `NOT_FOUND`, and `BadRequestError` with `INVALID_QUERY_PARAM`.

---

### 10. Use the async client

**Goal.** Submit a batch of files concurrently and wait for every submission to finish
in parallel.

```python
import asyncio
from pathlib import Path
from typing import List

from threatzone import AnalysisTimeoutError, AsyncThreatZone
from threatzone.types import Submission

async def analyse_batch(samples: List[Path]) -> List[Submission]:
    async with AsyncThreatZone() as client:
        created = await asyncio.gather(*[
            client.create_sandbox_submission(sample, environment="w10_x64")
            for sample in samples
        ])
        print(f"Queued {len(created)} submissions.")

        results = await asyncio.gather(
            *[client.wait_for_completion(sub.uuid, timeout=900) for sub in created],
            return_exceptions=True,
        )

        finished: List[Submission] = []
        for sample, result in zip(samples, results):
            if isinstance(result, AnalysisTimeoutError):
                print(f"  {sample.name}: TIMEOUT after {result.elapsed:.0f}s")
            elif isinstance(result, Exception):
                print(f"  {sample.name}: FAILED ({type(result).__name__})")
            else:
                print(f"  {sample.name}: {result.level}")
                finished.append(result)

        return finished

asyncio.run(analyse_batch([Path("a.exe"), Path("b.exe"), Path("c.exe")]))
```

**Notes.**

- `AsyncThreatZone` exposes every method `ThreatZone` does. Use `async with` for context
  management.
- `asyncio.gather(return_exceptions=True)` prevents a single failed submission from
  poisoning the whole batch.
- Watch your API quota &mdash; concurrent submissions also count against
  `limits_count.concurrent_submission_count`.

---

### 11. Build a daily report summary

**Goal.** Produce a plain-text digest of every submission created in the last 24 hours
along with its verdict rollup.

```python
from datetime import datetime, timedelta, timezone

from threatzone import ThreatZone

def daily_digest() -> None:
    since = datetime.now(timezone.utc) - timedelta(days=1)

    with ThreatZone() as client:
        account = client.get_user_info()
        response = client.list_submissions(
            page=1,
            page_size=100,
            start_date=since,
        )

        print(f"Digest for {account.workspace_name}")
        print(f"Period: last 24h")
        print(f"Submissions: {response.total}")
        print("=" * 60)

        verdict_counts = {"malicious": 0, "suspicious": 0, "benign": 0, "unknown": 0}
        for item in response.items:
            verdict_counts[item.level] = verdict_counts.get(item.level, 0) + 1

        for level, count in verdict_counts.items():
            print(f"  {level:<10} {count:>4}")

        print("=" * 60)
        for item in response.items[:10]:
            mitre_count = item.indicators.levels.malicious
            print(
                f"  {item.created_at.strftime('%H:%M')} "
                f"{item.level:<10} {item.filename or item.uuid} "
                f"(mal={mitre_count})"
            )

daily_digest()
```

**Notes.**

- `list_submissions` accepts `datetime` for `start_date`/`end_date` and serializes to
  ISO-8601 automatically.
- `item.indicators.levels` carries `malicious/suspicious/benign` counts baked into the
  list item &mdash; no extra round-trip to `/summary` needed for a quick rollup.
- Iterate with [recipe 8](#8-paginate-through-a-large-list) if you have more than 100
  submissions per day.

---

### 12. Cross-reference MITRE techniques with indicators

**Goal.** Build a `technique_id -> [indicator_name, ...]` map so you can drive an ATT&CK
navigator layer from a single submission.

```python
from collections import defaultdict
from typing import Dict, List

from threatzone import ThreatZone

def mitre_attack_layer(submission_uuid: str) -> Dict[str, List[str]]:
    with ThreatZone() as client:
        mitre = client.get_mitre_techniques(submission_uuid)
        print(f"Submission matched {mitre.total} MITRE techniques.")

        by_technique: Dict[str, List[str]] = defaultdict(list)
        for indicator in client.iter_indicators(submission_uuid):
            for technique in indicator.attack_codes:
                by_technique[technique].append(indicator.name)

        return dict(by_technique)

layer = mitre_attack_layer("00000000-0000-0000-0000-000000000000")
for technique_id in sorted(layer):
    print(f"{technique_id}:")
    for indicator_name in layer[technique_id]:
        print(f"  - {indicator_name}")
```

**Notes.**

- `get_mitre_techniques()` is the fast path for the matched techniques: one
  `MitreTechniqueUsage` in `items` for each technique, with its name and tactics.
  Use `get_indicators()` on top if you want the indicator-to-technique edges.
- `Indicator.attack_codes` uses the dotted MITRE sub-technique notation
  (e.g. `T1003.001`). You can filter the indicator list by a single technique with
  `get_indicators(uuid, attack_code="T1055")`.
- Both endpoints are `ReportStatusGuard('dynamic')`-gated &mdash; wrap them with the
  retry loop from [recipe 7](#7-handle-the-reportunavailableerror-exception) if the
  submission may still be in analysis.

---

### 13. Control `dynamic_mimetype_check`

When Threat.Zone receives a file, Magika (a content-based mimetype detector) inspects
the bytes and may decide that the real extension differs from the filename extension
(for example, a PowerShell script saved as `malware.txt` is detected as `ps1`). By
**default** the persisted `submission.file.name` is canonicalised by appending the
real extension &mdash; `malware.txt` becomes `malware.txt.ps1`. The same canonical
name flows into every downstream artifact, queue message, sandbox `task.yaml`, and UI
surface so the true content type is everywhere consistent.

This canonicalisation is **enabled by default** for every submission endpoint, and
can be disabled per request. The SDK shape mirrors the API wire shape:

| Endpoint | SDK kwarg | Wire field |
|---|---|---|
| `create_sandbox_submission` | `metafields={"dynamic_mimetype_check": ...}` | `metafields.dynamic_mimetype_check` |
| `create_open_in_browser_submission` | `metafields={"dynamic_mimetype_check": ...}` | `metafields.dynamic_mimetype_check` |
| `create_static_submission` | `dynamic_mimetype_check=...` | top-level form field `dynamicMimetypeCheck` |
| `create_cdr_submission` | `dynamic_mimetype_check=...` | top-level form field `dynamicMimetypeCheck` |

For archive and email submissions, only the outer container filename is
canonicalised &mdash; the in-archive `entrypoint` string is forwarded verbatim.

**a) Default behaviour (recommended).** Omit the field entirely. The server's
default (`true`) applies, and the persisted name is rewritten when Magika disagrees
with the declared extension:

```python
client.create_sandbox_submission("./malware.txt", environment="w10_x64")
client.create_static_submission("./suspicious.bin")
client.create_cdr_submission("./report.doc")
```

**b) Keep filename verbatim &mdash; sandbox / open-in-browser.** Send the flag
inside the `metafields` dict that the SDK forwards as a JSON object:

```python
client.create_sandbox_submission(
    "./malware.txt",
    environment="w10_x64",
    metafields={
        "dynamic_mimetype_check": False,
        "timeout": 120,
        "mouse_simulation": False,
    },
    private=True,
)

client.create_open_in_browser_submission(
    "https://example.test/page",
    metafields={"dynamic_mimetype_check": False},
)
```

The dict-style `metafields` is normalised to the JSON object shape the API expects;
all other keys you pass through (timeout, mouse_simulation, work_path, etc.) are
validated server-side against your plan.

**c) Keep filename verbatim &mdash; static / CDR.** Pass the top-level kwarg
directly:

```python
client.create_static_submission(
    "./malware.txt",
    private=True,
    dynamic_mimetype_check=False,
)

client.create_cdr_submission(
    "./report.doc",
    dynamic_mimetype_check=False,
)
```

`dynamic_mimetype_check=None` (or omitting it) sends nothing on the wire, letting
the server apply its default of `true`. Use `False` only when you have a specific
reason to disable canonicalisation &mdash; e.g. you intentionally want to feed a
mis-named sample through unchanged for a regression test.

**d) Read back the result.** After the submission completes you can confirm
whether canonicalisation actually took effect via the `FileInfo.is_mimetype_checked`
flag on the submission detail:

```python
detail = client.get_submission(uuid)
print(detail.file.name)                   # may be "malware.txt.ps1"
print(detail.file.is_mimetype_checked)    # True when canonicalisation ran
```

**Async client.** All four create methods accept the same kwargs on
`AsyncThreatZone`:

```python
async with AsyncThreatZone(api_key="...") as client:
    await client.create_static_submission(
        "./malware.txt",
        dynamic_mimetype_check=False,
    )
    await client.create_sandbox_submission(
        "./malware.txt",
        environment="w10_x64",
        metafields={"dynamic_mimetype_check": False, "timeout": 120},
    )
```

See [`examples/recipe_13_dynamic_mimetype_check.py`](../examples/recipe_13_dynamic_mimetype_check.py).

---

### 14. Auto-select sandbox environment

**Goal.** Submit a mixed batch of Windows / Linux / Android samples without hard-coding
a per-sample sandbox OS. Pass `auto_select_environment=True` and let the server route
each file to the right environment based on its detected type.

```python
from threatzone import ThreatZone

with ThreatZone(api_key="<your-api-key>") as client:
    submission = client.create_sandbox_submission(
        "/path/to/sample.exe",
        auto_select_environment=True,
    )
    print(submission.uuid)
```

**Notes.**

- The server auto-selects the environment by default. Pass `auto_select_environment=False`
  to always start from the default OS of the plan. The SDK leaves the field out when you
  pass nothing.
- When no environment of the plan can run the file, the server accepts it for static
  analysis only: `submission.dynamic_skipped` names the `platform` it needs.
- If you also pass `environment="w10_x64"`, the explicit choice wins and the auto flag
  is ignored (the server logs a warning but the request succeeds).
- Unknown extensions fall back to your plan's default OS, so the call never fails just
  because the file type is unrecognised.
- `create_open_in_browser_submission()` has no `auto_select_environment`: it has no file to
  route on, so it uses the `open_in_browser` OS of the plan unless you pass `environment`.
- See [`examples/recipe_14_auto_select_environment.py`](../examples/recipe_14_auto_select_environment.py).

---

### 15. Analyse the files that a URL downloaded

**Goal.** Read the files that the browser downloaded during a URL analysis, and send each
stored file to the sandbox.

```python
from threatzone import ArtifactNotAnalyzableError, ThreatZone

with ThreatZone(api_key="<your-api-key>") as client:
    url_submission = client.create_url_submission("https://suspicious.example.com/")
    client.wait_for_completion(url_submission.uuid, timeout=600)
    report = client.get_url_analysis(url_submission.uuid)

    for item in report.downloaded_files:
        if item.state != "completed" or item.artifact_id is None:
            print(f"{item.filename}: {item.state} ({item.limit_reason or item.received_bytes})")
            continue
        try:
            child = client.analyze_artifact(
                url_submission.uuid,
                item.artifact_id,
                auto_select_environment=True,
            )
        except ArtifactNotAnalyzableError as exc:
            print(f"{item.filename}: the sandbox does not run type {exc.artifact_type}")
            continue
        print(f"{item.filename} ({item.detected_type}) -> {child.uuid}")
```

**Notes.**

- Only a `completed` file has an `artifact_id`. An `incomplete` file was still downloading
  when the browser session ended; `received_bytes` tells how far it got.
- `analyze_artifact()` takes the same options as `create_sandbox_submission()` and counts
  against the submission quota. The new submission has the URL submission as its parent.
- See [`examples/recipe_15_analyze_downloaded_files.py`](../examples/recipe_15_analyze_downloaded_files.py).

---

### 16. Fetch a file from a URL

**Goal.** Let the platform fetch a file from a URL: analyse it in the sandbox, or get it
back in a password-protected ZIP. The plan needs the `urlDownload` permission.

```python
from threatzone import FileTooLargeError, ThreatZone, UrlFetchError

with ThreatZone(api_key="<your-api-key>") as client:
    permissions = client.get_user_info().plan_permissions
    if permissions is None or not permissions.url_download:
        raise SystemExit("The plan has no urlDownload permission.")

    try:
        created = client.create_url_download_submission(
            "https://cdn.example.com/tools/setup.zip",
            password="s3cret",
            auto_select_environment=True,
        )
        print(created.uuid, created.filename, created.sha256, created.final_url)

        with client.download_url("https://cdn.example.com/tools/setup.exe") as download:
            path = download.save(download.filename)
            print(f"{download.file_name} ({download.size_bytes} bytes) -> {path}")
    except UrlFetchError as exc:
        print(f"Fetch failed: {exc.code} {exc.details}")
    except FileTooLargeError as exc:
        print(f"The file is larger than {exc.max_bytes} bytes.")
```

**Notes.**

- The server follows at most 10 redirects, stops after 60 seconds, and refuses private
  targets on every hop.
- `download_url()` stores nothing and creates no submission. The ZIP is AES-256 with the
  password `infected`. `size_bytes` and `sha256` describe the fetched file, not the ZIP.
- `tls_error` is the certificate error code of the first TLS hop that failed verification,
  for example `CERT_HAS_EXPIRED`. The server still fetches the file.
- The SDK never sends these `POST` requests again after a read or write timeout.
- See [`examples/recipe_16_fetch_file_from_url.py`](../examples/recipe_16_fetch_file_from_url.py).

---

### 17. Watch the live sandbox view

**Goal.** While the sandbox VM runs a file submission, get the WebSocket link of its live VNC
view, the same view that the web app shows on the submission page.

```python
import time

from threatzone import ThreatZone

with ThreatZone(api_key="<your-api-key>") as client:
    created = client.create_sandbox_submission("sample.exe", private=True)

    deadline = time.monotonic() + 300
    session = client.get_dynamic_session(created.uuid)
    while session.state != "running" and time.monotonic() < deadline:
        time.sleep(5)
        session = client.get_dynamic_session(created.uuid)

    if session.state == "running":
        print(f"The analysis ends at {session.expires_at}.")
        if session.link is not None:
            open_vnc_viewer(session.link)  # your RFB-over-WebSocket client, for example noVNC
```

**Notes.**

- `state` is `running` while the dynamic report is `in_progress` and the VM is live. It is
  `unavailable` before the VM starts and after the run ends, so always poll with a deadline,
  or stop when `get_submission()` shows the dynamic report past `in_progress`. A sandbox
  request that ran static analysis only (`created.dynamic_skipped`) never gets a live view.
- Only the user who submitted the file and the admins of its workspace get `link`. Every
  other caller, also for a public submission, gets `link=None` with `vnc_available=True`.
- The token in `link` is a random secret of the run, not the submission UUID, and each new
  run gets a new one. Treat `link` as a credential: anyone who has it can open the VM while
  the run is in progress. Do not log it.
- `expires_at` can move later: Extend Time and Human Simulation lengthen the run.
- A URL submission raises `ReportUnavailableError` with `code == "DYNAMIC_REPORT_UNAVAILABLE"`.
  Its live browser view is `get_url_analysis_session()`.
- See [`examples/recipe_17_live_sandbox_view.py`](../examples/recipe_17_live_sandbox_view.py).

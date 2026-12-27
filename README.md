# Threat.Zone Python SDK

Official Python SDK for the [Threat.Zone](https://threat.zone) malware analysis platform.
Targets the Threat.Zone Public API, ships fully typed Pydantic v2
models for every endpoint, and exposes both synchronous (`ThreatZone`) and asynchronous
(`AsyncThreatZone`) clients with identical method surfaces. Requires **Python 3.10+**.

> [!WARNING]
> SDK 1.6.0 requires Threat.Zone 3.10.0 or later. It does not parse older API releases.
> `get_quota()` needs the Threat.Zone release that adds `GET /quota`.
> `api_request_count` and `api_limit` of `get_user_info()` are deprecated. The API removes them on 2027-06-30. Use `get_quota()`.

## Install

```bash
pip install threatzone
# or
uv add threatzone
```

## Configure

```python
from threatzone import ThreatZone

client = ThreatZone(api_key="<your-api-key>")
```

The client reads `THREATZONE_API_KEY` from the environment, so `ThreatZone()` is enough
if you export it. The default `base_url` is `https://app.threat.zone/public-api`.

For on-prem or local development, pass `base_url` explicitly:

```python
client = ThreatZone(
    api_key="<your-api-key>",
    base_url="https://threatzone.your-company.internal/public-api",
)
```

The `base_url` **must** include the `/public-api` suffix.

### TLS

The client verifies TLS certificates by default (`verify_ssl=True`). For an on-premise
server with a private CA, pass the path of the CA bundle:

```python
client = ThreatZone(api_key="<your-api-key>", verify_ssl="/path/to/ca-bundle.pem")
```

`verify_ssl=False` turns verification off. Use it only on a network you trust, because
anyone on the path can then read and change your traffic and your API key.

### Retries

`max_retries` (default `2`) sets how many times the SDK sends a failed request again:

- A connection failure, a connect timeout and a pool timeout: every method. The server did not
  get the request.
- A read or write timeout: `GET`, `PUT` and `DELETE` only. The SDK never sends a `POST` again
  after such a timeout, because the server can have created the submission. Check
  `list_submissions()` before you upload the file again.
- A `429` or `503` response: `GET`, `PUT` and `DELETE` only, also downloads. The SDK waits
  for the `Retry-After` header (without the header: 1, 2, 4... seconds). When the wait is more
  than 60 seconds, the SDK raises the error at once; read `retry_after` on it.

`max_retries=0` turns retries off.

### Idempotency

Every call that creates a submission sends an `Idempotency-Key` header:
`create_sandbox_submission()`, `create_static_submission()`, `create_cdr_submission()`,
`create_url_submission()`, `create_open_in_browser_submission()`, `analyze_artifact()` and
`create_url_download_submission()`. The key is a new UUID4 per call, or the `idempotency_key=`
you pass (1 to 128 characters). An SDK error raised by these calls carries the key as
`idempotency_key`. Pass that key to send the submission again after a timeout or a server error.
If the first request succeeded, the server returns its submission instead of creating a second
one. While the first request still runs, the call raises `SubmissionInProgressError`. If the
first request failed, the server runs the new one. A key sent again with a different request
(another file, URL or option) raises `IdempotencyKeyReusedError` (`422 IDEMPOTENCY_KEY_REUSED`).
`download_url()` creates no submission and sends no key. The write actions (tags, private flag,
delete, session extend and stop) send no key.

```python
from threatzone import ConnectionError, InternalServerError, TimeoutError

try:
    created = client.create_sandbox_submission("sample.zip", entrypoint="payload.exe")
except (TimeoutError, ConnectionError, InternalServerError) as error:
    created = client.create_sandbox_submission(
        "sample.zip", entrypoint="payload.exe", idempotency_key=error.idempotency_key
    )
```

### Pagination

Every list route returns the envelope `{items, total, page, pageSize, next}`. The list models
(for example `PaginatedSubmissions` and `IndicatorsResponse`) and `ListEnvelope[Row]` hold the
rows in `items`, and `total`, `page`, `page_size` and `next`. `next` is the path and query of
the next page, or `None` on the last page. Set the page size with `page_size=`. A response
that is not an envelope raises `ThreatZoneError`.

Each paged list has an `iter_*` method that follows `next` and yields every row. Each request
asks for `page_size=100` unless you pass another value. On `AsyncThreatZone` the `iter_*`
methods are async generators:

```python
for indicator in client.iter_indicators(uuid, level="malicious", page_size=100):
    print(indicator.name)

async for row in async_client.iter_dns_queries(uuid):
    print(row.host)
```

The iterators are `iter_submissions`, `iter_indicators`, `iter_iocs`, `iter_yara_rules`,
`iter_extracted_configs`, `iter_artifacts`, `iter_processes`, `iter_behaviours`,
`iter_syscalls`, `iter_dns_queries`, `iter_http_requests`, `iter_tcp_connections`,
`iter_udp_connections`, `iter_network_threats`, `iter_network_exfil_requests`,
`iter_network_endpoints`, `iter_network_host_flows`, `iter_network_configs` and
`iter_typed_credentials`. An iterator
raises `ThreatZoneError` when the server sends the same `next` twice.

## Quick usage

```python
from pathlib import Path

account = client.get_user_info()
print(f"Workspace: {account.workspace_name}")

quota = client.get_quota()
create = quota.group("create")
if create is not None and create.monthly is not None:
    print(f"Create: {create.monthly.used} of {create.monthly.limit} used until {quota.resets_at}")

submission = client.create_sandbox_submission(Path("./sample.exe"))
completed = client.wait_for_completion(submission.uuid, timeout=600)
print(f"Verdict: {completed.level}")
print(f"MITRE techniques: {completed.mitre_techniques}")
```

- The server routes the sample to a Windows, Linux, macOS or Android environment by its detected type. Pass `auto_select_environment=False` to always start from the default OS of the plan. See [recipe 14](./docs/RECIPES.md#14-auto-select-sandbox-environment).
- When no environment of the plan can run the sample, the submission runs static analysis only and `created.dynamic_skipped` says why (`reason`, `platform`, `architecture`).

### Waiting for results

`wait_for_completion(uuid)` polls `get_submission()` until the result is final. The result is
final when `finalized` is `True`, or `lifecycle` is `done` or `failed`. A `failed` submission is
returned, not raised: read `lifecycle` on the result.

```python
from threatzone import AnalysisTimeoutError

try:
    final = client.wait_for_completion(submission.uuid)
except AnalysisTimeoutError as error:
    print(f"Still running after {error.elapsed:.0f} s: {error}")
else:
    print(final.lifecycle, final.level, final.score)
```

- The default `timeout` is the requested analysis time of the dynamic report (`timeout` option,
  in seconds) plus 600 seconds. A submission without a dynamic report waits 600 seconds. Pass
  `timeout=` to set your own deadline in seconds.
- `poll_interval` sets the seconds between two checks (default 5).
- A `lifecycle` value that the SDK does not know is not final until `finalized` is `True`.
- `AnalysisTimeoutError` has `uuid` and `elapsed`. Its message has the last `lifecycle`.

### Score explanation

`get_submission()` returns the live score that the web UI shows, and
`score_breakdown` explains it:

```python
detail = client.get_submission(submission.uuid)
print(detail.score)  # 78.5
print(detail.finalized)  # False while later analysis jobs can still change the score
print(detail.lifecycle)  # queued, running, finalizing, done or failed
if detail.score_breakdown is not None:
    for contributor in detail.score_breakdown.contributors:
        print(contributor.score, contributor.level, contributor.title)
```

- `score: 0` with `level: unknown` means "not measured", not "clean". The levels are `unknown`,
  `informative`, `benign`, `suspicious` and `malicious`, from the lowest to the highest priority.
- A pure URL submission has `score=None` and `score_breakdown=None` until the final URL
  verdict.
- `contributors[].title` is display text. The text can change between releases. Show it,
  do not parse it.
- `score_breakdown.level` is the level of the score rule. It can differ from `level` of the
  submission.
- `score` and `level` are the submission verdict: static analysis, YARA and the behaviour
  run together. `get_verdict()` describes the behaviour run alone.
- `dynamic_verdict` (also on `get_overview_summary()`) is the verdict of the behaviour run
  alone: `level`, `score`, `summary` and `run_notes`. It is `None` until the run is published.
- The detail response also carries `overview.duration_seconds`, `file.history` (other names of the
  same sample), `reports[].metafields` (the analysis options: each key maps to a `value` and a
  `label`), `reports[].region`, `tags[].author` and `dynamic_skipped`. Option values are slugs,
  for example `heavy`, `linux_light`, `tr` and `desktop`.
- A dynamic report with `status == "error"` carries `decline_reason` (`code`, `text`) when the
  submitter can fix the cause, for example an OpenVPN profile without credentials, or with
  `code == "ended_without_behaviour"` when the run ended without recording any behaviour. Show
  `text`.
- For an archive, `file.entrypoint.file_limit_reached` is `True` when the archive held more
  files than the archive file limit, so only `analyzed_files` of its `total_files` files were
  analyzed (`None` when the server does not report it).

### Filename canonicalisation (`dynamic_mimetype_check`)

By default the server appends the real (Magika-detected) extension to the
persisted filename when it disagrees with what the file was named. Opt out per
submission &mdash; sandbox / open-in-browser take it as a `metafields` key, static
/ CDR take it as a top-level kwarg:

```python
# sandbox / open-in-browser → inside metafields
client.create_sandbox_submission(
    "./malware.txt",
    environment="w10_x64",
    metafields={"dynamic_mimetype_check": False, "timeout": 120},
)

# static / CDR → top-level kwarg
client.create_static_submission("./malware.txt", dynamic_mimetype_check=False)
client.create_cdr_submission("./report.doc", dynamic_mimetype_check=False)
```

See [Recipe 13](docs/RECIPES.md#13-control-dynamic_mimetype_check) for the full
breakdown including reading back `FileInfo.is_mimetype_checked` after the
submission completes.

## URL analysis

Submit a URL, then read the scored report. Every URL analysis starts an interactive browser
session; poll `get_url_analysis_session()` for the viewer link.

```python
# Pick an emulated device. Omit the metafield to use the plan default.
presets = client.get_device_presets()
mobile = next(p for p in presets if p.category == "mobile")

created = client.create_url_submission(
    "https://suspicious-landing.example.com/update.php",
    private=True,
    metafields={"timeout": 240, "device_preset": mobile.value},
    configurations={"networkConfig": "<network-config-id>"},
)

# Poll for the viewer link. A session over workspace capacity is queued, not rejected.
session = client.get_url_analysis_session(created.uuid)
if session.state == "queued":
    print(f"Queued ({session.queue_reason}) at position {session.queue_position}")
if session.vnc_available:
    print(f"Viewer: {session.link}")

client.wait_for_completion(created.uuid, timeout=300)
report = client.get_url_analysis(created.uuid)

print(report.threat_score, report.risk_band)          # 88 high
print(report.privacy_score, report.privacy_risk_band)  # 35 medium
if report.impersonation_target is not None:
    print(report.impersonation_target.brand_name)
for hit in report.intel_detections:
    print(hit.source, hit.level)
```

Session control:

- `start_url_analysis_session(uuid)` opens a session on an existing submission.
- `restart_url_analysis_session(uuid)` ends the current session and starts a clean one
  with the same device and network choice.
- `stop_url_analysis_session(uuid)` ends the running session now. The browser report is
  built from what the browser collected so far. The result is a `UrlAnalysisSessionStop`:
  `already_ending` is `True` when the session was already ending. `session.stop_requested_at`
  then holds the request time. A session that has not reached its browser yet, or has
  ended, raises `ConflictError` with `code == "SESSION_NOT_RUNNING"`.
- None of these calls consumes daily submission quota.
- `session.queue_reason` tells why a `queued` session waits: `"workspace_queue"` (the
  workspace is at its concurrent-session capacity; `queue_position` holds the place) or
  `"cluster_capacity"` (the cluster has no room for the browser yet; `queue_position` is
  `None`).
- `restart_url_analysis(uuid)` re-runs the analysis itself. It counts against the
  concurrent-submission quota.

Scoring fields (`threat_score`, `risk_band`, `privacy_score`, `privacy_risk_band`,
`privacy_breakdown`, `privacy_context`, `impersonation_target`,
`completeness`, `intel_detections`, `scored_at`) are `None` or empty until
scoring finishes. Read them after the report reaches `completed`. `risk_band` is `minimal`,
`low`, `medium` or `high`. `privacy_risk_band` is `low`, `medium`, `high` or `critical`.

`report.score_state` is `"scored"`, `"failed"` (scoring ran and failed, `threat_score` is
`None`) or `"not_scored"` (scoring did not run). `report.completeness.browser_collection_note`
is a plain note on the browser evidence. `report.browser_snapshot.sections` lists the names
for `get_url_analysis_browser_section()`. `report.threat_analysis.url_results` is the tree of
checked URLs: the node with `parent_id=None` is the submitted URL and holds its per-source
verdicts (`overview`), `blacklist` flag and `threat_details`. Each source is a snake ID such
as `threatfox_domain`; `source_label` is its display name. `report.sitemap_urls` lists the
URLs of the site sitemap. SSL certificate dates are `valid_from` and `valid_to` (`datetime`).

`report.metafields` and `session.metafields` map each option key of the create request
(`timeout`, `device_preset`, `network_config`, ...) to a `MetafieldEntry` with `value` and
display `label`. `session.metafields["network_config"].source` (`"submit"` or
`"admin_default"`) tells where the network choice came from.

Score explanation, evidence and browser sections (all plans):

```python
explanation = client.get_url_analysis_indicators(created.uuid)
if explanation.snapshot is not None:
    for indicator in explanation.snapshot.indicators:
        print(indicator.id, indicator.source, indicator.disposition)
        for ref in indicator.evidence_refs:
            if ref.available:
                evidence = client.get_url_analysis_indicator_evidence(
                    created.uuid,
                    indicator.id,
                    ref.id,
                    revision=explanation.snapshot.revision,
                    scored_at=explanation.snapshot.scored_at_text,
                )
                print(evidence.text)  # pretty-printed JSON, 8192 characters or fewer

tls = client.get_url_analysis_browser_section(created.uuid, "tls")
print(tls.manifest_hash, tls.data)
```

- `get_url_analysis_indicators(uuid, *, disposition=None)` returns `state` (`"available"`,
  `"pending"` or `"unavailable"`) and the `snapshot`. `disposition="contributing"` keeps
  only the indicators with this disposition; the server takes one value. `unavailable_reason`
  is `"legacy"`,
  `"size_limit"` or `"scoring_error"`. Indicator `title` and `reason` are display text that
  can change; use `id` and `source` in automation. `snapshot.aggregation` holds
  `high_score`, `heuristic_score` and `exempt_score`.
- `get_url_analysis_indicator_evidence(uuid, indicator_id, reference_id, *, revision=None,
  scored_at=None)` returns one evidence item. Pass `snapshot.scored_at_text` as `scored_at`:
  the server compares the text character by character, and the SDK sends a text unchanged. A
  `datetime` is sent in UTC with milliseconds. When `revision` or `scored_at` is `None`, the SDK
  reads the explanation first and uses the snapshot values. `state` is `"unavailable"` when
  the selector is not current: read the explanation again. An unknown indicator or reference
  raises `NotFoundError` (`URL_SCORE_EVIDENCE_NOT_FOUND`).
- `get_url_analysis_browser_section(uuid, section)` accepts `"overview"`, `"findings"`,
  `"tls"` or `"network-summary"` (redirects, hosts and IP addresses). Another name raises
  `NotFoundError` (`URL_BROWSER_SECTION_NOT_FOUND`). A run without browser data raises
  `NotFoundError` (`URL_BROWSER_SECTION_UNAVAILABLE`). The API never returns cookies, full
  network entries, request and response bodies, or the page script list.
- `indicator.evidence` lists at most 8 facts that explain the indicator, and
  `indicator.evidence_total` is the fact count before the cut. Each fact has `kind`
  (`"observed"` or `"would_confirm"`), `label`, `value` and an optional `ref`. When `ref.id`
  is also in `indicator.evidence_refs`, read it with `get_url_analysis_indicator_evidence()`.
  `ref.label` and `evidence_refs[].label` are short display labels. The three fields are `None`
  when the server omits them.

Media from the session:

```python
media = client.list_media_files(created.uuid, source="url_analysis")
for item in media:
    print(item.id, item.kind)  # kind: "video", "screenshot", or None

data = client.get_media_file(created.uuid, media[0].id, source="url_analysis")
```

For a large video, `stream_media_file(uuid, file_id, source=...)` returns a download that
streams the bytes without loading the file into memory. `source` accepts `"dynamic"` or `"url_analysis"`. When omitted, the server picks
`dynamic` if the submission has a dynamic report, otherwise `url_analysis`. A submission
with neither report returns 409.

See [recipe 2](./docs/RECIPES.md#2-submit-a-url-and-get-the-url-analysis-report) for the
full flow.

### Downloaded files

`report.downloaded_files` lists the files that the browser downloaded while it loaded the
page. The list is empty when the browser downloaded nothing.

```python
for item in report.downloaded_files:
    print(item.filename, item.state, item.detected_type, item.size_bytes, item.received_bytes)
    if item.state != "completed" or item.artifact_id is None:
        continue
    # The ZIP has the password "infected". It needs the downloadSample plan permission.
    with client.download_artifact(created.uuid, item.artifact_id) as download:
        download.save(f"{item.sha256}.zip")
    # Analyse the file in the sandbox. The new submission has the URL submission as parent.
    child = client.analyze_artifact(created.uuid, item.artifact_id, environment="w10_x64")
    print(child.uuid)
```

`state` is one of:

- `completed`: the bytes are stored. `artifact_id`, `sha256`, `size_bytes` and `detected_type` are
  set.
- `canceled`: the browser canceled the download.
- `too_large`: a limit stopped the download. `limit_reason` is `too_large`,
  `run_bytes_exceeded` or `file_count_exceeded`.
- `upload_failed`: the platform could not store the bytes.
- `incomplete`: the download still ran when the browser session ended. `received_bytes` is
  set. There is no artifact.

`state`, `initiator` and `limit_reason` accept new server values, so a new value does not
fail the parse.

### Analyse an artifact

`analyze_artifact(uuid, artifact_id, ...)` submits a stored artifact of a submission for
sandbox analysis. It takes the same options as `create_sandbox_submission()`: `environment`,
`auto_select_environment`, `metafields`, `private`, `entrypoint`, `password` and
`configurations`. It counts against the submission quota. An artifact type that the sandbox
does not run, for example a page source, raises `ArtifactNotAnalyzableError`
(`ARTIFACT_NOT_ANALYZABLE`).

## URL download

The server fetches a file from an http or https URL. The plan needs the `urlDownload`
permission (`client.get_user_info().plan_permissions.url_download`). The call waits for the
fetch: 60 seconds at most, 10 redirects at most. The server refuses private targets.

Submit the file for sandbox analysis:

```python
created = client.create_url_download_submission(
    "https://cdn.example.com/tools/setup.zip",
    password="s3cret",  # omitted or empty = "infected"
    environment="w10_x64",
    private=True,
)
print(created.uuid, created.filename, created.detected_type, created.sha256)
print(created.final_url, created.tls_error)  # tls_error: for example "CERT_HAS_EXPIRED"
```

Get the file back without a submission. The body is an AES-256 ZIP with the password
`infected` and one entry, the fetched file. The call counts only against the API request
limit.

```python
with client.download_url("https://cdn.example.com/tools/setup.exe") as download:
    print(download.file_name, download.detected_type, download.size_bytes, download.sha256)
    print(download.final_url, download.tls_error)
    download.save(download.filename)  # "<file_name>.zip"
```

`password` exists only in submit mode. It opens an encrypted archive that the URL
returns. A wrong password raises `BadRequestError` (`ARCHIVE_PASSWORD_INCORRECT`).

Errors:

- `UrlFetchError`: the server cannot fetch the URL. `code` is `URL_TARGET_NOT_ALLOWED`,
  `URL_HOST_UNRESOLVABLE`, `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE`,
  `URL_FETCH_TIMEOUT` or `URL_FETCH_FAILED`. `details` keeps the server details, for
  example `{"host": ..., "reason": ..., "hop": 0}`.
- `FileTooLargeError`: the file is larger than the plan file size limit. `max_bytes` gives
  the limit.
- `PlanFeatureNotAllowedError` (`PLAN_FEATURE_NOT_ALLOWED`, a `PermissionDeniedError`): the
  plan has no `urlDownload` permission.
- `RateLimitError` (`URL_DOWNLOAD_CONCURRENCY_LIMIT_EXCEEDED`): the workspace already has the
  maximum number of `mode="return"` downloads in progress. Wait `retry_after` seconds.
- `ServiceUnavailableError` (`URL_EGRESS_UNAVAILABLE`): the server cannot read its egress
  configuration. The server does not fetch the URL. Wait `retry_after` seconds.

The SDK never sends these `POST` requests again after a read or write timeout.

## Indicators and artifacts

Every malware family of a submission is one item of `submission.families`. One file can hold
more than one family. Example: an Android APK holds two configurations, one for Coper and one
for Octo. The submission then has two families:

```python
for family in completed.families:
    print(family.name, family.source, family.artifacts, family.rules)
# Coper config_extractor [...] [...]
# Octo config_extractor [...] [...]
print(completed.family)  # Coper: the first family that a configuration named
```

`source` tells which engine named the family (`config_extractor` or `yara`). `artifacts` and
`rules` are the evidence. `family` is the first family that a configuration named.
`config_count` counts configurations, not families.

Display text such as `title` can change between releases. Do not join rows on it. Join rows
through artifact IDs: `artifact_index(uuid)` returns every artifact by `id`, and `Indicator.artifacts`,
`YaraRule.artifacts`, `ExtractedConfig.artifacts` and `IoC.found_in` carry those IDs.

```python
uuid = completed.uuid

for row in client.get_indicators(uuid).items:
    # Rows carry the acting process and the related events when the run recorded them.
    print(row.name, row.level, row.score, row.attack_codes, row.why_this_level)
    if row.actor is not None:
        print(row.actor.image, row.actor.pid, row.actor.pid_gen)
    for event in row.related or []:
        print(event.event_id, event.text)
    # Overview rows (YARA, signature check, configuration, URL analysis) have a stable id.
    # source names the engine: every row whose source is not dynamic_scan is an overview row.
    if row.source != "dynamic_scan":
        print(row.id, row.source, row.artifacts)

# Only the findings that set the verdict, with only the fields of a detection list.
for row in client.get_compact_indicators(uuid, in_verdict_chain=True).items:
    print(row.id, row.name, row.level, row.score)

# tier="ioc" leaves out the values that only strings found in the files hold.
for ioc in client.get_iocs(uuid, tier="ioc").items:
    print(ioc.type, ioc.value, ioc.ports)

# The IoC rows of the report: grade, reasons and export state. A file is one item with
# group="file".
for ioc in client.get_iocs(uuid, group="file", grade=["high", "medium"], sort="grade").items:
    print(ioc.id, ioc.type, ioc.value, ioc.grade, ioc.exported, [r.code for r in ioc.reasons])

# The default set is the report set: tier="ioc" and group="file", the same values as
# iocCount. Other sets come from parameters. Filters: artifacts, pid and search.
for ioc in client.get_iocs(uuid, artifacts=["65f0aa000000000000000003"], pid=4120, search="evil").items:
    print(ioc.value, ioc.first_seen_seconds, [ref.endpoint_key for ref in ioc.network_refs])

# Filter by the stored source value; an unknown value raises BadRequestError.
for artifact in client.get_artifacts(uuid, source="dynamic_report", page=1, page_size=50).items:
    print(artifact.filename, artifact.analysis_status, artifact.analysis_reason)
    if artifact.writer is not None:  # the process that wrote the file in the run
        print(artifact.writer.process.name, artifact.writer.process.pid, artifact.writer.guest_path)
    # The engine jobs of the artifact, oldest first.
    for job in client.get_artifact_jobs(uuid, artifact.id):
        print(job.engine_type, job.status, job.error_code)  # error_code: JOB_FAILED, ...

# Memory dumps that no engine analysed, and the process regions each dump came from.
for dump in client.iter_artifacts(uuid, type=["memory_dump"], analysis_status=["not_analyzed"]):
    print(dump.filename, dump.analysis_reason, [(o.process.pid, o.dumped_at) for o in dump.dump_origins])

# Join artifact IDs from YARA rules, IoCs, the kill chain and configurations. The SDK reads
# the artifacts once per client; read the index after the submission is finalized.
artifacts = client.artifact_index(uuid)
for rule in client.iter_yara_rules(uuid, level="malicious"):
    print(rule.rule, rule.tag, rule.family, [artifacts[a].filename for a in rule.artifacts])
for config in client.iter_extracted_configs(uuid):
    print(config.family, config.config_hash, config.c2s)
one = client.get_artifact(uuid, next(iter(artifacts)))

# The generated YARA rule of one artifact. The first call starts the generation.
import time

from threatzone import YaraRulePendingError

artifact_id = client.get_artifacts(uuid).items[0].id
while True:
    try:
        with client.download_artifact_yara_rule(uuid, artifact_id) as download:
            download.save(f"{artifact_id}.yar")
        break
    except YaraRulePendingError as pending:
        time.sleep(pending.retry_after or 10)

# MITRE techniques with names, tactics and the indicators that carry them.
for technique in client.get_mitre_techniques(uuid).items or []:
    print(technique.technique_id, technique.name, technique.tactic_ids, technique.indicator_ids)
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

`ArtifactJob.error_code` is a fixed code (`JOB_FAILED`, `JOB_DEAD_LETTERED`, `JOB_SKIPPED`).
The API never returns the platform error text. `Artifact.download_link` is the path of the
artifact download route; `download_artifact()` needs the `downloadSample` plan permission.
`download_artifact_yara_rule()` needs no plan permission. It raises `YaraRulePendingError` while
the rule is generated, and `NotFoundError` when the artifact does not belong to the submission
(`ARTIFACT_NOT_FOUND`) or an earlier generation failed (`NOT_FOUND`).

## Static scan, strings and CDR

```python
uuid = completed.uuid

report = client.get_static_scan_results(uuid)
if report.file_info is not None:
    # NSRL (National Software Reference Library) match; None when the engine has no value.
    print(report.file_info.real_filename, report.file_info.real_sha256)
for embedded in report.one_note_embedded_files or []:  # onenote reports only
    print(embedded.embedded_file_name, embedded.source_filepath, embedded.entropy)

# Observables and facts of the extracted strings. Values come in full; secret is a label.
facts = client.get_static_scan_string_facts(uuid)
for observable in facts.observables:
    if observable.secret:
        print(observable.kind, observable.value, observable.source)
for fact in facts.facts:
    print(fact.code, fact.capability, fact.matches)

# One window of the extracted strings: search first, then start/end (at most 1000 rows).
page = client.get_static_scan_strings_page(uuid, start=0, end=500, search="telegram")
print(page.total, [item.value for item in page.items])

# CDR details nest for inner files, for example archive members.
cdr = client.get_cdr_results(uuid)
for detail in (cdr.sanitized_file_info.details if cdr.sanitized_file_info else []):
    print(detail.name, detail.action, detail.count, detail.file_name)
    for nested in detail.details:
        print("  ", nested.name, nested.action, nested.sha256)
```

`get_static_scan_string_facts()` and `get_static_scan_strings_page()` are heavy routes. Each API
token can send 30 heavy-route requests each minute; above the limit the call raises
`RateLimitError`. The API and the SDK never mask, cut or hide secret values.

## Live sandbox view

While the sandbox VM runs a file submission, `get_dynamic_session()` returns the state of its
live VNC view and the WebSocket link that the web app opens.

```python
session = client.get_dynamic_session(submission.uuid)  # poll while the run is in progress
if session.state == "running" and session.link is not None:
    open_vnc_viewer(session.link)  # your RFB-over-WebSocket client; the link is a secret
print(session.vnc_available, session.expires_at)  # expires_at: datetime of the analysis end
```

- Only the user who submitted the file and the admins of its workspace get `link`. Every
  other caller gets `None`. Treat the link as a credential and do not log it.
- `state` is `"unavailable"` before the VM starts and after the run ends.
- A URL submission raises `ReportUnavailableError` (`DYNAMIC_REPORT_UNAVAILABLE`); use
  `get_url_analysis_session()` for its live browser view.

## Processes, behaviours and syscalls

```python
uuid = completed.uuid

# (pid, pid_gen) identifies one process when the OS reuses a pid. Each field is None on
# reports that do not record it.
for process in client.get_processes(uuid).items:
    print(process.pid, process.pid_gen, process.origin, process.image, process.exited_at)

# Kill chain: process starts, dropped files and memory dumps, as in the web UI.
killchain = client.get_killchain(uuid)
for group in killchain.dropped_files:
    for dropped in group.files:
        if dropped.artifact_id is not None:  # None: no stored copy of this file
            with client.download_artifact(uuid, dropped.artifact_id) as download:
                download.save(f"{dropped.artifact_id}.bin")

# Index filters: the same server-side filters and counts as the web UI.
page = client.get_behaviours(
    uuid,
    pids=[1508],
    operations=["regsetvalue"],          # any of, case-insensitive
    fields={"key": ["run", "runonce"]},  # sent as field.key; text the detail contains
    sort="time",
)
print(page.total, page.sorted_by, [event.subject for event in page.items])

summary = client.get_behaviour_summary(uuid)  # totals, by type / operation / process, exits
facets = client.get_behaviour_facets(uuid, "operation", search="reg", first=20)

# "Find in events": count the events whose subject contains each text (no case).
matches = client.get_behaviour_matches(uuid, ["payload.dll", "HKCU\\Software\\Run"])
for match in matches.items:
    print(match.needle, match.count, match.first_event_id, match.samples, match.complete)
    if match.first_event_id is not None:
        first = client.get_behaviours(uuid, event_ids=[match.first_event_id]).items[0]
        print(first.operation, first.subject)

# Search the raw syscall log page by page. `next` is None after the last page.
result = client.search_syscalls(uuid, search="NtCreateFile", failed_only=True)
while True:
    for hit in result.items:
        print(hit.line, hit.raw)
    if result.next is None:
        break
    result = client.search_syscalls(
        uuid, search="NtCreateFile", failed_only=True, after_line=result.scanned_to
    )

# Raw files (the plan needs the downloadReport permission).
with client.download_behaviour(uuid) as download:
    download.save("behaviour.json")
with client.download_syscalls(uuid) as download:
    download.save("syscalls.txt")
```

The index parameters (`pids` to `sort`) and the summary, facet and match routes read the
behaviour index. When no index exists, the server starts the index build and answers from a
direct read of the behaviour file. When that read cannot answer, these calls raise
`BehaviourIndexBuildingError` (`503 BEHAVIOUR_INDEX_BUILDING`, a subclass of
`BehaviourIndexingError`) after the SDK retries; `retry_after` gives the seconds to wait.
`get_behaviours()` without the index parameters (`event_ids` is allowed) reads the behaviour
file and does not need the index. `get_behaviours()` with an index parameter,
`get_behaviour_summary()`, `get_behaviour_facets()`, `get_behaviour_matches()`,
`search_syscalls()`, `get_killchain()`, `download_behaviour()` and `download_syscalls()` are
heavy routes: each API token can send 30 heavy-route requests per minute, summed over all heavy
routes. Above the limit they raise `RateLimitError` with `code == "RATE_LIMIT_EXCEEDED"`, and
`retry_after` gives the seconds to wait. `get_behaviour_matches()` sends each text as one `search`
parameter (at most 200 texts, 2 to 260 characters each), so a comma is part of the text.
`complete` is `False` when the read limit stopped the scan; then the counts are too low. An empty
list filter (for example `pids=[]`) raises `ValueError` before the SDK sends the request; pass
`None` to leave out a filter.
`get_killchain()` returns `artifact_id` instead of a download link. `dump_collector_enabled` is
`False` when the memory dump collector did not run; then an empty `mem_dumps` does not tell that
no dump was possible.

## Network

```python
uuid = completed.uuid

# Every network list returns a ListEnvelope: the rows are in items, the count in total.
page = client.get_tcp_connections(uuid, page_size=100, skip=0)
print(f"{len(page.items)} of {page.total} TCP rows")
for row in page.items:
    print(row.destination_ip, row.domain, row.ptr_domain, row.app_proto, row.bytes_to_server)
for row in client.iter_udp_connections(uuid):  # every row, page by page
    print(row.destination_ip, row.destination_port)

# Packet payloads of one row, as bytes. The payloads are not masked.
http_row = client.get_http_requests(uuid).items[0]
for pair in client.get_http_request_packets(uuid, http_row.id).items:
    print(pair.method, pair.url, pair.body.data if pair.body else None)
tcp_packets = client.get_tcp_connection_packets(uuid, page.items[0].id)  # also: UDP

# The network map: endpoints in the Hosts order of the report (rank), with their priority
# (grade), reasons and patterns; summary holds the Hosts counts. Then the alerts and every flow of one host.
endpoints = client.get_network_endpoints(
    uuid, attribution=["sample", "sample_child"], group=["sample"]
)
for endpoint in endpoints.items:
    print(endpoint.rank, endpoint.key, endpoint.grade, endpoint.patterns)
host = endpoints.items[0].key
flows = client.get_network_host_flows(uuid, host, attribution=["sample", "sample_child"])
for alert in flows.alerts:
    print(alert.signature, alert.severity, alert.count)
for flow in client.iter_network_host_flows(uuid, host, attribution=["sample", "sample_child"]):
    print(flow.protocol, flow.remote_ip, flow.remote_port, flow.count)

# Decrypted HTTPS capture (the plan needs the downloadReport permission).
if client.get_network_summary(uuid).https_pcap_available:
    with client.download_https_pcap(uuid) as download:
        download.save("https.pcap")
```

`get_network_endpoints()` and `get_network_host_flows()` are heavy routes, with the same
per-token limit as the other heavy routes. Send the same `attribution` to both, so the flows
match the rows of the endpoint. An unknown host returns an empty page. A packet route raises
`NotFoundError` (`NETWORK_ROW_NOT_FOUND`) when the row ID does not belong to the submission.

## Reports and exports

```python
uuid = completed.uuid

# PDF: wait for the background render (bounded by `timeout`, default 600 s).
with client.download_pdf_report(uuid) as download:
    download.save("report.pdf")

# PDF without waiting: raises PdfReportPendingError while the render runs.
status = client.get_pdf_report_status(uuid)  # analysis_in_progress / queued / generating / ready

with client.download_stix_report(uuid) as download:  # STIX 2.1 bundle
    download.save("bundle.json")
with client.download_html_report(uuid) as download:
    download.save("report.html")

# The exported IoC rows as one file: csv, text, stix or misp.
# stix and misp need the stixReport plan permission; without it the call raises
# PlanFeatureNotAllowedError (feature "stixReport"). The values are not masked.
with client.download_iocs(uuid, format="csv") as download:
    download.save("iocs.csv")
# The filters of the IoC table of the web UI.
with client.download_iocs(uuid, format="text", types=["domain", "url"], search="example") as d:
    d.save("domains.txt")

# AI analyst report: AiReport (HTTP 200) or AiReportPending (HTTP 202).
from threatzone import AiReportPending

report = client.get_ai_report(uuid)
if isinstance(report, AiReportPending):
    print(f"AI report is {report.status}. Try again later.")
elif report.status == "failed" and report.error is not None:
    print(f"AI report failed: {report.error.code}")

# Queue a new AI report (submitter or workspace admin, final score, uses one quota unit).
# 409 raises ConflictError (AI_REPORT_NOT_FINALIZED / AI_REPORT_IN_PROGRESS);
# a used daily quota raises RateLimitError with retry_after.
queued = client.regenerate_ai_report(uuid)  # AiReportRegenerateResult, status == "queued"

# Plan permissions and the AI report quota.
account = client.get_user_info()
if account.plan_permissions is not None and not account.plan_permissions.download_report:
    print("The plan cannot download the network capture.")
print(f"AI reports used: {account.user_info.limits_count.ai_report_count}")
print(f"AI quota resets at: {account.ai_report_resets_at}")

# Chat bot and webhook requests from the decrypted HTTPS capture.
for entry in client.iter_network_exfil_requests(uuid):
    print(entry.api, entry.api_method, entry.target, entry.level)

# The SHA-256 search returns one page (server default: 20 rows).
matches = client.search_by_sha256("<sha256>", page=2, page_size=100).items
# scope="public": only public submissions of all workspaces, also URL submissions whose
# downloaded payload has this SHA-256. The default scope is "workspace".
public_matches = client.search_by_sha256("<sha256>", scope="public")
```

## Verdict and run notes

```python
# The verdict with its narrative and story, as the web report shows it.
verdict = client.get_verdict(uuid)  # a field is None when the run did not measure it
print(verdict.level, verdict.score, verdict.summary)
if verdict.story is not None:
    for step in verdict.story.steps:
        print(step.t_offset_seconds, step.process.name, step.text)

# How the run went: Java console output (full stored text), cut-short facts and notes.
run = client.get_run(uuid)
if run.java_output is not None:
    print(run.java_output.text)
for note in run.run_notes:
    print(note.text)  # show the text; note.code is for automation
```

`get_verdict()` and `get_run()` need a dynamic report; without it they raise
`ReportUnavailableError`. The framework writes the verdict, story and note text. The text can
change between releases: show it, do not parse it.

## Write actions

These calls change a submission or its live session. They use no submission quota, send no
`Idempotency-Key` and are not retried after a read or write timeout, except `DELETE` calls.

Tags, the private flag and delete work for the owner of the submission and for the admins of its
workspace. Other callers get `PermissionDeniedError`.

```python
from threatzone import NotFoundError, TagLimitReachedError

try:
    tags = client.add_submission_tag(uuid, "campaign-7")
except TagLimitReachedError:
    print("The submission already has 3 user tags.")
else:
    print([tag.value for tag in tags.items])

client.remove_submission_tag(uuid, "campaign-7")

detail = client.set_submission_private(uuid, True)

try:
    client.delete_submission(uuid)
except NotFoundError:
    print("The submission is already deleted.")
```

- A submission holds at most 3 user tags. The fourth raises `TagLimitReachedError`
  (`409 TAG_LIMIT_REACHED`), a subclass of `ConflictError`. A tag that the submission already
  has raises `ConflictError` (`409 CONFLICT`). A tag value has 1 to 24 characters; another
  value raises `BadRequestError` (`INVALID_REQUEST_BODY`, `field == "value"`). Both tag calls
  return `ListEnvelope[Tag]` with every tag. A user tag has `type == "user"`.
- `set_submission_private(uuid, private)` returns the `Submission`. A plan without private
  submissions raises `PlanFeatureNotAllowedError`.
- The SDK sends a `DELETE` again after a timeout. When the first call deleted the submission,
  the retry raises `NotFoundError`. The submission is deleted in that case. The same holds
  for `remove_submission_tag()`.
- `extend_dynamic_session(uuid)`, `stop_dynamic_session(uuid)` and
  `extend_url_analysis_session(uuid)` return `SessionState`: `state`, `expires_at`,
  `remaining_seconds`, `extensions_used` and `extensions_max`. `state` is `stopped` after a stop.

```python
state = client.extend_dynamic_session(uuid)
print(f"{state.extensions_used} of {state.extensions_max} extensions used")
print(f"{state.remaining_seconds} s left, until {state.expires_at}")
```

- A session that is not running raises `ConflictError` with
  `code == "SESSION_NOT_RUNNING"`. An extend past `extensions_max` raises it with
  `code == "SESSION_EXTENSION_LIMIT_REACHED"`. `extend_url_analysis_session()` on a submission
  without a session raises `NotFoundError` (`SESSION_NOT_FOUND`).
- When the session service does not answer, the session calls raise `ServiceUnavailableError`
  (`SESSION_SERVICE_UNAVAILABLE`). While the dynamic report is still in progress, a second
  `stop_dynamic_session()`, or an `extend_dynamic_session()` after a stop, can succeed or raise
  it until the run state settles.
- An extend call that times out can still have used an extension. Read `extensions_used` from
  `get_dynamic_session()` or `get_url_analysis_session()` before you call again.

## Core concepts

- **Submissions** — one analysis target (file or URL) with a stable `uuid`, a workspace
  owner, a `private` flag, and up to four reports.
- **Reports** — `dynamic`, `static`, `cdr`, `url_analysis`. Independent. Every report
  carries its own `status`, `level`, `score`; `submission.has_errors()` is `True` when a
  report ended in `error`.
- **Lifecycle** — `submission.lifecycle` is `queued`, `running`, `finalizing`, `done` or
  `failed`. `submission.is_complete()` is `True` when `finalized` is `True` or `lifecycle` is
  `done` or `failed`; `wait_for_completion()` polls until then.
- **Observation streams** — the dynamic report produces `indicators` (rule hits),
  `iocs` (concrete IOC values), `behaviours` (OS-level operations), and `syscalls`
  (raw log lines).
- **Artifacts** — files produced or extracted during analysis; keyed by `id`. `hashes.sha256` is `None` when the hash was not computed.
- **Access control** — public submissions are visible to every API key; private
  submissions are workspace-scoped. A private submission of another workspace raises
  `NotFoundError` (404, `NOT_FOUND`), the same error as a missing submission.

## Async

`AsyncThreatZone` mirrors `ThreatZone` method-for-method:

```python
import asyncio
from threatzone import AsyncThreatZone

async def main() -> None:
    async with AsyncThreatZone(api_key="<your-api-key>") as client:
        account = await client.get_user_info()
        print(account.email)

asyncio.run(main())
```

Use `asyncio.gather()` for concurrent fan-out. See [recipe 10](./docs/RECIPES.md#10-use-the-async-client).

## Errors

Every error inherits from `ThreatZoneError`. HTTP errors additionally inherit from
`APIError`. They carry the error code on `.code` and the parsed error envelope on `.body`.
Branch on `.code`, never on `.message`. Download errors carry the code too.

| Status | Exception | When |
|---|---|---|
| — | `ThreatZoneError` | Base class. Catch for a single safety net. |
| — | `APIError` | HTTP error base class. `.status_code`, `.body`, `.response`. |
| 400 | `BadRequestError` | `INVALID_QUERY_PARAM` (also for a malformed UUID or ID). `INVALID_REQUEST_BODY` for a body value or an upload form part (`metafields`, `configurations` or `file`). `.field` names the first field that failed, for example `pageSize`. |
| 400 | `ArtifactNotAnalyzableError` | `ARTIFACT_NOT_ANALYZABLE`: `analyze_artifact()` named an artifact type that the sandbox does not run. Subclass of `BadRequestError`. `.artifact_id`, `.artifact_type`. |
| 400, 422, 502, 504 | `UrlFetchError` | `URL_TARGET_NOT_ALLOWED`, `URL_HOST_UNRESOLVABLE`, `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE`, `URL_FETCH_FAILED`, `URL_FETCH_TIMEOUT`: the server cannot fetch the URL of a URL download. `.details`. |
| 413 | `FileTooLargeError` | `FILE_TOO_LARGE`: the fetched file is larger than the plan file size limit. `.max_bytes`. |
| 401 | `AuthenticationError` | `UNAUTHORIZED`: missing or invalid API key. |
| 402 | `PaymentRequiredError` | `WORKSPACE_INACTIVE`: the workspace is not active. Renew the plan or contact the workspace owner. |
| 403 | `PermissionDeniedError` | `FORBIDDEN` (the workspace has no access to the module, or the caller does not own the submission), `PLAN_API_ACCESS_DENIED` (the plan has no API access; a retry does not help), `LICENSE_INVALID`. |
| 403 | `PlanFeatureNotAllowedError` | `PLAN_FEATURE_NOT_ALLOWED`: the plan does not include a permission or a requested option. Subclass of `PermissionDeniedError`. `.feature`, `.field`. |
| 404 | `NotFoundError` | `NOT_FOUND` for a missing submission and for a private submission of another workspace; `ARTIFACT_NOT_FOUND`, `MEDIA_NOT_FOUND`, `SESSION_NOT_FOUND` and other route codes. `.field`, `.missing`. |
| 409 | `ReportUnavailableError` | `*_REPORT_UNAVAILABLE`: required report not yet available. Carries `.code`, `.submission_uuid`, `.required_report`, `.current_status`, `.available_reports`. |
| 409 | `ConflictError` | Any other `409`, for example `CONFLICT`, `RESTART_IN_PROGRESS`, `SESSION_NOT_RUNNING`, `SESSION_EXTENSION_LIMIT_REACHED`, `AI_REPORT_IN_PROGRESS`, `AI_REPORT_NOT_FINALIZED`, `RETENTION_CONFLICT`, `RETENTION_HANDLER_BLOCKED`. `TagLimitReachedError` (`TAG_LIMIT_REACHED`) is a subclass. |
| 409 | `RetentionHeldError` | `RETENTION_HELD`: the submission is under legal hold, so `delete_submission()` did not delete it. Subclass of `ConflictError`. |
| 410 | `RetentionExpiredError` | `RETENTION_EXPIRED`: the requested data expired under the retention policy. A retry does not help. `.category`, `.expired_at`, `.reason`. |
| 413 | `BehaviourTooLargeError` | `BEHAVIOUR_TOO_LARGE`: the behaviour file or the index scan is above the read limit. `.size_bytes`, `.max_bytes`, `.download_route`. |
| 403 | `QuotaGroupNotInPlanError` | `QUOTA_GROUP_NOT_IN_PLAN`: the plan does not include the request group of the route. A retry does not help. Subclass of `PermissionDeniedError`. `.group`. |
| 429 | `RateLimitError` | `.code`: `RATE_LIMIT_EXCEEDED` (heavy-route limit), `SUBMISSION_LIMIT_EXCEEDED` (daily or concurrent submission limit), `AI_REPORT_QUOTA_EXCEEDED`. Has `.retry_after`. |
| 429 | `QuotaExceededError` | `QUOTA_EXCEEDED`: the monthly limit of a request group is used up. The SDK never retries it. Subclass of `RateLimitError`. `.group`, `.limit_value`, `.resets_at`, `.retry_after`. |
| 429 | `MinuteRateLimitError` | `RATE_LIMITED`: one token sent too many requests of a group in one UTC minute. The SDK retries an idempotent request after a short `Retry-After`. Subclass of `RateLimitError`. `.group`, `.limit_value`, `.retry_after`. |
| 502 | `BehaviourUnreadableError` | `BEHAVIOUR_UNREADABLE`: the stored behaviour file is not valid. Subclass of `InternalServerError`. |
| 503 | `ServiceUnavailableError` | Any other `503`. Subclass of `InternalServerError`. Has `.retry_after`. |
| 503 | `RetentionUnresolvedError` | `RETENTION_UNRESOLVED`: the server cannot tell now if the data is available. Try again after `.retry_after` seconds. Subclass of `ServiceUnavailableError`. `.category`. |
| 503 | `StoragePressureError` | `STORAGE_PRESSURE`: the storage is almost full. The routes that start an analysis can raise it, and the server did not start the analysis. On-premise, the ten routes that start an analysis send it while an administrator turned on the intake pause and a disk is at the critical level. Subclass of `ServiceUnavailableError`. Has `.retry_after`. |
| 503 | `StorageUnavailableError` | `STORAGE_UNAVAILABLE`: the storage of the platform is temporarily unavailable, because the sample store is busy or stored report data cannot be read. A create route that raises it made no submission. Subclass of `ServiceUnavailableError`. Has `.retry_after`. |
| 503 | `BehaviourIndexBuildingError` | `BEHAVIOUR_INDEX_BUILDING`: the server builds the behaviour index. Subclass of `BehaviourIndexingError` and `ServiceUnavailableError`. Has `.retry_after`. |
| 503 | `QuotaUnavailableError` | `QUOTA_UNAVAILABLE`: the server cannot check the submission quota. No submission was created. Subclass of `ServiceUnavailableError`. Has `.retry_after`. |
| 5xx | `InternalServerError` | Server-side failure. |
| — | `TimeoutError` | HTTP request timed out. |
| — | `ConnectionError` | Network-level failure. |
| — | `AnalysisTimeoutError` | `wait_for_completion()` passed its deadline. The message has the last `lifecycle`. `.uuid`, `.elapsed`. |
| 202 | `YaraRulePendingError` | YARA rule generation still in progress. `.retry_after`. |
| 202 | `PdfReportPendingError` | PDF report not ready (`download_pdf_report(wait=False)`, or the wait reached its timeout). `.retry_after`. |

```python
from threatzone import ReportUnavailableError, ThreatZone

try:
    indicators = client.get_indicators("00000000-0000-0000-0000-000000000000")
except ReportUnavailableError as exc:
    if exc.code == "DYNAMIC_REPORT_UNAVAILABLE":
        print(f"Dynamic report not ready (status: {exc.current_status}).")
```

See [recipe 9](./docs/RECIPES.md#9-discriminate-errors-by-their-code-field) for the full
discrimination pattern and [recipe 7](./docs/RECIPES.md#7-handle-the-reportunavailableerror-exception)
for the recommended retry loop.

### Expired data

A retention policy can remove report details and files after some time. The verdict, the score
and the overview findings stay. A call for removed data raises `RetentionExpiredError`:

```python
from threatzone import RetentionExpiredError, RetentionUnresolvedError

try:
    processes = client.get_processes(submission.uuid)
except RetentionExpiredError as exc:
    print(f"{exc.category} expired at {exc.expired_at} ({exc.reason}).")
except RetentionUnresolvedError as exc:
    print(f"The state is not known now. Try again in {exc.retry_after} seconds.")
```

`Submission.availability` lists the state of each data category before you ask for the data:

```python
detail = client.get_submission(submission.uuid)
if detail.availability is None:
    print("The retention state is not known.")
else:
    for entry in detail.availability:
        print(entry.category, entry.state, entry.expires_at)
```

`None` means not known: the server cannot read the retention state, or the server is older than
Threat.Zone 3.11.0. It does not mean that the data expired. Request the data and handle the error.

## Documentation

| Document | Purpose |
|---|---|
| [Recipes](./docs/RECIPES.md) | Runnable examples covering common tasks. |
| [Type Reference](./docs/TYPES.md) | Pydantic model overview grouped by feature area. |

## Testing utilities

The SDK ships a stateful in-process fake Threat.Zone API for consumer-side tests. A private
submission of another workspace returns 404 `NOT_FOUND`, as the API does.

```python
from threatzone import ThreatZone
from threatzone.testing import FakeThreatZoneAPI, scenarios

fake = FakeThreatZoneAPI()
scenarios.seed_malicious_pe(fake, sha256="a" * 64)

client = ThreatZone(
    api_key="test-key",
    base_url="https://fake.threat.zone/public-api",
    http_client=fake.as_httpx_client(),
)
```

Available scenarios: `seed_malicious_pe`, `seed_benign_document`, `seed_cdr_document`,
`seed_phishing_url`, `seed_static_only_submission`,
`seed_private_cross_workspace`.

Switches for error paths: `fake.rate_limit_heavy_routes(retry_after=60)` makes the heavy routes
return 429 `RATE_LIMIT_EXCEEDED`, `fake.mark_quota_unavailable(retry_after=30)` makes the
create routes return 503 `QUOTA_UNAVAILABLE`, and `fake.mark_session_service_unavailable()`
makes the session commands return 503 `SESSION_SERVICE_UNAVAILABLE`. `fake.reset()` ends all
three.

Every list route of the fake returns the list envelope. Helpers for list tests:

- `fake.default_uuid`, `fake.url_uuid`, `fake.paged_uuid` and `fake.empty_uuid` create a
  completed submission on first read: a malicious PE, a phishing URL, a submission with 23
  indicators, and a submission with no rows.
- A submission of the fake walks `lifecycle` `queued`, `running`, `finalizing` and `done`.
  For `wait_for_completion()` tests, these properties create a submission on first read:
  `fake.finalizing_uuid` (`finalizing` on the first poll, `done` on the next),
  `fake.failed_uuid` (`failed`), `fake.stuck_uuid_timeout_300` (a dynamic report with a
  300-second requested time that never ends), `fake.stuck_static_uuid` (only a static report,
  never ends), `fake.future_lifecycle_uuid` (`lifecycle` `archived`, never finalized) and
  `fake.no_reports_uuid` (`reports: []`, stays `queued`).
- `fake.requests_for("get_indicators")` counts the logged requests of one route.
  `fake.last_request` is the last logged request.
- `fake.force_next("/submissions/<uuid>/indicators?page=2")` sends that `next` in every later
  response of the route, until `fake.reset()`.

The submission detail of the fake sends `availability: []`. Set another value with
`fake.set_availability()`. `None` is the answer of a server that cannot read the retention state:

```python
from threatzone import RetentionAvailability

fake.set_availability(
    fake.default_uuid,
    [RetentionAvailability(category="dynamic_details", state="expired", expired=1)],
)
```

The fake supports `analyze_artifact()`, `create_url_download_submission()`,
`download_url()` and `get_dynamic_session()`: the live view of a file submission is `running`
with a link while its dynamic report is `in_progress`. A URL report of the fake lists one
completed downloaded file for each artifact of the submission.

## Development

```bash
uv sync --all-extras --dev
uv run pytest tests/
uv run ruff check src/ tests/
uv run mypy src/threatzone
uv build
```

All tests run in-process against `FakeThreatZoneAPI` — no network, no API token. Live
smoke-testing uses the scripts in `examples/` with `PUBLIC_API_TOKEN` exported; see
`examples/README.md`.

GitHub Actions workflows can be exercised locally via `act` — see
[`.github/workflows/README.md`](./.github/workflows/README.md).

## Links

- [Threat.Zone platform](https://threat.zone)
- [Public API reference](https://app.threat.zone/public-api/docs)
- [PyPI package](https://pypi.org/project/threatzone/)
- Contact: info@malwation.com

## License

MIT — see [LICENSE](LICENSE).

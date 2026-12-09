# Threat.Zone Python SDK Type Reference

Every SDK response is a fully typed Pydantic v2 model. This page is a scannable map of
the model hierarchy, grouped by feature area. For the full field list of any model, read
the source in [`src/threatzone/types/`](../src/threatzone/types/) &mdash; the Pydantic
models are the canonical schema.

All models:

- `populate_by_name=True` &mdash; they accept **either** the camelCase API field name
  **or** the snake_case Python attribute.
- Use `model.model_dump(by_alias=True)` to get JSON back in the API's camelCase shape.
- Are importable from `threatzone.types` (e.g. `from threatzone.types import Indicator`).

## Deprecated fields

The API removes these fields in its next release. They still parse, default to `None` (or an
empty list) when the server leaves them out, and raise a `DeprecationWarning` when you read
them. Move off them now.

| Field | Read instead |
|-------|--------------|
| `Indicator.rule_source` | `Indicator.id` to join rows |
| `Indicator.score_factors`, `score_result`, `score_cap` | `Indicator.score` |
| `Indicator.finding_source` | `Indicator.source` |
| `Indicator.author`, `Indicator.score_maximum`, `MitreTechniqueUsage.score_maximum` | nothing (`system` and `100` on every row) |
| `IndicatorRelated.signal_id` | `IndicatorRelated.event_id` |
| `VerdictDecisive.source` | `VerdictDecisive.text` |
| `IoC.raw_type` | `IoC.type` |
| `KillchainDroppedFile.raw_path` | `KillchainDroppedFile.path` |
| `KillchainDroppedFile.path_authority`, `path_authority_reason`, `source_actor_bound`, `capture_closed` | `retention` and `retention_detail` |
| `KillchainInventoryCoverage.counts` | nothing |
| `KillchainProcess.tid`, `Process.tid`, `ProcessTreeNode.tid` | nothing (`0` on every row) |
| `NetworkEndpoint.max_alert_severity` | `NetworkEndpoint.max_alert_severity_level` |
| `NetworkThreat.metadata` | nothing |
| `SubmissionOverviewJobs.completed` | `SubmissionOverviewJobs.finished` |
| `UrlAnalysisResponse.job_id`, `verdict_provenance`, `extracted_file` | `downloaded_files` for files |
| `UrlAnalysisBrowserSnapshot.job_id`, `revision` | nothing |
| `UrlAnalysisIpInfo.threat_status` | `UrlAnalysisResponse.threat_analysis` |
| `UrlScoreExplanation.schema_version`, `scoring_version`, `pass_` | nothing |
| `UrlScoreIndicator.original_rule_score`, `weighted_points`, `suppressed_by` | `title`, `reason` and `level` |
| `UrlScoreBrowserSnapshot.job_id` | nothing |
| `UrlAnalysisBrowserSection.job_id` | `UrlAnalysisBrowserSection.revision` |
| `AiReport.job_id`, `AiReportPending.job_id` | nothing |
| `ModuleInfo.module_id` | `ModuleInfo.module_name` |

`IndicatorRelated.signal_id`, `VerdictDecisive.source`, `RunNote.code` and `DnsQuery.type` are
optional, so a response without them parses. `RunNote.code` is not deprecated.

---

## Submissions

Top-level submission types. Returned by `create_*_submission()`, `list_submissions()`,
`get_submission()`, `search_by_sha256()`, and `wait_for_completion()`.

| Type | Purpose | Endpoints |
|------|---------|-----------|
| `SubmissionCreated` | Thin envelope for a freshly queued submission: `uuid`, `message`, `sha256`, `dynamic_skipped`. Also returned by `analyze_artifact()`. `dynamic_skipped` (`DynamicSkipped`: `reason`, `platform`, `architecture`) is set when a sandbox submission was accepted for static analysis only, because no environment of the plan can run the sample. | `POST /submissions/*`, `POST /submissions/:uuid/artifacts/:artifactId/analyze` |
| `UrlDownloadSubmission` | Subclass of `SubmissionCreated` returned by `create_url_download_submission()`: `uuid`, `message`, `sha256`, `filename`, `detected_type`, `mimetype`, `size`, `final_url`, `tls_error`, `dynamic_skipped`. `tls_error` is the certificate error code of the first TLS hop that failed verification, or `None`. | `POST /submissions/url_download` (`mode: "submit"`) |
| `SubmissionListItem` | One row in a paginated list. Carries enrichment (indicators rollup, overview). `url` is the submitted URL of a URL submission, or the URL that the server fetched a file submission from (`None` for an upload); `filename` and `sha256` are `None` for a URL submission. It also carries `score`, `level_reasons`, `family`, `families`, `config_extracted`, `config_count`, `updated_at`, `hashes`, `ai_report` (`SubmissionAiReportBrief`: `status`, `level`, `confidence`), `lifecycle`, `finalized` and `finalized_at` (the same meaning as on `Submission`). `search_by_sha256()` returns the same row as `ListEnvelope[SubmissionListItem]`. `families` has the same meaning as `Submission.families`. | `GET /submissions`, `GET /submissions/search/sha256/:sha256` |
| `PaginatedSubmissions` | List envelope with `items`, `total`, `page`, `page_size`, `next`. | `GET /submissions` |
| `Submission` | Full submission detail including `file`, `mitre_techniques`, `overview`, `score_breakdown`, `lifecycle`, `finalized`, `finalized_at`, `dynamic_verdict`, `dynamic_skipped`. `dynamic_verdict` is the verdict of the behaviour run alone (`DynamicVerdictBrief`); `None` for a legacy report and until the run of the current attempt is published. `finalized` is `True` after the platform stamps the final score; while it is `False`, `score` and `level` can still change and analysis jobs can still add indicators, IoCs and artifacts. `finalized_at` is the stamp time (`None` until then). `lifecycle` is `SubmissionLifecycle`: `queued`, `running`, `finalizing` (every report is done and the final score is not stamped yet), `done`, `failed`, or a new value. `score` is the live score that the web UI shows; it is `None` for a pure URL submission until the final URL verdict. `level_reasons` lists the codes that explain `level`. `families` is the list of `SubmissionFamily` (`name`, `source`, `artifacts`, `rules`). Every malware family found in the submission, one object per family. `families` is a list because one file can hold more than one family. Example: one Android APK holds two configurations, one for Coper and one for Octo. The submission then has two families, `Coper` and `Octo`, both with `source` `config_extractor`. `family` is the first family that a configuration named, here `Coper`. `source` tells which engine named the family (`config_extractor` or `yara`); `artifacts` and `rules` are the evidence. `config_count` counts configurations, not families. `config_extracted` is `True` when `config_count` is above 0. | `GET /submissions/:uuid` |
| `SubmissionOverview` | Aggregated analysis status + job progress (`status`, optional `jobs`, `duration`). `jobs` is `SubmissionOverviewJobs` (`total`, `succeeded`, `failed`, `skipped`, `finished`, `completed`); `completed` is deprecated and always equals `finished`. `duration` is the longest report run time in seconds; only `get_submission()` sends it. | Nested in `Submission` and `SubmissionListItem` |
| `SubmissionIndicatorsRollup` | Severity rollup attached to a submission (`levels`, `artifact_count`). | Nested in `Submission` and `SubmissionListItem` |
| `ReportStatus` | Per-report state (`type`, `status`, `level`, `score`, `duration`, `format`, `operating_system`, `metafields`, `metafield_values`, `metafield_value_labels`, `execution_duration_seconds`, `decline_reason`). `decline_reason` (`DeclineReason`: `code`, `text`) is set on a `dynamic` report with `status` `error` when the run did not start for a cause the submitter can fix, or with `code` `ended_without_behaviour` when the run ended without recording any behaviour; show `text`. `metafield_value_labels` names the options whose stored value is a database id (`trace_profile`, `region_preset`, `device_preset`); show it to people and send `metafield_values` back. `score` is a `float` or `None`. `metafields` is a `dict[str, str]` of the analysis options as the web UI shows them (option name to selected value); only `get_submission()` sends it. `metafield_values` is the typed form keyed by the metafield key (`dict[str, MetafieldValue]`, for example `{"timeout": 120}`), and `execution_duration_seconds` is the `timeout` option of a dynamic report. Read these two in code. | Nested `reports[]` on `Submission` |
| `ScoreBreakdown` | Explanation of `Submission.score`: `level`, `score`, `cap`, `contributors`. Only `get_submission()` sends it. `None` for a pure URL submission, before the overview exists, and when the stored score does not come from the current score rule. | `GET /submissions/:uuid` |
| `ScoreContributor` | One finding with a large effect on the score: `source`, `title`, `score`, `level`. At most ten, largest effect first. | Nested in `ScoreBreakdown.contributors` |
| `DynamicVerdictBrief` | `{level, score, summary, run_notes}`. The verdict of the behaviour run alone: `level` and `score` equal `get_verdict()`, `run_notes` equals `get_run().run_notes`. `level` can differ from `Submission.level`. | `Submission.dynamic_verdict`, `OverviewSummary.dynamic_verdict` |

**Levels.** `ThreatLevel` lists the levels in priority order. `LEVEL_PRIORITY` maps each level to its sort position. A level that is not in the map is new to this SDK version.

| Level | Priority | Meaning |
|---|---|---|
| `unknown` | 0 | Not measured. `score: 0` with `level: unknown` means not measured, not clean. |
| `informative` | 1 | Findings that carry no risk. |
| `benign` | 2 | No malicious behavior found. |
| `suspicious` | 3 | Some indicators of malicious behavior. |
| `malicious` | 4 | Confirmed malicious behavior. |

A request parameter takes the closed `ThreatLevel`. A response field is `ThreatLevel | str`.

**Discriminative fields.**

- `Submission.level` is `ThreatLevel | str`. A level that the server adds later stays a string.
- `Submission.type` is `Literal["file", "url"] | str`.
- `search_by_sha256(..., scope=...)` takes `SubmissionSearchScope` (`workspace` or `public`).
  `workspace` (the server default) reads the file submissions of your workspace and the public
  file submissions of other workspaces. `public` reads only public submissions of all
  workspaces, also URL submissions whose downloaded payload has the SHA256.
- `Submission.reports[].status` is `ReportStatusValue` (`error`, `not_started`, `accepted`, `in_progress`, `clean_up`, `completed`, or a new value).
- `Submission.reports[].type` is `ReportType` (`dynamic`, `static`, `cdr`, `url_analysis`, `open_in_browser`, or a new value).
- `Submission.is_complete()` returns `True` when `finalized` is `True`, or `lifecycle` is `done` or `failed`. The report statuses do not count: a submission with no reports, or with every report done and no final score, is not complete. A `lifecycle` value that the SDK does not know is not complete while `finalized` is `False`.
- `requested_analysis_seconds(submission)` returns the requested analysis time of the `dynamic` report in seconds (`execution_duration_seconds`), or `None`. `wait_for_completion()` uses it for its default deadline.
- `DeclineReason.code` is `DeclineReasonCode` (`vpn_credentials_missing`, `vpn_auth_rejected`, `vpn_profile_invalid`, `vpn_unreachable`, `sample_too_large`, `sample_unsupported`, `archive_unreadable`, `timeout_out_of_range`, `start_arguments_rejected`, `ended_without_behaviour`, or a new value). Treat an unknown code as no reason.
- `DynamicSkipped.reason` is `no_environment_in_plan` or a new value; `platform` is `linux`, `android`, `macos` or `windows`; `architecture` is `x64`, `arm64` or `None`.
- `ScoreContributor.level` and `ScoreBreakdown.level` are a `ThreatLevel` or a new value. `ScoreBreakdown.level` is the level of the score rule; it can differ from `Submission.level`.
- `ScoreContributor.title` is display text. The text can change between releases. Do not parse it.
- `search_by_sha256()` and `list_submissions()` return `SubmissionListItem` rows. The detail-only fields (`score_breakdown`, `file`, `mitre_techniques`) are not on the row.
- `list_submissions()` and `iter_submissions()` take `family` (one `family` parameter for each name) and `config_extracted` (`true` or `false`).

Related: `Tag`, `FileInfo`, `Hashes` (in `threatzone.types.common`).

---

## Indicators Surface

Everything under the "observation" streams produced by the analysis pipeline. Every type
in this group carries the list envelope (`items`, `total`, `page`, `page_size`, `next`).

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Indicator` | A single rule hit with cross-reference IDs. Fields: `id`, `source`, `name`, `description`, `in_verdict_chain`, `category`, `level`, `score`, `score_maximum`, `pids`, `pid_gens`, `attack_codes`, `attempted_attack_codes`, `event_ids`, `syscall_line_numbers`, `author`, `rule_source`, `why_this_level`, `not_observed`, `outcome`, `score_note`, `score_factors`, `score_result`, `score_cap`, `related`, `actor`, `target`, `t_offset_seconds`, `span_seconds`, `occurrences`, `finding_source`, `artifacts`, `dynamic_indicator_id`, `url_analysis`. `rule_source`, `score_factors`, `score_result`, `score_cap`, `finding_source`, `author` and `score_maximum` are deprecated. | `GET /submissions/:uuid/indicators` |
| `IndicatorRelated` | A behaviour event related to the row: `event_id`, `signal_id` (deprecated), `text`. | nested in `Indicator.related` |
| `IndicatorUrlAnalysis` | `{indicator_id, rule_id, family, checked_url, confidence, evidence_paths}`. Set only on URL analysis overview rows. `indicator_id` is the `UrlScoreIndicator.id` of the row. | nested in `Indicator.url_analysis` |
| `IndicatorActor` | The process that did the behaviour: `image`, `pid`, `pid_gen`, `lineage`. | nested in `Indicator.actor` |
| `IndicatorTarget` | The object that the behaviour acted on: `kind`, `value`. | nested in `Indicator.target` |
| `IndicatorsResponse` | `{items, total, page, page_size, next, levels}` envelope. `levels` is a `{malicious, suspicious, benign, informative}` severity rollup. `get_indicators(uuid, in_verdict_chain=True)` returns only the rows of the finding that set the dynamic verdict and the overview rows that set the submission level. | same |
| `CompactIndicator` / `CompactIndicatorsResponse` | `get_compact_indicators()` (`view=compact`): rows with only `id`, `name`, `description`, `level`, `score`, `attack_codes`, `attempted_attack_codes`, `in_verdict_chain`, `actor`, `target`, `t_offset_seconds`, `event_ids`, `artifacts`, in the same envelope. | `GET /submissions/:uuid/indicators?view=compact` |
| `IndicatorLevels` | Severity counts: `malicious`, `suspicious`, `benign`, `informative`. | nested |
| `IoC` | `{type, value, raw_type, tier, ports}` and the fields of its IoC row: `id`, `source`, `sources`, `state`, `binding`, `description`, `recorded_value`, `grade`, `reasons` (`IoCReason`: `code`, `text`, `effect`, `ref`; `ref` is `IoCReasonRef`: `yara_rule`, `artifact_id`, `pid`, `family`, `alert_count`), `label`, `label_detail`, `exported`, `not_exported_reason`, `first_seen_seconds` (seconds from the run start), `process` (`IoCProcess`), `found_in` (`IoCFoundIn`), `file` (`IoCFile`), `resolved_ips`, `family`, `network_refs` (`IoCNetworkRef`: `protocol`, `endpoint_key`, `connection_id`, `request_id`). The row fields are `None` or empty on older servers and when the server cannot read the IoC rows. `raw_type` is deprecated. | `GET /submissions/:uuid/iocs` |
| `IoCsResponse` | Paginated IoC envelope with `labelled_count`, the number of labelled values. | same |
| `YaraRule` | `{rule, level, tag, family, artifacts}`. `level` is the threat level of the rule (`unknown` when the server does not map the rule class). `tag` is the rule class as the engine names it. `family` is the malware family that the rule names, or `None`. | `GET /submissions/:uuid/yara-rules` |
| `YaraRulesResponse` | Paginated YARA rule envelope. | same |
| `ExtractedConfig` | `{family, config_hash, config, c2s, artifacts}`. One item for each distinct configuration: the same configuration on two artifacts is one item with both IDs in `artifacts`. `family` is `None` when the extractor named no family. `config` is a free-form family-specific dict. `c2s` is a list of `ConfigC2` (`raw`, `host`, `port`, `url`): `raw` is a URL or `host:port`, the other fields are its parsed parts or `None`. | `GET /submissions/:uuid/extracted-configs` |
| `ExtractedConfigsResponse` | Paginated extracted config envelope. | same |
| `Artifact` | `{id, filename, size, type, source, hashes, tags, analysis_status, analysis_trigger, analysis_reason, download_link, writer, dump_origins, protection, region_detail, trigger, reason, pid_gen}`. SHA-256 is under `hashes.sha256`. `writer` (`ArtifactWriter`: `guest_path`, `pid`, `process_name`) is the process that wrote a file of the dynamic run, or `None`. `dump_origins` (`ArtifactDumpOrigin`: `pid`, `process_name`, `offset_start`, `offset_end`, `timestamp`) lists the process memory regions of a `memory_dump` artifact; it is empty for other types. `protection`, `region_detail`, `trigger`, `reason` and `pid_gen` describe a memory dump, or are `None`. `get_artifact(uuid, artifact_id)` returns one item; `artifact_index(uuid)` maps every `id` to its artifact. | `GET /submissions/:uuid/artifacts`, `GET /submissions/:uuid/artifacts/:artifactId` |
| `ArtifactHashes` | `{md5, sha1, sha256}`. | nested in `Artifact` |
| `ArtifactsResponse` | Artifact envelope (`items`, `total`, `page`, `page_size`, `next`). Without `page` and `page_size`, every artifact is returned and `page_size` equals `total`. | same |
| `ArtifactJob` | One engine analysis job of an artifact: `engine_type`, `status`, `error_code`. `get_artifact_jobs()` returns a list (the `items` of the envelope), oldest first. | `GET /submissions/:uuid/artifacts/:artifactId/jobs` |
| `EmlAnalysis` | Parsed `.eml` artifact: `headers`, `other_headers`, `attachments`, `qr_results`, `artifact`. | `GET /submissions/:uuid/eml-analysis` |
| `MitreResponse` | `{techniques: List[str], items, total, page, page_size, next, attack_version, domain}`. `attack_version` is the ATT&CK catalog version (`"20.0"`); `domain` is `AttackDomain` (`enterprise` or `mobile` for an Android report), and `items` holds only the techniques of that domain. Sorted, de-duplicated MITRE IDs. `items` has one `MitreTechniqueUsage` for each matched technique that is in the ATT&CK catalog of the platform, sorted by `technique_id`. A code that is not in the catalog is in `techniques` but not in `items`, so `items` can be shorter than `techniques`. | `GET /submissions/:uuid/mitre` |
| `MitreTechniqueUsage` | `{technique_id, name, tactic_ids, score, score_maximum, in_verdict_chain, attempted, indicator_ids}`. `tactic_ids` lists every tactic of the technique in matrix order. `attempted` is `True` when every carrying indicator marks the technique attempted (a request that the sandbox did not confirm). `score` is the highest score (0 to 100) of the indicators that carry the technique. `score_maximum` is deprecated (always `100`). `indicator_ids` are `Indicator.id` values. | nested in `MitreResponse` |
| `StaticScanResponse` | Static report singleton, discriminated by `report_format`. Format-specific keys stay in `.model_extra`. | `GET /submissions/:uuid/static-scan` |
| `StaticScanFileInfo` | `{md5, sha1, sha256, ssdeep, mime_type, file_type, entropy, filesize, real_filename, real_sha256}`. | nested in `StaticScanResponse` |
| `StaticScanOneNoteEmbeddedFile` | One `oneNoteEmbeddedFiles[]` entry of an `onenote` report. Read it with `StaticScanResponse.one_note_embedded_files`. | same |
| `StringFacts` | `{observables, facts, total, truncated}`. | `GET /submissions/:uuid/static-scan/string-facts` |
| `StringObservable` | `{kind, value, count, display, host, detail, source, secret}`. | nested in `StringFacts` |
| `StringFact` | `{code, value, capability, matches, count, names}`. | nested in `StringFacts` |
| `StringsPage` | `{items, total, start, end, download_link}`. | `GET /submissions/:uuid/static-scan/strings/items` |
| `StringItem` | `{value, from_source, blacklist, hint}`. | nested in `StringsPage` |
| `CdrResponse` | CDR singleton: `sanitized`, `removed`, `sanitized_file_info`, `elapsed_time`. | `GET /submissions/:uuid/cdr` |
| `CdrSanitizedFileInfoDetail` | `{name, action, data, count, sha256, description, file_name, details}`. `details` nests the same model. | nested in `CdrSanitizedFileInfo` |
| `SignatureCheckResult` | Per-artifact code-signing verification result. | `GET /submissions/:uuid/signature-check` |
| `SignatureCheckResponse` | Envelope. | same |
| `OverviewSummary` | Aggregated counts for the whole submission: `level`, `level_reasons`, `family`, `families` (same meaning as `Submission.families`), `config_extracted`, `indicators`, `behavior_event_count`, `behavior_event_count_available`, `syscall_count`, `ioc_count`, `yara_rule_count`, `config_count`, `artifact_count`, `mitre_technique_count`, optional `network`, `dynamic_verdict`. `ioc_count` counts the IoC rows in the `ioc` tier without a label; it equals `get_iocs(tier="ioc", group="file").total`. | `GET /submissions/:uuid/summary` |

**Discriminative fields.**

- `Indicator.level` is `IndicatorLevel = Literal["malicious", "suspicious", "benign"] | str`. A new server value does not fail the parse.
- `Indicator.author` is `Literal["system", "user"] | None`. Deprecated: `system` on every row.
- `Indicator.score` is `float`. The API can send a fractional score. An integer score keeps its value.
- `Indicator.score_maximum` is `int | None` and deprecated: every score is on the 0-100 scale. See [Deprecated fields](#deprecated-fields).
- `Indicator.summary` is `str | None`: a one-sentence plain-language summary, sent for Windows V2 schema 2.1 rows only. `None` on legacy rows and when the API does not send it. On rows with a summary, `description` holds the long analyst text.
- `Indicator.in_verdict_chain` is `bool | None`: `True` when the indicator is part of the finding that set the verdict. It is `None` on legacy rows.
- The Windows V2 fields of `Indicator` are `None` on legacy rows, on rows that do not carry them, and when an older server omits them:
  - `pid_gens` is `list[int] | None`: the PID generation of each entry in `pids`, in the same order. Use `pids[i]` and `pid_gens[i]` together to identify one process.
  - `why_this_level` and `outcome` are `str | None`, and `not_observed` is `list[str] | None` (schema 2.1 rows).
  - `score_note` is `str | None`: the score note as stored. The text can change between analysis versions. For machine use, read `score`.
  - `related` is `list[IndicatorRelated] | None`. The list is not cut. `IndicatorRelated.event_id` is `None` when the event has no behaviour event.
  - `actor` is `IndicatorActor | None`, `target` is `IndicatorTarget | None`. Their nullable fields are `None` when the analysis did not record them.
  - `t_offset_seconds` and `span_seconds` are `float | None` (seconds). `occurrences` is `int | None`.
- Rows from the submission overview have a stable `id` since Threat.Zone v3.9.0 (the id of the dynamic row they link to, or a 24-character hex id); older servers send `""`. Every row whose `source` is not `dynamic_scan` is an overview row. On these rows, `source` (`str | None`, for example `static_scan`, `config_extractor`, `ioc_extractor` or `dynamic_scan`) is the engine that produced the row. `artifacts` (`list[str] | None`) lists the related `Artifact.id` values. `dynamic_indicator_id` (`str | None`) is the `id` of the dynamic row that a `dynamic_scan` overview row describes.
- `Artifact.source` is `ArtifactSource` (`dynamic_report`, `static_report`, `url_report`, `unpacker`, `config_extractor`, `yara_generator`, `user_upload`, `manual`, or a new value). `get_artifacts(uuid, source=...)` returns only the artifacts with that value. An unknown value raises `BadRequestError`. `get_artifacts(uuid, type=[...], analysis_status=[...])` returns only the artifacts of these types (`ArtifactTypeFilter`) and analysis states (`ArtifactAnalysisStatusFilter`); both lists are sent as comma-separated values.
- `Artifact.analysis_status` is `ArtifactAnalysisStatus` (`not_analyzed`, `analyzing`, `analyzed`, `failed`, `skipped`, or a new value). `not_analyzed` means no engine job was created. `Artifact.analysis_trigger` is `ArtifactAnalysisTrigger` (`auto`, `manual`, or a new value), `None` when no analysis started. `Artifact.analysis_reason` is the error code of a `skipped` or `failed` analysis (for example `ARTIFACT_TOO_LARGE`, `JOB_FAILED`, `JOB_SKIPPED`, or `AUTO_ANALYSIS_LIMIT` when the automatic analysis limit of the submission was full), never free text. `Artifact.download_link` is the path of the artifact download route; that route needs the `downloadSample` plan permission. All four are `None` when an older server omits them.
- `ArtifactJob.engine_type` is `ArtifactJobEngineType` (`ioc_extractor`, `yara_scanner`, `config_extractor`, `dynamic_scan`, `static_scan`, `signature_checker`, `cdr`, `eml_analyzer`, `url_analysis`, or a new value). `ArtifactJob.status` is `ArtifactJobStatus` (`pending`, `queued`, `running`, `waiting_callback`, `success`, `retrying`, `failed`, `skipped`, or a new value). `ArtifactJob.error_code` is `ArtifactJobErrorCode` (`JOB_FAILED`, `JOB_DEAD_LETTERED`, `JOB_SKIPPED`, or a new value) or `None` for every other status. The API never returns the platform error text.
- `IoC.type` is `IoCType = Literal["ip", "domain", "url", "email", "sha512", "sha256", "sha1", "md5", "registry", "path", "uuid", "mutex", "pipe", "scheduled_task", "service", "registry_value", "root_certificate", "config_hash", "file"] | str`. `file` is a file with all its hashes, listed with `group="file"`. The server compares the stored type text without case, so a stored `IP` is `ip`. Unexpected values become `path` today; a new server value does not fail the parse.
- `IoC.tier` is `IoCTier` (`ioc`, `strings`, or a new value) or `None` on older servers. `strings` is a value that only strings found in the files of the submission hold; it is not counted as an IoC and is never exported. `get_iocs(uuid, tier="ioc")` returns only the indicators (`IoCTierFilter`: `ioc`, `strings` or `all`; the server default is `all`). Servers before the release that adds IoC tiers reject `tier` with `BadRequestError`; every row they return is an indicator, so call `get_iocs()` without `tier` there.
- `IoC.ports` is `list[int] | None`: the ports an IP or domain IoC was contacted on. `None` when no port was recorded.
- The IoC row literals accept new values: `IoCSource` (`network`, `file`, `host`, `config`, `url_analysis`, `static`), `IoCState` (`contacted`, `attempted`, `looked_up`, `resolved_only`, `configured`, `static`, `submitted`, `ran`, `written`, `downloaded`, `created`), `IoCBinding` (`exact`, `actor`, `inferred`), `IoCGrade` (`high`, `medium`, `low`), `IoCLabel` (`shared_infrastructure`, `known_component`, `partial_capture`, `unattributed`, `dead_drop_text`, `package_file`), `IoCInfraCategory`, `IoCNotExportedReason`, `IoCReasonCode` (documented in the API guide `iocs.md`) and `IoCReasonEffect` (`raises`, `lowers`, `note`).
- `get_iocs()` takes the IoC row filters `source`, `grade` (`IoCGradeFilter`: a grade or `none`), `exported`, `labelled` (`exclude`, the server default, `include`, `only`), `group` (`value`, the server default, or `file`) and `sort` (`default` or `grade`). Older servers reject them with `BadRequestError`. When the server cannot read the IoC rows, a request with one of them raises `ServiceUnavailableError` (`STORAGE_UNAVAILABLE`).
- `YaraRule.level` is `ThreatLevel | str`. `get_yara_rules(level=...)` and `iter_yara_rules(level=...)` take the closed `ThreatLevel`.
- `Artifact.type` is `ArtifactType` (16-value literal including `sample`, `memory_dump`,
  `file_dump`, `pcap`, `yara_rule`, `email_file`, `email_attachment`, `embedded_file`,
  `page_source`, &hellip;). Unknown values from a newer server are kept as plain strings.
- `CdrSanitizedFileInfoDetail.data` is `list[str] | dict[str, object] | str | None`. The API
  sends a list of strings.
- `CdrSanitizedFileInfoDetail.action` is `CdrAction` (`removed`, `sanitized`, `skipped`, or a
  new value). `count`, `description` and `file_name` are `None` when the engine did not record
  them. `sha256` is `list[str] | None`. `details` holds the nested items of an inner file, for
  example a member of an archive; it is empty when there are none and on older servers.
- `StaticScanFileInfo.real_filename` and `real_sha256` come from the NSRL (National Software
  Reference Library) check. Both are `None` when the engine did not record a value and on older
  servers.
- `StaticScanResponse.one_note_embedded_files` is `list[StaticScanOneNoteEmbeddedFile] | None`.
  It is `None` when the report has no `oneNoteEmbeddedFiles` key. The new engine fields
  (`extension`, `identity`, `filesize`, `entropy`, `last_modified_time`, `embedded_file_name`,
  `source_filepath`) are `None` when the engine did not record them. `entropy` goes from 0 to
  8; 7.0 or more is a signal of packed, compressed or encrypted content, not a verdict.
- `StringObservable.kind` is `StringObservableKind` (`url`, `domain`, `ip`, `email`, `wallet`,
  `bot-token`, `webhook`, `command`, `registry`, `path`, or a new value). `value`, `display` and
  `source` always hold the full text. `secret` is a label for filters only: the API and the SDK
  never mask, cut or hide secret values. The server returns at most 500 observables of each
  kind; `StringFacts.truncated` is `True` when a kind had more.
- `StringFact.value` is a label. The text can change; use `code` for machine use.
- `StringsPage.total` is the number of strings that match `search` (all strings without
  `search`). `start` and `end` are the window the server applied.
- `OverviewSummary.network` is `Optional` &mdash; `None` on submissions without a
  completed dynamic report. `OverviewSummary.network` also carries `counts_available`,
  `availability`, `source_scope`, `exfil_request_count`, `windows_background_count` and
  `host_app_background_count` (same meaning as in `NetworkSummary`). When `counts_available`
  is `False` the counts are 0 and do not mean the sample had no network activity.
- `OverviewSummary.behavior_event_count_available` is `False` when the behaviour index of the
  run is not built yet, so `behavior_event_count` is 0 and not a real count. `None` on older
  servers.

Cross-references: `Indicator.pids` points at `Process.pid` (see Dynamic Scan), 
`Indicator.attack_codes` at `MitreResponse.techniques`, `Indicator.syscall_line_numbers`
at `SyscallsResponse.items`, `IoC.found_in[].artifact_id` / `YaraRule.artifacts` / 
`ExtractedConfig.artifacts` / overview `Indicator.artifacts` / `KillchainDumpFile.artifact_id`
at `Artifact.id`, `Indicator.related[].event_id` at `BehaviourEvent.event_id`, and
`Indicator.dynamic_indicator_id` at the `id` of a dynamic `Indicator` row. `artifact_index(uuid)`
maps every `Artifact.id` of a submission to its artifact; read it after `finalized` is `True`.

---

## Dynamic Scan

Process, behaviour, network, and syscall data captured during sandbox execution. Every
type in this group is only populated when the submission has a completed **dynamic**
report. Every endpoint is guarded by `ReportStatusGuard('dynamic')`; read the code of 
`ReportUnavailableError.code` to branch on "report not yet ready" vs. "report errored".

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Process` | Single observed process with `pid`, `ppid`, `pid_gen`, `origin`, `tid` (deprecated), `name`, `cmd`, `cwd`, `image`, `method`, `timestamp`, `exit_timestamp`, `network`, `events`. `(pid, pid_gen)` identifies one process when the OS reuses a pid. `origin` is `ProcessOrigin` (`sample`, `shell`, or a new value). `timestamp` and `exit_timestamp` are unix seconds (`float`). Each new field is `None` when the report does not record it and on older servers. | `GET /submissions/:uuid/processes` |
| `ProcessesResponse` | Envelope wrapping a `List[Process]`. | same |
| `ProcessNetwork` / `ProcessNetworkItem` | Per-process network activity (`count` is authoritative, `items` may be truncated). Each item is `{ip, port, protocol, ip_version}`; `protocol` is lower case (`tcp`, `udp`, &hellip;). | nested |
| `ProcessEvents` / `ProcessEventItem` | Per-process system events (files, registry, &hellip;). | nested |
| `ProcessTreeNode` | Recursive spawn-tree node. Does **not** carry network/events &mdash; only `pid`, `ppid`, `pid_gen`, `origin`, `tid` (deprecated), `name`, `cmd`, `cwd`, `children`. Each `(pid, pid_gen)` is its own node. `pid_gen`, `origin` and `cwd` are `None` when the report does not record them and on older servers. | `GET /submissions/:uuid/processes/tree` |
| `ProcessTreeResponse` | `{nodes: List[ProcessTreeNode]}`. | same |
| `DynamicSession` | `{state, vnc_available, link, expires_at}`. Live VNC view of the sandbox VM of a file submission (Threat.Zone v3.9.6 or later). Unlike the other routes of this group, it answers 200 for any file submission, also while no run is in progress. `state` is `DynamicSessionState` (`running`, `unavailable`, or a new value). `link` is the `wss://` URL of the view; only the submitter and the admins of its workspace get it, every other caller gets `None`. Treat it as a credential. `expires_at` is the Unix milliseconds of the analysis end, or `None`. A URL submission raises `ReportUnavailableError` (`DYNAMIC_REPORT_UNAVAILABLE`). | `GET /submissions/:uuid/dynamic/session` |
| `Killchain` | `{dump_collector_active, artifact_inventory_coverage, created_processes, dropped_files, mem_dumps}`. The kill chain timeline that the web UI kill chain view shows. Heavy route: above the per-token limit the API returns 429 (`RateLimitError`). | `GET /submissions/:uuid/killchain` |
| `KillchainProcess` | `{pid, pid_gen, origin, ppid, tid, process_name, image, cmd, method, work_dir, timestamp, exit_timestamp, events, network}`, in report order. `tid` is deprecated. `work_dir` is the same value as `Process.cwd`. `events` and `network` are `ProcessEvents` and `ProcessNetwork`. | nested |
| `KillchainDroppedFileGroup` / `KillchainDroppedFile` | One group for each writing process (`pid`, `pid_gen`, `process_name`, `executable_path`, `files`). A file has `path` (the path in the analysis machine), `sha256`, `file_size`, `timestamp`, `artifact_id`, `analysis_status`, `analysis_reason` and the Windows V2 fields `raw_path`, `path_authority`, `path_authority_reason`, `source_actor_bound`, `capture_closed` (all five deprecated), `retention`, `retention_detail`, `pid_gen`, `event_seq`, `guest_size`. `guest_size` is the size of the file in the analysis machine when the sandbox kept only part of it or none of it (`sha256` is then `None`). | nested |
| `KillchainMemoryDumpGroup` / `KillchainMemoryRegion` / `KillchainDumpFile` | One group for each dumped process (`pid`, `process_name`, `executable_path`, `regions`). A region has `offset_start`, `offset_end` (hex strings) and `dumps`. A dump (`KillchainDumpFile`) has `file_name` (the name of the stored dump file, not a path in the analysis machine), `sha256`, `file_size`, `timestamp`, `artifact_id`, `analysis_status`, `analysis_reason`. | nested |
| `KillchainInventoryCoverage` / `KillchainCoverageCount` | `{source_status, source_error, counts, unretained_rows_omitted}`. Coverage of the Windows V2 dropped-file inventory. `counts` (deprecated) are `(name, value)` rows sorted by name. | nested in `Killchain` |
| `BehaviourEvent` | OS-specific behaviour event with `type`, `pid`, `ppid`, `pid_gen`, `process_name`, `operation`, `event_id`, `event_count`, `syscall_line_number`, `timestamp`, `subject`, `details`. `timestamp` is a `float` (seconds) or `None`; Windows V2 events have fractional seconds, and an event without a time has `0`. `subject` is the object the event acted on, as the web UI shows it (command line, path, registry key, mutex, endpoint or API name). `pid_gen` and `subject` are `None` when the server has no value and on older servers. With an index parameter, `details` holds the values that the web UI shows. | `GET /submissions/:uuid/behaviours` |
| `BehavioursResponse` | `{items, total, page, page_size, next, total_exact, sorted_by, many_processes_match}`. `total_exact` is `False` when a read limit stopped the count, so `total` is a lower bound; `None` on older servers. `sorted_by` is `BehaviourPageOrder` (`eventId`, `time`, `file`, or a new value). The last two fields are set only when the request used an index parameter. | same |
| `BehaviourSummary` | `{total, first_timestamp, last_timestamp, by_type, by_operation, by_process, exits}`. The counts that the web UI shows above the Behaviour view. `by_type` and `by_operation` hold at most 200 `BehaviourValueCount` values; `by_process` holds at most 500 `BehaviourProcessCount` rows (`process_id`, `process_name`, `count`, `first_timestamp`, `last_timestamp`); `exits` holds `BehaviourExit` rows (`process_id`, `event_id`, `status`). | `GET /submissions/:uuid/behaviours/summary` |
| `BehaviourFacets` | `{items, total, page, page_size, next, complete, scanned_rows}`. `items` are `BehaviourValueCount` (`value`, `count`), most frequent first. `complete` is `False` when the read limit stopped the scan, so the counts are too low. | `GET /submissions/:uuid/behaviours/facets` |
| `BehaviourMatches` | `{items, total, page, page_size, next}`. One `BehaviourMatch` for each distinct text of `get_behaviour_matches()`, in the request order; empty when the run has no behaviour file. The "find in events" counts of the web UI. Heavy route. | `GET /submissions/:uuid/behaviours/match` |
| `BehaviourMatch` | `{needle, count, first_event_id, samples, complete, scanned_rows}`. `count` is the number of events whose `subject` contains `needle`, without case. `first_event_id` is the smallest matching `event_id`, or `None`. `samples` holds up to three distinct matching subjects, in file order, not masked. `complete` is `False` when the read limit stopped the scan, so the count is too low. Texts that differ only in case get the same counts. | nested in `BehaviourMatches` |
| `BehaviourEventSort` / `BehaviourFacetField` / `BehaviourFieldFilterKey` | Parameter values of `get_behaviours(sort=...)` (`eventId`, `time`), `get_behaviour_facets(field)` (`operation`, `type`, `processName`, `function`, `subject`) and the `fields` keys (`path`, `key`, `mutex`, `cmd`, `status`, `value`, &hellip;). | parameters |
| `BehaviourOs` | Deprecated compatibility alias; the endpoint derives the OS from the submission. | same |
| `SyscallsResponse` | `{items: List[str], total, page, page_size, next, first_line}`. `items` are raw unparsed log lines. `items[i]` is line `first_line + i`, the same number as `BehaviourEvent.syscall_line_number`. `first_line` is `None` when `items` is empty and when an older server omits it. | `GET /submissions/:uuid/syscalls` |
| `SyscallSearchResult` | `{lines, next_from_line, scanned_to, total_count, done, truncated, busy, retry_after_seconds}`. `lines` are `SyscallSearchLine` (`line`, `raw`). Send `next_from_line` as `after_line` to get the next page; it is `None` when the scan read the last line. `busy` is `True` when the server did not scan; then `total_count` is `None` and `retry_after_seconds` gives the wait. | `GET /submissions/:uuid/syscalls/search` |
| `NetworkSummary` | `{dns_count, http_count, tcp_count, udp_count, threat_count, pcap_available, exfil_request_count, counts_available, availability, source_scope, windows_background_count, https_pcap_available, has_https_inspection, unattributed_pcap_available, attribution_counts, unattributed_counts, submission_only_alerts}`. `exfil_request_count` gives the entries of `get_network_exfil_requests()`; it is not set to 0 when `counts_available` is `False`. `windows_background_count` and `host_app_background_count` give the rows that the counts and lists omit by default. Legacy reports send `counts_available=True`, `availability=None`, `source_scope=None`; all three are `None` when an older server omits them. `https_pcap_available` tells that `download_https_pcap()` has a file. `unattributed_pcap_available` is `True` when `download_pcap()` returns the full capture of a `submission_unattributed` report. `unattributed_counts` and `submission_only_alerts` are `None` when the report has none. Every field after `windows_background_count` is `None` when an older server omits it. | `GET /submissions/:uuid/network/summary` |
| `NetworkAvailability` | `{state, reason, coverage}`. Network evidence state of a Windows V2 report. | nested in `NetworkSummary` |
| `NetworkAttributionCounts` / `NetworkSourceCounts` | `{dns, http, tcp, udp, threats}`, each `{sample, sample_child, sensor_only, windows_background, host_app_background}`. Rows of each list by source, also the `windows_background` rows. Rows without a stored source count as `sample`. | nested in `NetworkSummary` |
| `NetworkUnattributedCounts` | `{dns, http, tcp, udp, threats}`. Records of the sensor summary of an older report that no sample process is linked to. The lists do not return them. | nested in `NetworkSummary` |
| `NetworkSubmissionOnlyAlerts` | `{scope, source, total, omitted, rows}`. Suricata alerts outside the remote addresses of the sample (`source_scope == "submission_ip_scoped"`). `scope` (which traffic the alerts cover) and `source` (where the alerts come from) are one analyst sentence each, or `None`; they are not codes, and their text can change. `rows` are at most 100 `NetworkSubmissionOnlyAlertRow` (`line_number`, `sid`, `signature`, `severity`, `protocol`, `ip_version`, `source_ip`, `destination_ip`). `get_network_threats()` does not return them. | nested in `NetworkSummary` |
| `NetworkRowSource` | `{attribution, attribution_reason, process, ip_version}` on every network row. `attribution` is `NetworkAttribution` (`sample`, `sample_child`, `sensor_only`, `windows_background`, `host_app_background`, or a new value). `process` is the `ProcessRef` of the linked process, or `None` when unknown. `ip_version` is `4` or `6`, or `None` when the row has no address. | base of the network rows |
| `ProcessRef` | `{pid, pid_gen, name, image, cwd}`. The process that a row points at. `(pid, pid_gen)` identifies one process. | nested in the network rows and `NetworkExfilRequest` |
| `DnsQuery` | `{id, host, type, rcode, records, answered, timeshift_seconds, source_scope}` plus the `NetworkRowSource` fields. `answered` is `False` for a query that got no answer. `rcode` is the DNS response code (`NOERROR`, `NXDOMAIN`, &hellip;); it is `TIMEOUT` for a query that got no answer. | `GET /submissions/:uuid/network/dns` |
| `HttpRequest` | `{id, host, ip, port, country, source_scope}` plus the `NetworkRowSource` fields &mdash; slimmed-down shape. Read the method, URL, headers and bodies with `get_http_request_packets(uuid, row.id)`. | `GET /submissions/:uuid/network/http` |
| `Connection` | `{id, protocol, source_ip, source_port, destination_ip, destination_port, domain, ptr_domain, asn, country, packets, app_proto, hostname, pkts_to_server, pkts_to_client, bytes_to_server, bytes_to_client, packets_total, packets_omitted, connect_outcome, timeshift_seconds, source_scope}` plus the `NetworkRowSource` fields. Used for both TCP and UDP. `connect_outcome` is `ConnectOutcome`: `established`, `no_response`, `refused` or `not_captured` (the process monitor saw the connect, but the capture holds no flow). `domain` is the best host name of `destination_ip` (DNS answer, TLS SNI, HTTP `Host`, reverse DNS, then sensor host name); `ptr_domain` is the reverse DNS name and can differ. `app_proto`, `hostname` and the `pkts_*`/`bytes_*` counters come from the live network sensor. `packets_omitted` counts the capture packets that the report packet limit left out. | `GET /submissions/:uuid/network/tcp`, `GET /submissions/:uuid/network/udp` |
| `ConnectionPackets` | `{sent, received, empty}`. | nested |
| `NetworkThreat` | Suricata alert: `signature`, `description`, `severity`, `priority`, `protocol`, `app_proto`, `source_ip`, `source_port`, `destination_ip`, `destination_port`, `timeshift_seconds`, `metadata` (deprecated), `details`, optional `tls`, `capture`, `source_scope`, plus the `NetworkRowSource` fields. `timeshift_seconds` is the alert time from the run start, or `None` when unknown. `details` holds the rule details; the TLS fields are in `tls` only. | `GET /submissions/:uuid/network/threats` |
| `NetworkThreatTls` | TLS fingerprint block: `version`, `sni`, `ja3_hash`, `ja3s_hash`, `ja3_string`, `ja3s_string`. Present iff `app_proto == "tls"`. | nested in `NetworkThreat` |
| `NetworkExfilRequest` | Chat bot and webhook requests from the decrypted HTTPS capture: `api`, `kind`, `host`, `method`, `api_method`, `target_id`, `target`, `request_bytes`, `reply_status`, `request_count`, `capture`, `first_seen_at`, `score`, `level`, `process`, `text`. `target` is the request target as sent, with the full bot token or webhook secret. `first_seen_at` is the time of the first request. `level` is `ThreatLevel` (or a new value). `process` is a `ProcessRef`. Every field is `None` when the server omits it. | `GET /submissions/:uuid/network/exfil-requests` |
| `ListEnvelope[T]` | Return type of the six network list methods. `items` holds the rows of the page; `total` counts the rows that match the request without `skip` and `page_size`, with the same filters. `next` is the link of the next page, or `None` on the last page. | network lists |
| `NetworkHttpPackets` | `{items, total, page, page_size, next, truncated, source_scope}`. `items` are at most 200 `NetworkHttpPacket` values (`timeshift_seconds`, `url`, `method`, `destination_ip`, `destination_port`, `port_known`, `headers`, `body`, `response`). `response` is a `NetworkHttpPacketResponse` (`timeshift_seconds`, `destination_ip`, `destination_port`, `headers`, `status_code`, `body`) or `None`. When `port_known` is `False` (a sensor summary record of an older report), the ports are 0 and the headers and bodies are `None`. | `GET /submissions/:uuid/network/http/:requestId/packets` |
| `NetworkFlowPackets` | `{protocol, ip_version, source_ip, source_port, destination_ip, destination_port, items, total, page, page_size, next, truncated, source_scope}`. `items` are at most 200 `NetworkFlowPacket` values (`type`, `data`). `type` is `NetworkPacketDirection` (`send`, `receive`, or a new value). | `GET /submissions/:uuid/network/tcp/:connectionId/packets`, `.../udp/:connectionId/packets` |
| `NetworkPacketData` | `{trimmed, sha256, md5, sha1, ssdeep, data}`. `data` is `bytes`: the SDK decodes the base64 text of the API. `model_dump(mode="json")` encodes it as base64 again. `trimmed` is `True` when the sandbox stored only the first part of the payload. The hashes cover the stored bytes and are `None` when the sandbox did not compute them. The payload is not masked. | nested in the packet models |
| `NetworkEndpoints` | `{items, total, page, page_size, next, truncated, summary}`. `items` are `NetworkEndpoint` values (`key`, `host`, `ips`, `ports`, `protocols`, `source`, `first_timeshift_ms`, `last_timeshift_ms`, `request_count`, `alert_count`, `max_alert_severity`, `max_alert_severity_level`, `process_ids`, `attribution_note`, and the Hosts fields `group`, `grade`, `reasons`, `label`, `label_detail`, `detection_level`, `patterns`, `ioc_id`, `rank`), in the order of `sort`: by default the Hosts order of the report (`rank`); `sort="default"` gives sample endpoints first. `summary` (`NetworkHostSummary`: `host_count`, `rated_count`, `protocols`, `shared_count`, `background_count`, `background_with_alerts`, `truncated`) counts the Hosts section over every endpoint, or is `None`. `group` is `NetworkHostGroup` (`sample`, `shared`, `background`), `patterns` are `NetworkHostPattern` (`beacon`, `restart_loop`, `refused_mail`). `max_alert_severity_level` is the highest alert severity as a number, `1` (high) to `4` (info), the scale of `NetworkThreat.priority`; `max_alert_severity` is the deprecated text form. `protocols` are in lower case. `total` is the count before `page_size`, a lower limit when `truncated` is `True`. Send `key` as `host` to `get_network_host_flows()`. | `GET /submissions/:uuid/network/endpoints` |
| `NetworkHostFlows` | `{flows, totals, alerts, next, truncated}`. `flows` are `NetworkHostFlow` values (`protocol`, `ip_version`, `remote_ip`, `remote_port`, `local_port`, `count`, `bytes_sent`, `bytes_received`, `first_timeshift_ms`, `last_timeshift_ms`, `process_ids`, `methods`, `sample_paths`), the busiest first. `totals` is `NetworkHostFlowTotals` (`dns_queries`, `http_requests`, `tcp_flows`, `udp_flows`). `alerts` are up to 20 `NetworkHostAlert` groups (`signature`, `severity`, `count`, `first_timeshift_ms`), the most severe first; it is empty when an older server omits it. `next` is the link of the next page of flows, or `None` on the last page; `iter_network_host_flows()` follows it. | `GET /submissions/:uuid/network/endpoints/:host/flows` |

**Discriminative fields.**

- `DnsQuery.type` is `DnsRecordType` (`A`, `AAAA`, `CNAME`, `MX`, &hellip;, or any other string) or `None`. It is `None` when the sensor did not record the type, for example on a `TIMEOUT` query.
- `DnsQuery.rcode` is the DNS response code as a string (`NOERROR`, `NXDOMAIN`, `TIMEOUT`, &hellip;) or `None`.
- `NetworkAvailability.state` is `NetworkAvailabilityState` (`disabled`, `unavailable`, `verified_zero`, `observed`); `coverage` is `NetworkCoverage` (`none`, `partial`, `complete`). When `NetworkSummary.counts_available` is `False`, all counts are 0 and do not mean the sample had no network activity.
- `source_scope` is `NetworkSourceScope` (`sample_attributed`, `submission_ip_scoped`, `submission_unattributed`, `none`) or `None` on legacy reports. Unknown values from a newer server are kept as plain strings.
- The list endpoints send the `X-Network-Evidence-Availability` response header on Windows V2. The SDK does not surface it. Read `get_network_summary().availability` instead.
- `NetworkThreat.priority` is the Suricata priority, `1` to `4` (`1` is the highest).
- Every `protocol` is lower case: `Connection.protocol` is `ConnectionProtocol = Literal["tcp", "udp", "dns", "http", "tls"] | str`; `NetworkThreat.protocol` (`ThreatProtocol`), `NetworkHostFlow.protocol` (`NetworkHostFlowProtocol`), `NetworkFlowPackets.protocol` and `ProcessNetworkItem.protocol` use the same set. `ip_version` is `4` or `6`.
- `NetworkThreat.app_proto` is `ThreatAppProto = Literal["http", "tls", "dns"] | str`.
- `NetworkThreat.capture` is `NetworkThreatCapture` (`decrypted_https`, `offline_scan`, or a new value) or `None`. `decrypted_https`: Suricata matched the alert in the decrypted traffic of a relayed HTTPS connection. `offline_scan`: Suricata found the alert by scanning the recorded traffic after the run. `None` for other alerts, older reports, and older servers.
- `NetworkExfilRequest.api` is `NetworkExfilRequestApi` (`telegram_bot`, `discord_webhook`, `slack_webhook`); `kind` is `NetworkExfilRequestKind` (`poll`, `send_message`, `send_file`); `capture` is `NetworkExfilRequestCapture` (`decrypted_https`). Unknown values from a newer server are kept as plain strings.
- `NetworkThreat.severity` is `ThreatSeverity = Literal["high", "medium", "low", "info"] | str`,
  the label of `priority`: `1` high, `2` medium, `3` low, `4` info. Unknown values from a newer
  server are kept as plain strings.

**Kill chain fields.**

- `artifact_id` identifies the stored copy of a file. Download it with
  `download_artifact(uuid, artifact_id)`. The kill chain has no download link. `artifact_id` is
  `None` when no stored artifact of the current analysis exists for the file. Every non-null
  `artifact_id` is also in `get_artifacts()`.
- `analysis_status` is `ArtifactAnalysisStatus` and `analysis_reason` is an error code, never
  free text. Both are `None` when `artifact_id` is `None`.
- The Windows V2 file fields are `None` on V1 reports. `capture_closed` tells that the sandbox
  observed a native close of the file. It does not prove a completed write.
- `KillchainDroppedFile.path_authority` is `KillchainPathAuthority` (`literal`,
  `verified_volume_map`, `unverified`). `retention` is `KillchainFileRetention` (`retained`,
  `observed_only`, `invalid_ref`, `unavailable`, `ambiguous`, `withheld`).
- `KillchainInventoryCoverage.source_error` is one analyst sentence on why the file capture
  source is not available, for example "Not available because the file capture folder was
  missing", or `None` when no cause is recorded. It is free text, not a code
  (`KillchainInventorySourceError` is `str`); do not match on it, as the wording can change.
  When `source_status` is not `available`, the counts are not measured
  values. `artifact_inventory_coverage` is `None` on reports without a Windows V2 inventory.
- `dump_collector_active` is `False` when the memory dump collector did not run. Then an empty
  `mem_dumps` does not tell that no dump was possible.
- Old reports have no process times, so `timestamp` and `exit_timestamp` are `None`.
- Unknown enum values from a newer server are kept as plain strings.

---

## URL Analysis

Full URL analysis report types. Returned by `get_url_analysis()`. URL analysis is a
peer report type to dynamic/static/cdr &mdash; it is guarded separately by
`ReportStatusGuard('url_analysis')`.

| Type | Purpose |
|------|---------|
| `UrlAnalysisResponse` | Top-level report: `level`, `status`, `job_id` (deprecated), `general_info`, `screenshot`, optional `ip_info`, `dns_records`, optional `whois`, optional `ssl_certificate`, optional `response_headers`, optional `extracted_file` (deprecated, always `None`), `downloaded_files`, optional `threat_analysis`, `pages`, plus the scoring fields `threat_score`, `score_state`, `risk_level`, `privacy_score`, `privacy_risk_level`, `privacy_breakdown`, `privacy_unavailable_reason`, `privacy_provisional`, `privacy_context`, `verdict_provenance` (deprecated), `impersonation_target`, `completeness`, `browser_snapshot`, `intel_detections`, `metafields`, `scored_at`. `score_state` is `UrlAnalysisScoreState` (`scored`, `failed`, `not_scored`, or a new value) or `None` on older servers. `privacy_unavailable_reason` is `UrlAnalysisPrivacyUnavailableReason` (`collection_failed`, `no_network`, `page_not_loaded`, or a new value): why `privacy_score` is `None`. `privacy_provisional` is `True` when the browser collection was partial. `privacy_context` is `UrlAnalysisPrivacyContext` (`region`, `consent_state`, `excluded_after_consent`). The three are `None` on older servers. |
| `UrlAnalysisDownloadedFile` | `{id, artifact_id, filename, detected_type, mime_type, size, received_bytes, sha256, source_url, initiator, state, limit_reason, captured_at}`. One file that the browser downloaded. `state` is `UrlDownloadedFileState` (`completed`, `canceled`, `too_large`, `upload_failed`, `incomplete`, or a new value). `initiator` is `UrlDownloadInitiator` (`navigation`, `script`, `unknown`, or a new value). `limit_reason` is `UrlDownloadLimitReason` (`too_large`, `run_bytes_exceeded`, `file_count_exceeded`, or a new value) or `None`. Pass `artifact_id` of a `completed` file to `download_artifact()` or `analyze_artifact()`. |
| `UrlAnalysisBrowserSnapshot` | `{job_id, revision, sections}`. `job_id` and `revision` are deprecated. Browser snapshot of the current run. `sections` lists the names for `get_url_analysis_browser_section()`. |
| `UrlAnalysisGeneralInfo` | `{url, domain, website_title}`. |
| `UrlAnalysisScreenshot` | `{available: bool}`. Fetch actual bytes with `client.get_screenshot(uuid)`. |
| `UrlAnalysisIpInfo` | `{ip, asn, city, country, isp, organization, threat_status}`. `threat_status` is deprecated: no source writes it, and the verdict is always `unknown`. |
| `UrlAnalysisThreatStatus` | `{verdict, title, description}`. Reused across `ip_info`, `extracted_file`. |
| `UrlAnalysisDnsRecord` | `{type, records}`. |
| `UrlAnalysisWhoisInfo` | Parsed WHOIS: `domain_name`, `name_servers`, `creation_date`, `expiration_date`, `registrar`, `email`, `phone`, &hellip; |
| `UrlAnalysisSslCertificate` | Parsed leaf cert: `subject`, `issuer`, `renewed_at`, `expires_at`, `serial_number`, `fingerprint`. |
| `UrlAnalysisExtractedFile` | `{uuid, threat_status}`. Deprecated: never populated. Use `UrlAnalysisResponse.downloaded_files`. |
| `UrlAnalysisThreatAnalysis` | `{overview, blacklist, threat_details, url_results}`. `url_results` is empty on older servers. |
| `UrlAnalysisUrlResult` | `{id, parent_id, hop, via, redirect_status, url, overview, blacklist, threat_details, navigation_context}`. One node of the tree of checked URLs. The node with `parent_id=None` is the submitted URL. `via` is `UrlResultVia` (`submitted`, `http_redirect`, `browser_redirect`, `browser_navigation`, `unknown`, or a new value). |
| `UrlAnalysisNavigationContext` | `{url, dns_records, whois_creation_date, ssl_certificate}`. Lookups of one checked URL. |
| `UrlAnalysisNavigationSslCertificate` | `{subject, issuer, expires_at, renewed_at, fingerprint}`. The times are ISO 8601 UTC text. |
| `UrlAnalysisThreatOverviewItem` | `{source, title, description, verdict}`. Per-intel-source verdict. |
| `UrlAnalysisThreatDetailItem` | `{source, details}`. Per-intel-source raw detail payload. |
| `UrlAnalysisPrivacyFactor` | `{factor, label, delta, detail}`. One contributor to the privacy score. |
| `UrlAnalysisVerdictProvenance` | `{raw_verdict, quorum_applied, allowlist_applied, collection_state, pass_}`. How the verdict was produced. `pass_` maps to the wire field `pass`. |
| `UrlAnalysisImpersonationTarget` | `{brand_name, display_name, canonical_domain, signals, confidence, evidence}`. Brand the page most likely impersonates. `evidence` lists `UrlAnalysisImpersonationEvidence` findings (`source`, `technique`, `matched_token`, `compared_domain`); it is empty on older servers. |
| `UrlAnalysisCompleteness` | `{measured_sources, skipped_sources, unavailable_sources, browser_collection, browser_collection_note}`. Which sources produced evidence. `browser_collection_note` is a plain note on the browser evidence, or `None`. |
| `UrlAnalysisIntelDetection` | `{source, detection_type, severity, details}`. One threat-intelligence hit. `source` is a source ID, for example `malware_feed` or `phishing_feed`; new IDs can appear. |
| `UrlAnalysisSession` | Interactive browser session state: `state`, `collection_status`, `recording_status`, `queue_position`, `queue_reason`, `vnc_available`, `report_available`, `started_at`, `recording_started_at`, `ready_at`, `expires_at`, `finished_at`, `failure_code`, `extensions_used`, `extensions_max`, `stop_requested_at`, `session_config`, `link`, `expired`. Returned by `get_url_analysis_session()`. `queue_reason` is `UrlAnalysisSessionQueueReason` (`workspace_queue`, `cluster_capacity`, or a new value): it tells why a `queued` session waits, and it is `None` in every other state. `queue_position` is set only while `queue_reason` is `workspace_queue`. `stop_requested_at` is the Unix milliseconds of a `stop_url_analysis_session()` request. Both new fields are `None` on older servers. `recording_started_at` is the Unix milliseconds of the first frame of the session recording, `None` when no recording started and on older servers. |
| `UrlAnalysisSessionStop` | `{message, expires_at, already_ending}`. Returned by `stop_url_analysis_session()`. `expires_at` is the session deadline after the request, in Unix milliseconds. `already_ending` is `True` when the session was already ending, so the call changed nothing. |
| `UrlAnalysisSessionConfig` | `{device_profile_id, network_config_id, network_config_source, network_config_name, session_duration_seconds, device_preset_id, device_preset_name}`. Device and network choice the session runs with. `network_config_source` is `UrlAnalysisNetworkConfigSource` (`submit`, `admin-default`, or a new value). `network_config_source` and `network_config_name` are `None` when no network configuration was recorded, and on older servers. |
| `UrlAnalysisIndicators` | `{state, unavailable_reason, snapshot}`. Returned by `get_url_analysis_indicators()`. `state` is `UrlScoreIndicatorsState` (`available`, `pending`, `unavailable`, or a new value). `unavailable_reason` is `UrlScoreExplanationUnavailableReason` (`legacy`, `size_limit`, `scoring_error`, or a new value) or `None`. |
| `UrlScoreExplanation` | `{schema_version, scoring_version, job_id, pass_, scored_at, browser_snapshot, threat_score, verdict, indicators, aggregation, verdict_adjustments}`. `schema_version`, `scoring_version` and `pass_` are deprecated. `pass_` maps to the wire field `pass` (`UrlScorePass`: `submit`, `final`, or a new value). `scored_at` is the server text, not a `datetime`: send it unchanged to `get_url_analysis_indicator_evidence()`. `verdict` is `UrlScoreVerdict` (`unknown`, `benign`, `suspicious`, `malicious`, or a new value). |
| `UrlScoreBrowserSnapshot` | `{job_id, manifest_hash}`. `job_id` is deprecated and optional. Browser snapshot that the score used. |
| `UrlScoreIndicator` | `{id, rule_id, source, family, title, reason, availability, confidence, original_rule_score, weighted_points, disposition, level, suppressed_by, checked_url, evidence_refs, evidence, evidence_total, artifact_ids}`. `original_rule_score`, `weighted_points` and `suppressed_by` are deprecated. `level` is `UrlScoreIndicatorLevel` (`malicious` or `suspicious` when the rule matched, `benign` when it was measured with no match) or `None` when the rule was not measured. `artifact_ids` are the artifact IDs of the downloaded files that the indicator is about. `checked_url` is the URL that the indicator checked (explanation schema version 2, else `None`). `evidence` is a list of 8 or fewer `UrlScoreEvidenceFact`, and `evidence_total` is the fact count before the cut; both are `None` on older explanations. `availability` is `UrlScoreIndicatorAvailability` (`measured`, `not_measured`, `unavailable`, or a new value). `confidence` is `UrlScoreIndicatorConfidence` (`high`, `heuristic`, or a new value). `disposition` is `UrlScoreIndicatorDisposition` (`contributing`, `informational`, `suppressed`, `no_match`, `not_measured`, `unavailable`, `other_url`, or a new value). `title` and `reason` are display text that can change. |
| `UrlScoreEvidenceRef` | `{kind, id, available, label}`. `kind` is `UrlScoreEvidenceKind` (`network`, `finding`, `intel`, `report`, or a new value). `label` is a short display label, or `None` on older explanations. |
| `UrlScoreEvidenceFact` | `{kind, label, value, ref}`. One fact that explains an indicator. `kind` is `UrlScoreEvidenceFactKind` (`observed`, `would_confirm`, or a new value). `label` is display text that can change. `ref` is a `UrlScoreEvidenceRef` or `None`. |
| `UrlScoreAggregation` | `{high_points, heuristic_points, reputation_credits, credit_scope, effective_credit, score_before_clamp, score_after_clamp, rounding_adjustment, impersonation_floor_adjustment, band_adjustment, exempt_points}`. `band_adjustment` and `exempt_points` are `None` on older explanations. `credit_scope` is `UrlScoreCreditScope` (`heuristic`, `all`, or a new value). |
| `UrlScoreReputationCredit` | `{rule_id, eligible, nominal_points, reason}`. |
| `UrlScoreVerdictAdjustment` | `{rule_id, from_, to, reason}`. `from_` maps to the wire field `from`. `rule_id` is `quorum`, `impersonation`, `allowlist`, `collection_failure`, `captcha_gate`, or a new value. |
| `UrlAnalysisIndicatorEvidence` | `{state, text, truncated}`. Returned by `get_url_analysis_indicator_evidence()`. `state` is `UrlScoreEvidenceState` (`available`, `unavailable`, or a new value). `text` is pretty-printed JSON of 8192 characters or fewer; `truncated` is `True` when the API cut it. Network evidence holds metadata only. |
| `UrlAnalysisBrowserSection` | `{section, job_id, revision, updated_at, data}`. `job_id` is deprecated and optional. Returned by `get_url_analysis_browser_section()`. `section` is `UrlAnalysisBrowserSectionName` (`overview`, `findings`, `tls`, `network-summary`). `revision` is the snapshot manifest hash. `updated_at` is Unix milliseconds or `None`. `data` is free-form; `network-summary` holds only `redirects`, `domainTable` and `ipTable`. The API never returns cookies, full network entries, bodies, or the page script list. |

`UrlAnalysisResponse.level` is `ThreatLevel`, shared with submission level. Everything
`Optional` is intentional &mdash; a submission may have no WHOIS (e.g. raw-IP URL), no TLS
cert (plain HTTP), etc.

The scoring fields are `None` (or `[]` for `intel_detections`) until scoring finishes.
Read them after the report reaches `completed`. `threat_score`, `privacy_score` and
`UrlAnalysisPrivacyFactor.delta` are `float`, because the API can send fractional values.

---

## AI Report

The AI analyst report of a submission. Returned by `get_ai_report()`. The report is advisory:
the AI verdict never changes the submission `score` or `level`. Requires the `aiReport` plan
permission.

| Type | Purpose |
|------|---------|
| `AiReport` | HTTP 200 body: `status`, `job_id` (deprecated), `level`, `confidence`, `agrees_with_engine`, `family`, `family_status`, `report`, `updated_at`, `reason`, `error`, `analysis_finalized`. `report` and the verdict fields are set only when `status` is `completed` or `stale`. `reason` is `finalized`, `regenerate`, or `stale_refresh`. `error` is set only when `status` is `failed`. `analysis_finalized` is `True` when the analysis score is final; `regenerate_ai_report()` needs a final score. |
| `AiReportError` | `{code}`. Machine-readable failure code, for example `PIPELINE_TIMEOUT`. The API never returns the platform error text. Treat an unknown code as a generic failure. |
| `AiReportRegenerateResult` | HTTP 202 body of `regenerate_ai_report()`: `status` (`queued`), `message`. A subclass of `AiReportPending`. Poll `get_ai_report()` for the new report. |
| `AiReportPending` | HTTP 202 body: `status` (`waiting_for_analysis`, `queued`, `in_progress`), `job_id` (deprecated), `stage` (`collecting`, `screenshots`, `writing`). `stage` is set only for `in_progress`. Poll again later. |
| `AiReportContent` | `{summary, classification, iocs, techniques, attack_flow, narrative, screenshots, engine_agreement, recommendations, ioc_review}`. |
| `AiReportSummary` | `{level, confidence, text, engine_verdict, agrees_with_engine, disagreement_reason}`. |
| `AiReportClassification` / `AiReportFamily` | `{family, category, impersonated_brand}` / `{name, status, evidence}`. |
| `AiReportIoc` | `{value, kind, status, reason, evidence}`. |
| `AiReportTechnique` | `{id, name, tactic, origin, confidence, evidence}`. `origin` is `engine` or `ai_proposed`. |
| `AiReportAttackFlow` / `AiReportFlowNode` / `AiReportFlowEdge` | Attack flow graph. `AiReportFlowEdge.from_` maps to the wire field `from`. |
| `AiReportNarrative` | `{phase, text, evidence}`. One kill chain phase. |
| `AiReportScreenshot` | `{ordinal, observation, kind, threat_relevant}`. `ordinal` matches the media list. |
| `AiReportEngineAgreement` | `{engine, reported, agrees, note}`. |
| `AiReportRecommendation` | `{kind, text}`. `kind` is `containment`, `detection`, or `hunting`. |
| `AiReportIocReview` / `AiReportIocCandidate` / `AiReportIocReviewSummary` | IoC curation. The curated list is every candidate with `verdict == "valid"`. `ioc_review` is `None` on older reports and on URL submissions. `AiReportIocReviewSummary.reviewed_by_model` (an `int` or `None`) is the recorded count of candidates sent to the AI review; it is `None` on reports generated before the platform recorded the count. |
| `AiReportEvidence` | `{source, ref, label}`. Engine evidence for one statement. |

Every enum-like field (`AiVerdict`, `AiConfidence`, `AiReportStatus`, `AiReportPendingStatus`,
`AiReportProgressStage`, `AiReportQueueReason`, `AiReportErrorCode`, `AiFamilyStatus`,
`AiIocStatus`, `AiTechniqueOrigin`, `AiFlowNodeKind`,
`AiKillChainPhase`, `AiScreenshotKind`, `AiRecommendationKind`, `AiIocKind`, `AiIocVerdict`,
`AiIocDecider`, `AiEvidenceSource`) keeps an unknown value from a newer server as a plain
string. Every field except `status` is `None` when the server omits it.

---

## Verdict and Run Notes

The dynamic verdict narrative and the notes about how the dynamic run went. Returned by
`get_verdict()` and `get_run()`. Both need a dynamic report. The framework writes every text
field. The text can change between releases: show it, do not parse it.

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Verdict` | `{format, score, tier, summary, narrative, story}`. `format` is deprecated. `score` is from 0 to 100. Every field is `None` for a legacy report, and for a stored verdict that does not belong to the committed analysis attempt. `summary` and `narrative` are `None` on reports older than schema 2.1. `story` is `None` on older reports and on runs that were not measured. | `GET /submissions/:uuid/verdict` |
| `VerdictNarrative` | `{sequence, decisive, not_observed, would_raise, would_lower, coverage_note}`. | nested in `Verdict.narrative` |
| `VerdictSequenceEntry` | `{seq, t_offset_seconds, pid, image, text}`. An observed action that led to the verdict, in order. | nested in `VerdictNarrative.sequence` |
| `VerdictDecisive` | `{source, indicator_id, text}`. An indicator row that decided the tier. `indicator_id` is the `Indicator.id` of the row, or `None` when no single row stands for it. `source` is deprecated and optional; show `text`. | nested in `VerdictNarrative.decisive` |
| `VerdictStory` | `{summary, truncated, steps, headline}`. `truncated` is `True` when the framework shortened the story. `headline` is `None` on stories from before the typed segments. | nested in `Verdict.story` |
| `VerdictStoryHeadline` | `{text, parts, detail}`. | nested in `VerdictStory.headline` |
| `VerdictStoryStep` | `{t_offset_seconds, process, category, text, count, evidence_seqs, key, parts, command, reason, caveat}`. `key`, `parts`, `command`, `reason` and `caveat` are `None` when the framework did not write them. `command` is the full command line. | nested in `VerdictStory.steps` |
| `VerdictStoryProcess` / `VerdictStoryPart` | `{image, pid}` / `{type, value}`. | nested in `VerdictStoryStep` |
| `RunNotes` | `{java_output, analysis_cut_short, network_notes, submission_hints, run_notes, is_dump_collector_activated}`. For a legacy report, `java_output` and `analysis_cut_short` are `None` and the lists are empty. `network_notes` holds `RunNote` rows; the codes are `outgoing_mail_refused` and `internet_connection_failed`. | `GET /submissions/:uuid/run` |
| `RunJavaOutput` | `{summary, error, cause, text, size, truncated}`. `text` is the full stored Java console text. The sandbox worker stores only the start of a long output; `truncated` tells if it did. `size` is the number of bytes the program wrote. The API does not mask secrets in the text. | nested in `RunNotes.java_output` |
| `RunAnalysisCutShort` | `{basis, ended_at_seconds, requested_window_seconds, text, transfer}`. Set only when the framework is certain that the analysis did not see the sample finish. `transfer` (`RunUnfinishedTransfer`: `url`, `received_bytes`, `declared_bytes`) is set only for the `unfinished_download` basis. | nested in `RunNotes.analysis_cut_short` |
| `RunNote` | `{code, text}`. `code` is a stable snake_case code, or `None` when the server leaves it out; new codes can appear. Show `text`, never the code. | nested in `RunNotes.submission_hints` and `RunNotes.run_notes` |

- `Verdict.level` is a `ThreatLevel` or a new value. `unknown` is a run that rated nothing,
  for example a program that crashed at start. It can differ from `Submission.level`.
- `VerdictStoryStep.category` is `VerdictStoryCategory` (`execution`, `persistence`,
  `network`, `credential`, `evasion`, `injection`, `file`, `registry`, `discovery`, `other`,
  or a new value). `VerdictStoryPart.type` is `VerdictStoryPartType` (`text`, `process`,
  `path`, `api`, `constant`, or a new value).
- `RunAnalysisCutShort.basis` is `RunCutShortBasis` (`monitor_stopped`,
  `unfinished_download`, `manual_stop`, or a new value). Show `text`, not this code.

---

## Annotations

Deprecated. The evidence pins and the note that your workspace kept on a submission. Returned
by `get_annotations()`, `pin_evidence()`, `unpin_evidence()` and `set_note()`. The Threat.Zone
API removed these routes on 2026-10-19, so every call fails with `NotFoundError` and raises a
`DeprecationWarning`. The methods and these types are removed in SDK 2.0.

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Annotations` | `{submission_uuid, pins, note}`. `pins` are in the order they were added. `note` is `None` when your workspace has no note. | `GET /submissions/:uuid/annotations`, `POST .../annotations/pins`, `DELETE .../annotations/pins/:pinId`, `PUT .../annotations/note` |
| `AnnotationPin` | `{id, kind, ref, label, created_by, created_at}`. Pass `id` to `unpin_evidence()`. `created_by` is a user ID. | nested in `Annotations.pins` |
| `AnnotationNote` | `{text, updated_by, updated_at}`. | nested in `Annotations.note` |

- Pins and the note belong to the workspace of the API token. Each workspace that can see the
  submission keeps its own pins and note, also on a public submission of another workspace. A
  caller never reads or changes the annotations of another workspace.
- `AnnotationPin.kind` is `AnnotationPinKind` (`finding`, `finding-group`, `process`,
  `endpoint`, `technique`, `tactic`, `events`, `moment`, `syscalls`, `file`, `indicator`,
  `artifacts`, `mail-attachment`, `mail-link`, `view`, `preview`, `family`, or a new value).
  The web UI opens the evidence only when `ref` uses the web UI format, for example
  `technique:T1055`.
- A second pin with the same `kind` and `ref` changes nothing. A workspace can keep 200 pins on
  one submission. An empty note text removes the note.

---

## Account

User, workspace, plan, and quota types. Returned by `get_user_info()`.

| Type | Purpose |
|------|---------|
| `UserInfo` | Top-level response: `user_info`, `plan`, `modules`. Has convenience accessors `email`, `full_name`, `workspace`, `workspace_name`, `workspace_alias`, `plan_permissions`, `ai_report_resets_at`. |
| `UserInfoDetails` | Nested user details: `email`, `full_name`, `workspace`, `limits_count`. |
| `WorkspaceBasicInfo` | `{name, alias, private, type}`. `type` is `Literal["personal", "organization"]`. |
| `LimitsCount` | Current usage: `api_request_count`, `daily_submission_count`, `concurrent_submission_count`, `ai_report_count`, `ai_report_resets_at`. `ai_report_count` counts the AI report quota units used since 00:00 UTC; a report in progress counts as used. `ai_report_resets_at` is the next 00:00 UTC. |
| `PlanInfo` | `{plan_name, start_time, end_time, starts_at, ends_at, subs_time, file_limits, submission_limits, permissions}`. `start_time` and `end_time` are display text; read `starts_at` and `ends_at` (`datetime` or `None`) in code. |
| `PlanPermissions` | `{download_sample, html_report, stix_report, pdf_report, download_report, ai_report, url_download}`. A `False` value means that the matching routes return 403. `url_download` (default `False`) allows `create_url_download_submission()` and `download_url()`. |
| `FileLimits` | `{extensions, file_size, file_size_bytes}`. `file_size` is display text; read `file_size_bytes` in code. |
| `SubmissionLimits` | `{api_limit, daily_limit, concurrent_limit, ai_report_limit}`. `ai_report_limit` is `0` when the plan has no AI report. |
| `ModuleInfo` | One enabled module: `{module_id, module_name, start_time, end_time, starts_at, ends_at}`. `module_id` is deprecated and optional. |

Check `account.user_info.limits_count.api_request_count` to decide whether to back off
before hammering rate-limited endpoints.

Every AI report quota field and `PlanInfo.permissions` is `None` when an older server omits it.

---

## Errors

Typed error surface. Import from the top-level `threatzone` module or from
`threatzone.types.errors` for the `ApiError` envelope class.

| Class | Kind | Key Fields |
|-------|------|------------|
| `ThreatZoneError` | Base class for every SDK error. | `message` |
| `APIError` | Base class for HTTP errors. | `status_code`, `code`, `response`, `body` |
| `AuthenticationError` (401) | Invalid/missing API key. | inherits from `APIError` |
| `PaymentRequiredError` (402) | `WORKSPACE_INACTIVE`: the workspace is not active. Renew the plan or contact the workspace owner. | `code` |
| `PermissionDeniedError` (403) | Plan permission or module missing (`FORBIDDEN`), a plan without API access (`PLAN_API_ACCESS_DENIED`, a retry does not help), or an unlicensed self-hosted deployment (`LICENSE_INVALID`). | `code` |
| `NotFoundError` (404) | `NOT_FOUND` for a missing submission and for a private submission of another workspace. Route codes such as `ARTIFACT_NOT_FOUND` and `MEDIA_NOT_FOUND`. | inherits from `APIError` |
| `BadRequestError` (400) | Validation failure (`INVALID_QUERY_PARAM`, also for a malformed UUID or ID). | `code`, `field` (`details.field`, the first field that failed) |
| `ArtifactNotAnalyzableError` (400) | `ARTIFACT_NOT_ANALYZABLE`: `analyze_artifact()` named an artifact type that the sandbox does not run, for example a page source. Subclass of `BadRequestError`. | `code`, `artifact_id`, `artifact_type` |
| `UrlFetchError` (400, 422, 502, 504) | The server cannot fetch the URL of a URL download: `URL_TARGET_NOT_ALLOWED` (400), `URL_HOST_UNRESOLVABLE`, `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE` (422), `URL_FETCH_FAILED` (502), `URL_FETCH_TIMEOUT` (504). Subclass of `APIError` only. | `code`, `details` |
| `FileTooLargeError` (413) | `FILE_TOO_LARGE`: the fetched file is larger than the plan file size limit. | `code`, `max_bytes` |
| `RateLimitError` (429) | `RATE_LIMIT_EXCEEDED` (heavy-route limit, monthly API request limit), `SUBMISSION_LIMIT_EXCEEDED` (daily or concurrent submission limit) or `AI_REPORT_QUOTA_EXCEEDED`. | `code`, `retry_after` (from the `Retry-After` header, else the `retryAfter` body field, else `details.retryAfterSeconds`) |
| `ReportUnavailableError` (409) | Required report not yet available. | `code`, `submission_uuid`, `required_report`, `current_status`, `available_reports` |
| `BehaviourIndexingError` (409) | `BEHAVIOUR_INDEXING` from an older server: the behaviour index is not ready. Subclass of `ReportUnavailableError`. | `code`, `retry_after` |
| `BehaviourIndexBuildingError` (503) | `BEHAVIOUR_INDEX_BUILDING`: the server builds the behaviour index and the direct read cannot answer. Subclass of `BehaviourIndexingError` and `ServiceUnavailableError`. | `code`, `retry_after` |
| `BehaviourTooLargeError` (413) | `BEHAVIOUR_TOO_LARGE`: the behaviour file or the index scan is above the read limit. Use `download_behaviour()`. | `code`, `size_bytes`, `max_bytes`, `download_route` |
| `BehaviourUnreadableError` (502) | `BEHAVIOUR_UNREADABLE`: the stored behaviour file is not a valid JSON array. Subclass of `InternalServerError`. | `code` |
| `YaraRulePendingError` (202) | YARA rule generation still in progress. | `retry_after` |
| `PdfReportPendingError` (202) | The PDF report is not ready: `download_pdf_report(wait=False)` got 202, or `download_pdf_report(wait=True)` reached its timeout. | `retry_after` |
| `ServiceUnavailableError` (503) | Any other `503`, for example `STORAGE_UNAVAILABLE`. Subclass of `InternalServerError`. | `code`, `retry_after` |
| `QuotaUnavailableError` (503) | `QUOTA_UNAVAILABLE`: the server cannot check the submission quota, so it did not create the submission. Subclass of `ServiceUnavailableError`. | `code`, `retry_after` |
| `InternalServerError` (5xx) | Server-side failure. | inherits from `APIError` |
| `TimeoutError` | HTTP request timed out. | `message` |
| `ConnectionError` | Network-level failure. | `message` |
| `AnalysisTimeoutError` | `wait_for_completion()` passed its deadline. The message has the last `lifecycle`. | `uuid`, `elapsed` |
| `ApiError` (model) | Pydantic model of the canonical error envelope: `status_code`, `error`, `message`, `code`, `details`. | &mdash; |
| `ApiErrorCode` (literal) | The known error codes of the API, or any other string. A code that a newer server adds does not fail the parse. | &mdash; |

**ApiErrorCode values:**

`INVALID_QUERY_PARAM`, `UNAUTHORIZED`, `WORKSPACE_INACTIVE`, `PLAN_API_ACCESS_DENIED`,
`LICENSE_INVALID`, `FORBIDDEN`, `NOT_FOUND`,
`METHOD_NOT_ALLOWED`, `CONFLICT`, `ANNOTATION_PIN_LIMIT_REACHED`, `ANNOTATION_PIN_NOT_FOUND`,
`ARTIFACT_NOT_FOUND`, `SAMPLE_NOT_AVAILABLE`, `MEDIA_NOT_FOUND`,
`NETWORK_ROW_NOT_FOUND`, `URL_SCORE_EVIDENCE_NOT_FOUND`, `URL_BROWSER_SECTION_NOT_FOUND`,
`URL_BROWSER_SECTION_UNAVAILABLE`, `DYNAMIC_REPORT_UNAVAILABLE`, `STATIC_REPORT_UNAVAILABLE`,
`CDR_REPORT_UNAVAILABLE`, `URL_ANALYSIS_REPORT_UNAVAILABLE`, `RATE_LIMIT_EXCEEDED`,
`SUBMISSION_LIMIT_EXCEEDED`, `QUOTA_UNAVAILABLE`, `INTERNAL_ERROR`, `STORAGE_UNAVAILABLE`,
`BEHAVIOUR_INDEX_BUILDING`, `BEHAVIOUR_INDEXING` (older servers), `BEHAVIOUR_TOO_LARGE`,
`BEHAVIOUR_UNREADABLE`, `SESSION_SERVICE_UNAVAILABLE`, `SESSION_NOT_FOUND`, `SESSION_NOT_RUNNING`,
`AI_REPORT_NOT_FOUND`,
`AI_REPORTS_DISABLED`, `AI_REPORT_NOT_FINALIZED`, `AI_REPORT_IN_PROGRESS`,
`AI_REPORT_QUOTA_EXCEEDED`, `AI_REPORT_QUEUE_UNAVAILABLE`.

The API never sends `INVALID_UUID`, `SUBMISSION_PRIVATE` or `SUBMISSION_NOT_FOUND`, so they
are not in the list. A malformed UUID gives `INVALID_QUERY_PARAM`. A missing submission gives
`404 NOT_FOUND`. A private submission of another workspace gives the same response.

Always branch on `code`, never on `message`. See
[recipe 9](./RECIPES.md#9-discriminate-errors-by-their-code-field) for the full pattern.

---

## Common

Types shared across multiple surfaces.

| Type | Purpose |
|------|---------|
| `ListEnvelopeFields` | `{total, page, page_size, next}`. The fields that every list envelope carries. `next` is the path and query of the next page, or `None` on the last page. The `iter_*` methods follow it. |
| `ListEnvelope[T]` | `ListEnvelopeFields` plus `items: List[T]`. Returned by `search_by_sha256()` (`ListEnvelope[SubmissionListItem]`) and the six network list methods. |
| `Hashes` | `{md5, sha1, sha256}`. Used by `Submission.hashes` and `ArtifactHashes`. |
| `FileInfo` | File metadata on a submission: `name`, `size`, `extension`, `mimetype`, `is_mimetype_checked`, `declared_extension`, `real_extension`, `is_mimetype_mismatched`, `entrypoint`, `source`, `history` (`FileHistory`, detail only). `declared_extension` is the lowercased extension of the original filename; `real_extension` is the extension detected from the content; `is_mimetype_mismatched` is `True` when they disagree (display only). The three fields are `None` when an older server omits them. |
| `FileSource` | `{type: Literal["upload", "url"], url}`. How the file arrived at the platform. |
| `FileEntrypoint` | `{filename, file_limit_reached, total_files, analyzed_files}`. Entrypoint inside an archive submission. `file_limit_reached` is `True` when the archive held more files than the archive file limit (1,000 files by default), so only `analyzed_files` of its `total_files` files were analyzed; `False` within the limit; `None` on submissions created before Threat.Zone v3.9.6 and on older servers. `total_files` and `analyzed_files` are `None` unless `file_limit_reached` is `True`. |
| `FileHistory` | `{filenames, last_received_at}`. `FileInfo.history` on `get_submission()`: every file name of the same sample (same SHA256) on the platform, newest first, without duplicates. The list includes names from other workspaces, the same as the web UI. `last_received_at` is a Unix time in milliseconds. `None` when the sample has one file name and on older servers. |
| `Tag` | `{type, value, origins, author}`. `origins` is a list of `TagOrigin` (`dynamic`, `network`, `static`, `yara`, `config_extractor`, `signature`, `email`, `url`, `import`, or a new value): the engines that wrote a system tag. The list is empty for user tags. `author` is `TagAuthor` (`system`, `user`, or a new value); `None` on older servers. |
| `ReportStatus` | Per-report state &mdash; see Submissions section. |
| `Message` | `{message}`. One-line acknowledgement returned by an action endpoint. |
| `ReportOperatingSystem` | `{name, platform}`. `platform` is `OperatingSystemPlatform` (`windows`/`linux`/`android`/`macos`) or another string. The API can send `""` when it does not know the platform. |
| `ThreatLevel` | Literal union in priority order: `unknown` / `informative` / `benign` / `suspicious` / `malicious`. |
| `LEVEL_PRIORITY` | Mapping from level to sort position (`unknown` 0 to `malicious` 4). |
| `ReportType` | Literal union: `dynamic` / `static` / `cdr` / `url_analysis` / `open_in_browser`. |
| `ReportStatusValue` | Literal union: `error` / `not_started` / `accepted` / `in_progress` / `clean_up` / `completed`. |
| `OperatingSystemPlatform` | Literal union: `windows` / `linux` / `android` / `macos`. |

---

## Config & Downloads

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Metafields` | Metafields grouped by scan type: `sandbox`, `static`, `cdr`, `url`, `open_in_browser`. | `GET /config/metafields` |
| `MetafieldOption` | Single metafield: `key`, `label`, `description`, `short_description`, `long_description`, `type`, `default`, optional `options`. `description` holds `long_description` when there is one, otherwise `short_description`. | same |
| `ApiVersion` | `{version, api_version}`: the build of the service and the SemVer version of the API contract. | `GET /version` |
| `EnvironmentOption` | `{key, name, platform, default}`. One available OS environment. | `GET /config/environments` |
| `DevicePresetOption` | `{id, name, category, base_key, default}`. One selectable browser device preset. Pass `id` as the `device_preset` metafield. | `GET /config/device-presets` |
| `MediaFile` | `{id, name, content_type, size, kind, download_link}`. `kind` is `"video"`, `"screenshot"`, or `None`. `download_link` is the path of the media file route with the `source` it was listed from. | `GET /submissions/:uuid/media` |
| `PdfReportStatus` | `{status, message, retry_after_seconds}`. `status` is `PdfReportStatusValue` (`analysis_in_progress`, `queued`, `generating`, `ready`, `failed`, or a new value). | `GET /submissions/:uuid/download/pdf-report/status` |
| `UrlDownloadFile` | Returned by `download_url()` (`AsyncUrlDownloadFile` on the async client). A `DownloadResponse` of the AES-256 ZIP (password `infected`) plus the facts of the fetched file from the response headers: `file_name` (percent-decoded `X-File-Name`), `detected_type`, `mimetype`, `file_size` (the file, not the ZIP), `sha256`, `final_url`, `tls_error`. `filename` is `<file_name>.zip`. | `POST /submissions/url_download` (`mode: "return"`) |
| `IocExportFormat` | Literal union for `download_iocs(uuid, format=...)`: `csv`, `text`, `stix` (STIX 2.1 bundle), `misp` (MISP event JSON). `stix` and `misp` need the `stixReport` plan permission. | `GET /submissions/:uuid/download/iocs` |

Download endpoints return `DownloadResponse` (sync) or `AsyncDownloadResponse` (async)
from `threatzone._streaming`. Both are context managers; both expose `filename`,
`content_type`, `size`, `status_code`, `read()`, `iter_bytes()`, and `save(path)`.
`download_behaviour()` and `download_syscalls()` stream the raw `behaviour.json` and
`syscalls.txt` files of the dynamic analysis without changes. Both need the
`downloadReport` plan permission. Both are heavy routes and raise `RateLimitError` above the
per-token limit.
`download_artifact_yara_rule()` streams the generated YARA rule of one artifact
(`{uuid}_{artifact_id}.yar`). The first request starts the generation and raises
`YaraRulePendingError`; retry after `retry_after` seconds. The route needs no plan
permission.
`download_iocs()` streams the exported IoC rows of a submission as one file
(`threatzone_iocs_{uuid}.csv`, `.txt`, or a `.json` STIX or MISP file): the values that
`get_iocs()` marks `exported`, a file as one IoC with all its hashes. `types`, `artifacts` and
`search` narrow the file like the filters of the IoC table of the web UI (`IoCExportType`
lists the types). The values are not masked.
`download_https_pcap()` streams the HTTPS inspection capture (`{uuid}_https.pcap`) with
the decrypted HTTPS traffic of the relayed connections. It needs the `downloadReport` plan
permission. Read `NetworkSummary.https_pcap_available` first.

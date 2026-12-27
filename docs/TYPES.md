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

---

## Submissions

Top-level submission types. Returned by `create_*_submission()`, `list_submissions()`,
`get_submission()`, `search_by_sha256()`, and `wait_for_completion()`.

| Type | Purpose | Endpoints |
|------|---------|-----------|
| `SubmissionCreated` | Thin envelope for a freshly queued submission: `uuid`, `message`, `sha256`, `dynamic_skipped`. Also returned by `analyze_artifact()`. `dynamic_skipped` (`DynamicSkipped`: `reason`, `platform`, `architecture`) is set when a sandbox submission was accepted for static analysis only, because no environment of the plan can run the sample. | `POST /submissions/*`, `POST /submissions/:uuid/artifacts/:artifactId/analyze` |
| `UrlDownloadSubmission` | Subclass of `SubmissionCreated` returned by `create_url_download_submission()`: `uuid`, `message`, `sha256`, `filename`, `detected_type`, `mime_type`, `size_bytes`, `final_url`, `tls_error`, `dynamic_skipped`. `tls_error` is the certificate error code of the first TLS hop that failed verification, or `None`. | `POST /submissions/url-download` (`mode: "submit"`) |
| `SubmissionListItem` | One row in a paginated list. Carries enrichment (indicators rollup, overview). `url` is the submitted URL of a URL submission, or the URL that the server fetched a file submission from (`None` for an upload); `filename` and `sha256` are `None` for a URL submission and when the server does not store them. It also carries `mime_type` and `size_bytes` (bytes), both `None` for a URL submission, `score`, `level_reasons`, `family`, `families`, `config_extracted`, `config_count`, `updated_at`, `hashes`, `ai_report` (`SubmissionAiReportBrief`: `status`, `level`, `confidence`; `status` is `AiReportListStatus`: `in_progress`, `completed`, `failed`, `stale`, or a new value), `lifecycle`, `finalized` and `finalized_at` (the same meaning as on `Submission`). `level_reasons` is a list of `LevelReason` (the 24 codes of the API, or a new value). `hashes` is `Hashes` or `None`; a hash that the server does not have is `None`. `search_by_sha256()` returns the same row as `ListEnvelope[SubmissionListItem]`. `families` has the same meaning as `Submission.families`. | `GET /submissions`, `GET /submissions/search/sha256/:sha256` |
| `PaginatedSubmissions` | List envelope with `items`, `total`, `page`, `page_size`, `next`. | `GET /submissions` |
| `SubmissionMetrics` | `{total, levels}`. Returned by `get_submission_metrics()`. `total` counts the submissions that match the filters of `list_submissions()`; `levels` maps each level to its count. | `GET /submissions/metrics` |
| `Submission` | Full submission detail including `file` (`file.name` is the file name; `None` for a URL submission), `mitre_techniques`, `overview`, `score_breakdown`, `lifecycle`, `finalized`, `finalized_at`, `dynamic_verdict`, `dynamic_skipped`. `level_reasons` is a list of `LevelReason` (the 24 codes of the API, or a new value). `dynamic_verdict` is the verdict of the behaviour run alone (`DynamicVerdictBrief`); `None` until the run of the current attempt is published. `finalized` is `True` after the platform stamps the final score; while it is `False`, `score` and `level` can still change and analysis jobs can still add indicators, IoCs and artifacts. `finalized_at` is the stamp time (`None` until then). `lifecycle` is `SubmissionLifecycle`: `queued`, `running`, `finalizing` (every report is done and the final score is not stamped yet), `done`, `failed`, or a new value. `score` is the live score that the web UI shows; it is `None` for a pure URL submission until the final URL verdict. `level_reasons` lists the codes that explain `level`. `families` is the list of `SubmissionFamily` (`name`, `source`, `artifacts`, `rules`). Every malware family found in the submission, one object per family. `families` is a list because one file can hold more than one family. Example: one Android APK holds two configurations, one for Coper and one for Octo. The submission then has two families, `Coper` and `Octo`, both with `source` `config_extractor`. `family` is the first family that a configuration named, here `Coper`. `source` tells which engine named the family (`config_extractor` or `yara`); `artifacts` and `rules` are the evidence. `config_count` counts configurations, not families. `config_extracted` is `True` when `config_count` is above 0. | `GET /submissions/:uuid` |
| `SubmissionOverview` | Aggregated analysis status + job progress (`status`, optional `jobs`, `duration_seconds`). `jobs` is `SubmissionOverviewJobs` (`total`, `succeeded`, `failed`, `skipped`, `finished`). `duration_seconds` is the longest report run time in seconds; only `get_submission()` sends it. | Nested in `Submission` and `SubmissionListItem` |
| `SubmissionIndicatorsRollup` | Severity rollup attached to a submission (`levels`, `artifact_count`). | Nested in `Submission` and `SubmissionListItem` |
| `ReportStatus` | Per-report state (`type`, `status`, `level`, `score`, `duration_seconds`, `format`, `operating_system`, `metafields`, `region`, `decline_reason`). `decline_reason` (`DeclineReason`: `code`, `text`) is set on a `dynamic` report with `status` `error` when the run did not start for a cause the submitter can fix, or with `code` `ended_without_behaviour` when the run ended without recording any behaviour; show `text`. `score` is a `float` or `None`. `duration_seconds` is the run time of the report in seconds, without the queue wait, or `None` before the report finishes. `operating_system` is sent on `dynamic` rows only. `metafields` is a `MetafieldMap`: the option key maps to `{value, label}`, and a choice option holds its slug (`heavy`, `linux_light`, `tr`, `desktop`) in `value`. Only `get_submission()` sends it; a report without options gives `{}`. `region` is a `ReportRegion` (`key`, `label`, `country_code`) or `None`. | Nested `reports[]` on `Submission` |
| `RetentionAvailability` | Retention state of one data category: `category` (`RetentionCategory`, for example `dynamic_details`), `state` (`RetentionState`: `available`, `expired`, `unresolved`, `not_produced`, `partial`, or a new value), the item counts `available`, `expired`, `unresolved` and `not_produced`, `expires_at` (the earliest expiry time of an available item), `expired_at` (the latest expiry time) and `expiry_reason` (`RetentionExpiryReason`: `age`, `deleted`, `legacy_cleaner`, or a new value). | Nested in `Submission.availability` |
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
- `Submission.reports[].type` is `ReportType` (`dynamic`, `static`, `cdr`, `url_analysis`, or a new value).
- `Submission.is_complete()` returns `True` when `finalized` is `True`, or `lifecycle` is `done` or `failed`. The report statuses do not count: a submission with no reports, or with every report done and no final score, is not complete. A `lifecycle` value that the SDK does not know is not complete while `finalized` is `False`.
- `requested_analysis_seconds(submission)` returns the requested analysis time of the `dynamic` report in seconds (the `timeout` entry of `metafields`), or `None`. `wait_for_completion()` uses it for its default deadline.
- `DeclineReason.code` is `DeclineReasonCode` (`vpn_credentials_missing`, `vpn_auth_rejected`, `vpn_profile_invalid`, `vpn_unreachable`, `sample_too_large`, `sample_unsupported`, `archive_unreadable`, `timeout_out_of_range`, `start_arguments_rejected`, `ended_without_behaviour`, or a new value). Treat an unknown code as no reason.
- `DynamicSkipped.reason` is `no_environment_in_plan` or a new value; `platform` is `linux`, `android`, `macos` or `windows`; `architecture` is `x64`, `arm64` or `None`.
- `ScoreContributor.level` and `ScoreBreakdown.level` are a `ThreatLevel` or a new value. `ScoreBreakdown.level` is the level of the score rule; it can differ from `Submission.level`.
- `ScoreContributor.title` is display text. The text can change between releases. Do not parse it.
- `Submission.availability` is a list of `RetentionAvailability` or `None`. Only `get_submission()` sends it. `None` means not known: the server cannot read the retention state, or it is an older server. An empty list means that the server lists no category. Retention never removes the verdict or the score.
- `search_by_sha256()` and `list_submissions()` return `SubmissionListItem` rows. The detail-only fields (`score_breakdown`, `file`, `mitre_techniques`, `availability`) are not on the row.
- `list_submissions()` and `iter_submissions()` take `family` (one `family` parameter for each name) and `config_extracted` (`true` or `false`).
- `list_submissions()` and `iter_submissions()` also take `scope` (`SubmissionScopeFilter`: `workspace`, `public` or `all`; the server default is `all`), `report_type` (`ReportTypeFilter`), `report_status` (`ReportStatusFilter`), `environment` (a key of `get_environments()`), `ai_report_status` (`AiReportStatusFilter`), `search` (free text) and `min_score` and `max_score` (0-100). The wire names are `scope`, `reportType`, `reportStatus`, `environment`, `aiReportStatus`, `search`, `minScore` and `maxScore`.
- `get_submission_metrics()` takes the filters of `list_submissions()` without `page`, `page_size`, `sort` and `order`.

Related: `Tag`, `FileInfo`, `Hashes` (in `threatzone.types.common`).

---

## Indicators Surface

Everything under the "observation" streams produced by the analysis pipeline. Every type
in this group carries the list envelope (`items`, `total`, `page`, `page_size`, `next`).

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Indicator` | A single rule hit with cross-reference IDs. Fields: `id`, `source`, `name`, `description`, `in_verdict_chain`, `category`, `level`, `score`, `pids`, `pid_gens`, `attack_codes`, `attempted_attack_codes`, `event_ids`, `syscall_line_numbers`, `why_this_level`, `not_observed`, `outcome`, `return_value`, `score_note`, `related`, `actor`, `target`, `t_offset_seconds`, `span_seconds`, `occurrences`, `artifacts`, `dynamic_indicator_id`, `url_analysis`. | `GET /submissions/:uuid/indicators` |
| `IndicatorRelated` | A behaviour event related to the row: `event_id`, `text`. | nested in `Indicator.related` |
| `IndicatorUrlAnalysis` | `{indicator_id, rule_id, family, checked_url, confidence, evidence_paths}`. Set only on URL analysis overview rows. `indicator_id` is the `UrlScoreIndicator.id` of the row. | nested in `Indicator.url_analysis` |
| `IndicatorActor` | The process that did the behaviour: `image`, `pid`, `pid_gen`, `lineage`. | nested in `Indicator.actor` |
| `IndicatorTarget` | The object that the behaviour acted on: `kind`, `value`. | nested in `Indicator.target` |
| `IndicatorsResponse` | `{items, total, page, page_size, next, levels}` envelope. `levels` is a `{malicious, suspicious, benign, informative}` severity rollup over the full unfiltered list; each key counts only its own level, and an `unknown` row counts under no key. `get_indicators(uuid, in_verdict_chain=True)` returns only the rows of the finding that set the dynamic verdict and the overview rows that set the submission level. | same |
| `CompactIndicator` / `CompactIndicatorsResponse` | `get_compact_indicators()` (`view=compact`): rows with only `id`, `name`, `description`, `level`, `score`, `attack_codes`, `attempted_attack_codes`, `in_verdict_chain`, `actor`, `target`, `t_offset_seconds`, `event_ids`, `artifacts`, in the same envelope. | `GET /submissions/:uuid/indicators?view=compact` |
| `IndicatorLevels` | Severity counts: `malicious`, `suspicious`, `benign`, `informative`. | nested |
| `IoC` | `{type, value, tier, ports}` and the fields of its IoC row: `id`, `source`, `sources`, `state`, `binding`, `description`, `recorded_value`, `grade`, `reasons` (`IoCReason`: `code`, `text`, `effect`, `ref`; `ref` is `IoCReasonRef`: `yara_rule`, `artifact_id`, `pid`, `family`, `alert_count`), `label`, `label_detail`, `exported`, `not_exported_reason`, `first_seen_seconds` (seconds from the run start), `process` (`IoCProcess`), `found_in` (`IoCFoundIn`), `file` (`IoCFile`), `resolved_ips`, `family`, `network_refs` (`IoCNetworkRef`: `protocol`, `endpoint_key`, `connection_id`, `request_id`). The row fields are `None` or empty when the server cannot read the IoC rows. | `GET /submissions/:uuid/iocs` |
| `IoCsResponse` | Paginated IoC envelope with `labelled_count`, the number of labelled values. | same |
| `YaraRule` | `{rule, level, tag, family, artifacts}`. `level` is the threat level of the rule (`unknown` when the server does not map the rule class). `tag` is the rule class as the engine names it. `family` is the malware family that the rule names, or `None`. | `GET /submissions/:uuid/yara-rules` |
| `YaraRulesResponse` | Paginated YARA rule envelope. | same |
| `ExtractedConfig` | `{family, config_hash, config, c2s, c2_details, artifacts}`. One item for each distinct configuration: the same configuration on two artifacts is one item with both IDs in `artifacts`. `family` is `None` when the extractor named no family. `config` is a free-form family-specific dict. `c2s` is a list of `ConfigC2` (`raw`, `host`, `port`, `url`): `raw` is a URL or `host:port`, the other fields are its parsed parts or `None`. | `GET /submissions/:uuid/extracted-configs` |
| `ExtractedConfigsResponse` | Paginated extracted config envelope. | same |
| `Artifact` | `{id, filename, size_bytes, type, source, hashes, tags, analysis_status, analysis_trigger, analysis_reason, download_link, writer, dump_origins}`. SHA-256 is under `hashes.sha256`. `writer` (`ArtifactWriter`: `guest_path`, `process`) is the process that wrote a file of the dynamic run, or `None`; `process` is a `ProcessRef`. `dump_origins` (`ArtifactDumpOrigin`: `process`, `offset_start`, `offset_end`, `dumped_at`) lists the process memory regions of a `memory_dump` artifact; it is empty for other types. `dumped_at` is a UTC `datetime`, or `None` when the sandbox did not record it. `get_artifact(uuid, artifact_id)` returns one item; `artifact_index(uuid)` maps every `id` to its artifact. | `GET /submissions/:uuid/artifacts`, `GET /submissions/:uuid/artifacts/:artifactId` |
| `ArtifactHashes` | `{md5, sha1, sha256}`. A hash is `None` when it was not computed; all three are `None` for the kept first part of a file that the sandbox stopped copying at its size limit. | nested in `Artifact` |
| `ArtifactsResponse` | Artifact envelope (`items`, `total`, `page`, `page_size`, `next`). Without `page` and `page_size`, every artifact is returned and `page_size` equals `total`. | same |
| `ArtifactJob` | One engine analysis job of an artifact: `engine_type`, `status`, `error_code`. `get_artifact_jobs()` returns a list (the `items` of the envelope), oldest first. | `GET /submissions/:uuid/artifacts/:artifactId/jobs` |
| `EmlAnalysis` | Parsed `.eml` artifact: `headers`, `other_headers`, `attachments`, `qr_results`, `artifact`, `authentication`, `links`, `sender_domain`. Each attachment has `artifact_id` (`Artifact.id`, or `None`). `authentication` is `EmlAuthentication` (`spf`, `dkim`, `dmarc`) or `None`. `links` are the `EmlLink` values (`url`, `text`) of the body, in document order, at most 30. `sender_domain` is the domain of the From address, or `None`. The header fields `message_id`, `subject`, `date` and `from_email`, the attachment fields `filename`, `extension` and `mime_type`, and the QR fields `data` and `filename` are `None` when the server has no value. An attachment `hash` that the server sends as `null` reads as `{}`. | `GET /submissions/:uuid/eml-analysis` |
| `MitreResponse` | `{items, total, page, page_size, next, attack_version, domain}`. `attack_version` is the ATT&CK catalog version (`"20.0"`); `domain` is `AttackDomain` (`enterprise` or `mobile` for an Android report), and `items` holds only the techniques of that domain. `items` has one `MitreTechniqueUsage` for each matched technique that is in the ATT&CK catalog of the platform, sorted by `technique_id`. A matched code that is not in the catalog is not in `items`. | `GET /submissions/:uuid/mitre` |
| `MitreTechniqueUsage` | `{technique_id, name, tactic_ids, tactic_names, score, in_verdict_chain, attempted, indicator_ids}`. `tactic_ids` lists every tactic of the technique in matrix order. `attempted` is `True` when every carrying indicator marks the technique attempted (a request that the sandbox did not confirm). `score` is the highest score (0 to 100) of the indicators that carry the technique. `indicator_ids` are `Indicator.id` values. `tactic_names` are the ATT&CK tactic names in the order of `tactic_ids`; an item is `None` when the catalog has no tactic with that ID. | nested in `MitreResponse` |
| `StaticScanResponse` | Static report singleton, discriminated by `format` (for example `exe`, `apk`, `elf`). Format-specific keys stay in `.model_extra`. The properties `pe`, `elf`, `office`, `pdf` and `apk` return them as typed models; each is `None` for another `format`. `analysis_time_seconds` is the run time of the static analysis in seconds, or `None`. | `GET /submissions/:uuid/static-scan` |
| `StaticScanPe` | Format keys of an `exe` or `dotnet` report: `pe_exe_info` (`StaticScanPeInfo`), `pe_exe_headers` (`StaticScanPeHeaders`: `rich`, `file`), `characteristics` (`StaticScanPeCharacteristics`: `file`, `dll`), `assembly_info`, `deobfuscation_result`, `imports` (`StaticScanPeImports`: `files`, `entries`), `pe_exe_exports` (`StaticScanExport`), `anti_methods`, `emulation_results`, `pe_exe_sections` (`StaticScanSection`), `pe_exe_resources` (`StaticScanResource`), `pe_exe_debug_info` (`StaticScanDebugInfo`). Read it with `StaticScanResponse.pe`. | nested in `StaticScanResponse` |
| `StaticScanElf` | Format keys of an `elf` report: `elf_header` (`StaticScanElfHeader`), `elf_sections` (`StaticScanElfSection`), `dynamic_entries` (`StaticScanElfDynamicEntry`), `symbols` (`StaticScanElfSymbols`: `static`, `dynamic`, lists of `StaticScanElfSymbol`), `segments` (`StaticScanElfSegment`). Read it with `StaticScanResponse.elf`. | same |
| `StaticScanOffice` | Format keys of an `office` report: `xlm_macro`, `office_info` (`StaticScanOfficeInfo`), `office_exports`, `office_sections`, `office_resources`, `office_debug_info` (the PE models above), `ole_streams` (`StaticScanOfficeOleStream`), `office_embedded_files` (`StaticScanEmbeddedFile`), `office_macro_analysis` (`StaticScanMacroAnalysis`: `auto_exec`, `suspicious`, `ioc`). Read it with `StaticScanResponse.office`. | same |
| `StaticScanPdf` | Format keys of a `pdf` report: `pdf_info` (`StaticScanPdfInfo`), `document_metadata` (`StaticScanPdfDocumentMetadata`), `keywords` (`StaticScanPdfKeyword`), `javascript_codes`, `pdf_embedded_files` (`StaticScanEmbeddedFile`), `pdf_report_info` (`StaticScanPdfReportInfo`), `actions` (`StaticScanPdfActions`: `page`, `open_action`). Read it with `StaticScanResponse.pdf`. | same |
| `StaticScanApk` | Format keys of an `apk` report: `apk_info` (`StaticScanApkInfo`), `apk_report_info` (`StaticScanApkReportInfo`), `manifest_file_content`, `signer_certificate` (`StaticScanApkSignerCertificate`), `permissions` (`StaticScanApkPermission`), `entrypoints` (`StaticScanApkEntrypoints`), `files`, `trackers` (`StaticScanApkTrackers`), `api_calls` (`StaticScanApkApiCall`), `ids` (`StaticScanApkIdItem`). Read it with `StaticScanResponse.apk`. | same |
| `StaticScanEmbeddedFile` | One `officeEmbeddedFiles[]` or `pdfEmbeddedFiles[]` entry: `{name, size_bytes, type, md5, sha1, sha256, artifact_id, download_link, display_name, mime_type}`. `size_bytes` is the size of the embedded file in bytes. `artifact_id` and `download_link` are empty when no artifact was stored. | same |
| `StaticScanFileInfo` | `{md5, sha1, sha256, ssdeep, mime_type, file_type, entropy, size_bytes, real_filename, real_sha256}`. `size_bytes` is the file size in bytes. | nested in `StaticScanResponse` |
| `StaticScanOneNoteEmbeddedFile` | One `oneNoteEmbeddedFiles[]` entry of an `onenote` report: `size_bytes` is the size of the embedded file in bytes. Read it with `StaticScanResponse.one_note_embedded_files`. | same |
| `StringFacts` | `{observables, facts, total, truncated}`. | `GET /submissions/:uuid/static-scan/string-facts` |
| `StringObservable` | `{kind, value, count, host, detail, source, secret, artifact_id, offset}`. `artifact_id` is the `Artifact.id` of the file that holds the string and `offset` is its byte offset in that file; both are `None` when unknown. | nested in `StringFacts` |
| `StringFact` | `{code, value, capability, matches, count, names}`. | nested in `StringFacts` |
| `StringsPage` | `{items, total, page, page_size, next, start, end, download_link}`, the list envelope of one window. `page_size` is `end - start`; `next` is the path of the next window of the same size, or `None` when `end` reaches `total`. | `GET /submissions/:uuid/static-scan/strings/items` |
| `StringItem` | `{value, from_source, blacklist, hint}`. `from_source` is `None` when the engine recorded none. | nested in `StringsPage` |
| `CdrResponse` | CDR singleton: `sanitized`, `removed`, `sanitized_file_info`, `elapsed_seconds` (CDR processing time in seconds, or `None`). | `GET /submissions/:uuid/cdr` |
| `CdrSanitizedFileInfo` | `{description, file_type, size_bytes, md5, sha1, sha256, name, download_link, details}`. `download_link` is the path of the route that downloads the sanitized file. | nested in `CdrResponse` |
| `CdrSanitizedFileInfoDetail` | `{name, action, data, count, sha256, description, file_name, details}`. `details` nests the same model. | nested in `CdrSanitizedFileInfo` |
| `SignatureCheckResult` | Per-artifact code-signing verification result: `artifact_id` (`None` when the job has no stored artifact) and `data` (`SignatureCheckData`). | `GET /submissions/:uuid/signature-check` |
| `SignatureCheckData` | `{signed, verified, verification_status, verify_description, publisher, company, description, product, product_version, file_version, binary_version, original_name, internal_name, copyright, comments, signed_at, verified_at, signers, counter_signers, tags}`. `signed` and `verified` are `bool`, or `None` when the response has no value. `signed` is `True` whenever the engine sent signer certificates, for every `verification_status`. `verification_status` is `SignatureVerificationStatus` (`verified`, `unsigned`, `invalid_signature`, `revoked_certificate`, `expired_certificate`, `self_signed_certificate`, `untrusted_certificate`, `not_verified`, `failed`, `unknown`, or a new value). `signed_at` and `verified_at` are `datetime` (UTC, to the minute) or `None`. `signers` and `counter_signers` are `SignatureCheckCertificate` lists. | nested in `SignatureCheckResult` |
| `SignatureCheckCertificate` | `{name, issuer, valid_from, valid_to, valid_usage, algorithm, thumbprint, serial_number, status}`. `valid_from` and `valid_to` are `datetime` or `None`. | nested in `SignatureCheckData` |
| `SignatureCheckResponse` | Envelope. | same |
| `OverviewSummary` | Aggregated counts for the whole submission: `score`, `level`, `level_reasons` (a list of `LevelReason`), `finalized`, `finalized_at`, `family`, `families` (same meaning as `Submission.families`), `config_extracted`, `indicators`, `behavior_event_count`, `behavior_event_count_available`, `syscall_count`, `ioc_count`, `yara_rule_count`, `config_count`, `artifact_count`, `mitre_technique_count`, optional `network`, `dynamic_verdict`. `ioc_count` counts the IoC rows in the `ioc` tier without a label; it equals `get_iocs(tier="ioc", group="file").total`. `score`, `level`, `finalized` and `finalized_at` are the values of `get_submission()`; while `finalized` is `False`, `score` and `level` can still change. | `GET /submissions/:uuid/summary` |

**Discriminative fields.**

- `Indicator.level` is `IndicatorLevel = Literal["malicious", "suspicious", "benign"] | str`. A new server value does not fail the parse.
- `Indicator.score` is `float`. The API can send a fractional score. An integer score keeps its value.
- `Indicator.summary` is `str | None`: a one-sentence plain-language summary of the row. `None` when the row has none. On rows with a summary, `description` holds the long analyst text.
- `Indicator.in_verdict_chain` is `bool | None`: `True` when the indicator is part of the finding that set the verdict. It is `None` when the row does not record it.
- These fields of `Indicator` are `None` on rows that do not carry them:
  - `pid_gens` is `list[int] | None`: the PID generation of each entry in `pids`, in the same order. Use `pids[i]` and `pid_gens[i]` together to identify one process.
  - `why_this_level` is `str | None`, and `not_observed` is `list[str] | None`.
  - `outcome` is `IndicatorOutcome` (`observed`, `returned`, `succeeded`, `threw`, `failed`, `unknown`, or a new value) or `None` when the row stores no outcome. `return_value` is the value that the call returned, or `None`.
  - `score_note` is `str | None`: the score note as stored. The text can change between analysis versions. For machine use, read `score`.
  - `related` is `list[IndicatorRelated] | None`. The list is not cut. `IndicatorRelated.event_id` is `None` when the event has no behaviour event.
  - `actor` is `IndicatorActor | None`, `target` is `IndicatorTarget | None`. Their nullable fields are `None` when the analysis did not record them.
  - `t_offset_seconds` and `span_seconds` are `float | None` (seconds). `occurrences` is `int | None`.
- Rows from the submission overview have a stable `id` (the id of the dynamic row they link to, or a 24-character hex id). Every row whose `source` is not `dynamic_scan` is an overview row. On these rows, `source` (`IndicatorSource | None`: `ioc_extractor`, `yara_scanner`, `yara_generator`, `config_extractor`, `dynamic_scan`, `static_scan`, `signature_checker`, `cdr`, `eml_analyzer`, `url_analysis`, or a new value; for example `static_scan`, `config_extractor`, `ioc_extractor` or `dynamic_scan`) is the engine that produced the row. `artifacts` (`list[str] | None`) lists the related `Artifact.id` values. `dynamic_indicator_id` (`str | None`) is the `id` of the dynamic row that a `dynamic_scan` overview row describes.
- `Artifact.source` is `ArtifactSource` (`dynamic_report`, `static_report`, `url_report`, `unpacker`, `config_extractor`, `yara_generator`, `user_upload`, `manual`, or a new value). `get_artifacts(uuid, source=...)` takes `ArtifactSourceFilter` (the same values, closed) and returns only the artifacts with that value. An unknown value raises `BadRequestError`. `get_artifacts(uuid, type=[...], analysis_status=[...])` returns only the artifacts of these types (`ArtifactTypeFilter`: every `ArtifactType` value except `page_source`, which the list does not show) and analysis states (`ArtifactAnalysisStatusFilter`); both lists are sent as comma-separated values.
- `Artifact.analysis_status` is `ArtifactAnalysisStatus` (`not_analyzed`, `analyzing`, `analyzed`, `failed`, `skipped`, or a new value). `not_analyzed` means no engine job was created. `Artifact.analysis_trigger` is `ArtifactAnalysisTrigger` (`auto`, `manual`, or a new value), `None` when no analysis started. `Artifact.analysis_reason` is the error code of a `skipped` or `failed` analysis (for example `ARTIFACT_TOO_LARGE`, `JOB_FAILED`, `JOB_SKIPPED`, or `AUTO_ANALYSIS_LIMIT` when the automatic analysis limit of the submission was full), never free text. `Artifact.download_link` is the path of the artifact download route; that route needs the `downloadSample` plan permission. All four are `None` when the server omits them.
- `ArtifactJob.engine_type` is `ArtifactJobEngineType` (`ioc_extractor`, `yara_scanner`, `config_extractor`, `dynamic_scan`, `static_scan`, `signature_checker`, `cdr`, `eml_analyzer`, `url_analysis`, or a new value). `ArtifactJob.status` is `ArtifactJobStatus` (`pending`, `queued`, `running`, `waiting_callback`, `success`, `retrying`, `failed`, `skipped`, or a new value). `ArtifactJob.error_code` is `ArtifactJobErrorCode` (`JOB_FAILED`, `JOB_DEAD_LETTERED`, `JOB_SKIPPED`, or a new value) or `None` for every other status. The API never returns the platform error text.
- `IoC.type` is `IoCType = Literal["ip", "domain", "url", "email", "sha512", "sha256", "sha1", "md5", "registry", "path", "uuid", "mutex", "pipe", "scheduled_task", "service", "registry_value", "root_certificate", "config_hash", "file"] | str`. `file` is a file with all its hashes, listed with `group="file"`. The server compares the stored type text without case, so a stored `IP` is `ip`. Unexpected values become `path` today; a new server value does not fail the parse.
- `IoC.tier` is `IoCTier` (`ioc`, `strings`, or a new value) or `None`. `strings` is a value that only strings found in the files of the submission hold; it is not counted as an IoC and is never exported. `get_iocs(uuid, tier="ioc")` returns only the indicators (`IoCTierFilter`: `ioc`, `strings` or `all`; the server default is `ioc`).
- `IoC.ports` is `list[int] | None`: the ports an IP or domain IoC was contacted on. `None` when no port was recorded.
- The IoC row literals accept new values: `IoCSource` (`network`, `file`, `host`, `config`, `url_analysis`, `static`), `IoCState` (`contacted`, `attempted`, `looked_up`, `resolved_only`, `configured`, `static`, `submitted`, `ran`, `written`, `downloaded`, `created`), `IoCBinding` (`exact`, `actor`, `inferred`), `IoCGrade` (`high`, `medium`, `low`), `IoCLabel` (`shared_infrastructure`, `known_component`, `partial_capture`, `unattributed`, `dead_drop_text`, `package_file`), `IoCInfraCategory`, `IoCNotExportedReason`, `IoCReasonCode` (documented in the API guide `iocs.md`) and `IoCReasonEffect` (`raises`, `lowers`, `note`).
- `get_iocs()` takes the IoC row filters `source` (`IoCSourceFilter`), `grade` (`IoCGradeFilter`: a grade or `none`), `exported`, `labelled` (`exclude`, the server default, `include`, `only`), `group` (`file`, the server default, or `value`) and `sort` (`default` or `grade`). When the server cannot read the IoC rows, a request with one of them raises `ServiceUnavailableError` (`STORAGE_UNAVAILABLE`).
- `YaraRule.level` is `ThreatLevel | str`. `get_yara_rules(level=...)` and `iter_yara_rules(level=...)` take the closed `ThreatLevel`.
- `Artifact.type` is `ArtifactType` (16-value literal including `sample`, `memory_dump`,
  `file_dump`, `pcap`, `yara_rule`, `email_file`, `email_attachment`, `embedded_file`,
  `page_source`, &hellip;). Unknown values from a newer server are kept as plain strings.
- `CdrSanitizedFileInfoDetail.data` is `list[str] | dict[str, object] | str | None`. The API
  sends a list of strings.
- `CdrSanitizedFileInfoDetail.action` is `CdrAction` (`removed`, `sanitized`, `skipped`, or a
  new value). `count`, `description` and `file_name` are `None` when the engine did not record
  them. `sha256` is `list[str] | None`. `details` holds the nested items of an inner file, for
  example a member of an archive; it is empty when there are none.
- `StaticScanFileInfo.real_filename` and `real_sha256` come from the NSRL (National Software
  Reference Library) check. Both are `None` when the engine did not record a value.
- `StaticScanPe`, `StaticScanElf`, `StaticScanOffice`, `StaticScanPdf` and `StaticScanApk`:
  every field is optional. A section that the report does not contain is `None`. The keys
  inside a section are the engine keys as the engine writes them (snake_case, for example
  `has_overlay`, `virtual_address`). The model field has the same name. Engine values are not
  converted: `StaticScanResource.size` is the hex string of the engine, `StaticScanDebugInfo.size`
  and `StaticScanElfSection.size` are bytes. `StaticScanElfHeader.file_type` is the ELF object
  type (`EXEC`, `DYN`). `StaticScanPeHeaders.rich` is `None` when the binary has no rich header.
  `StaticScanPdfPageAction.type` is `Literal["page_action"] | str`. `StaticScanPdfActions.open_action`
  holds free-form dicts; their keys change with the action type.
- The `regular`, `lnk`, `html`, `rtf`, `eml` and `onenote` formats have no format model. Their
  keys stay in `.model_extra`.
- `StaticScanResponse.one_note_embedded_files` is `list[StaticScanOneNoteEmbeddedFile] | None`.
  It is `None` when the report has no `oneNoteEmbeddedFiles` key. The new engine fields
  (`extension`, `identity`, `entropy`, `last_modified_time`, `embedded_file_name`,
  `source_filepath`) are `None` when the engine did not record them. `entropy` goes from 0 to
  8; 7.0 or more is a signal of packed, compressed or encrypted content, not a verdict.
- `StringObservable.kind` is `StringObservableKind` (`url`, `domain`, `ip`, `email`, `wallet`,
  `bot-token`, `webhook`, `command`, `registry`, `path`, or a new value). `value` and
  `source` always hold the full text. `secret` is a label for filters only: the API and the SDK
  never mask, cut or hide secret values. The server returns at most 500 observables of each
  kind; `StringFacts.truncated` is `True` when a kind had more.
- `StringFact.value` is a label. The text can change; use `code` for machine use.
- `StringsPage.total` is the number of strings that match `search` (all strings without
  `search`). `start` and `end` are the window the server applied.
- `OverviewSummary.network` is `Optional` &mdash; `None` on submissions without a
  completed dynamic report. `OverviewSummary.network` also carries `counts_available`,
  `expired_categories`, `availability`, `source_scope`, `exfil_request_count`, `windows_background_count`,
  `host_app_background_count` and `typed_credential_count` (same meaning as in `NetworkSummary`). When `counts_available`
  is `False` the counts are 0 and do not mean the sample had no network activity.
- `OverviewSummary.behavior_event_count_available` is `False` when the behaviour index of the
  run is not built yet, so `behavior_event_count` is 0 and not a real count. `None` when
  servers.

Cross-references: `Indicator.pids` refers to `Process.pid` (see Dynamic Scan), 
`Indicator.attack_codes` at `MitreResponse.items[].technique_id`, `Indicator.syscall_line_numbers`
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
| `Process` | Single observed process with `pid`, `ppid`, `pid_gen`, `origin`, `name`, `cmd`, `cwd`, `image`, `method`, `started_at`, `exited_at`, `network`, `events`. `(pid, pid_gen)` identifies one process when the OS reuses a pid. `origin` is `ProcessOrigin` (`sample`, `shell`, or a new value). `method` is `ProcessMethod` (`spawn`, `fork`, `exec`, `adopted`, or a new value): how the process came into the process tree. `started_at` and `exited_at` are UTC `datetime` values. Each new field is `None` when the report does not record it. | `GET /submissions/:uuid/processes` |
| `ProcessesResponse` | Envelope wrapping a `List[Process]`. | same |
| `ProcessNetwork` / `ProcessNetworkItem` | Per-process network activity (`count` is authoritative, `items` may be truncated). Each item is `{ip, port, protocol, ip_version}`; `protocol` is `NetworkProtocol` (`tcp`, `udp`, `dns`, `http`, `tls`, `other`, or a new value) or `None`. | nested |
| `ProcessEvents` / `ProcessEventItem` | Per-process system events (files, registry, &hellip;). | nested |
| `ProcessTreeNode` | Recursive spawn-tree node. Does **not** carry network/events &mdash; only `pid`, `ppid`, `pid_gen`, `origin`, `name`, `cmd`, `cwd`, `children`. Each `(pid, pid_gen)` is its own node. `pid_gen`, `origin` and `cwd` are `None` when the report does not record them. | `GET /submissions/:uuid/processes/tree` |
| `ProcessTreeResponse` | `{nodes: List[ProcessTreeNode]}`. | same |
| `DynamicSession` | `{state, vnc_available, link, expires_at, remaining_seconds, extensions_used, extensions_max}`. `remaining_seconds` is the whole seconds left until `expires_at` at the time of the response, never negative. Live VNC view of the sandbox VM of a file submission. Unlike the other routes of this group, it answers 200 for any file submission, also while no run is in progress. `state` is `SessionStateValue` (`running` or `unavailable` for this route; the alias also holds the URL session states, or a new value). `link` is the `wss://` URL of the view; only the submitter and the admins of its workspace get it, every other caller gets `None`. Treat it as a credential. `expires_at` is the time of the analysis end (`datetime`), or `None`. A URL submission raises `ReportUnavailableError` (`DYNAMIC_REPORT_UNAVAILABLE`). | `GET /submissions/:uuid/dynamic/session` |
| `SessionState` | `{state, expires_at, remaining_seconds, extensions_used, extensions_max}`, every field required. Returned by `extend_dynamic_session()`, `stop_dynamic_session()` and `extend_url_analysis_session()`. `state` is `SessionStateValue`: `running` after an extend, `stopped` after a stop. `expires_at` is the absolute end of the session (`datetime`), or the stop time after a stop. `remaining_seconds` is the whole seconds left at response time, never negative, `0` after a stop. The three calls send no `Idempotency-Key` and are never retried. A session that is not running raises `ConflictError` (`SESSION_NOT_RUNNING`); an extend past `extensions_max` raises it with `SESSION_EXTENSION_LIMIT_REACHED`. A session service that does not answer gives `ServiceUnavailableError` (`SESSION_SERVICE_UNAVAILABLE`). | `POST /submissions/:uuid/dynamic/session/extend`, `POST /submissions/:uuid/dynamic/session/stop`, `POST /submissions/:uuid/url-analysis/session/extend` |
| `Killchain` | `{dump_collector_enabled, artifact_inventory_coverage, created_processes, dropped_files, mem_dumps}`. The kill chain timeline that the web UI kill chain view shows. Heavy route: above the per-token limit the API returns 429 (`RateLimitError`). | `GET /submissions/:uuid/killchain` |
| `KillchainProcess` | `{pid, pid_gen, origin, ppid, name, image, cmd, method, cwd, started_at, exited_at, events, network}`, in report order. `name` and `cwd` are the same values as `Process.name` and `Process.cwd`. `method` is `ProcessMethod`. `events` and `network` are `ProcessEvents` and `ProcessNetwork`. | nested |
| `KillchainDroppedFileGroup` / `KillchainDroppedFile` | One group for each writing process (`process`, a `ProcessRef`, and `files`). A file has `path` (the path in the analysis machine), `sha256`, `size_bytes`, `dropped_at` (UTC `datetime`), `artifact_id`, `analysis_status`, `analysis_reason` and the fields `retention`, `retention_detail`, `pid_gen`, `event_seq`, `guest_size_bytes`. `guest_size_bytes` is the size in bytes of the file in the analysis machine when the sandbox kept only part of it or none of it (`sha256` is then `None`). | nested |
| `KillchainMemoryDumpGroup` / `KillchainMemoryRegion` / `KillchainDumpFile` | One group for each dumped process (`process`, a `ProcessRef`, and `regions`). A region has `offset_start`, `offset_end` (hex strings), `protection`, `region_detail` and `dumps`. A dump (`KillchainDumpFile`) has `file_name` (the name of the stored dump file, not a path in the analysis machine; `None` when the sandbox did not record a name), `sha256`, `size_bytes`, `dumped_at` (UTC `datetime`), `artifact_id`, `analysis_status`, `analysis_reason`. | nested |
| `KillchainInventoryCoverage` | `{source_status, source_error, unretained_rows_omitted}`. Coverage of the dropped-file inventory. | nested in `Killchain` |
| `BehaviourEvent` | OS-specific behaviour event with `type`, `process`, `ppid`, `operation`, `event_id`, `event_count`, `syscall_line_number`, `timestamp`, `subject`, `details`. `timestamp` is a `float` (seconds) or `None`; events have fractional seconds, and an event without a time has `0`. `subject` is the object the event acted on, as the web UI shows it (command line, path, registry key, mutex, endpoint or API name). `process` is a `ProcessRef`; `process.pid_gen` and `subject` are `None` when the server has no value. With an index parameter, `details` holds the values that the web UI shows. | `GET /submissions/:uuid/behaviours` |
| `BehavioursResponse` | `{items, total, page, page_size, next, total_exact, sorted_by, many_processes_match}`. `total_exact` is `False` when a read limit stopped the count, so `total` is a lower bound; `None` when the server omits it. `sorted_by` is `BehaviourPageOrder` (`eventId`, `time`, `file`, or a new value). The last two fields are set only when the request used an index parameter. | same |
| `BehaviourSummary` | `{total, first_timestamp, last_timestamp, by_type, by_operation, by_process, exits}`. The counts that the web UI shows above the Behaviour view. `by_type` and `by_operation` hold at most 200 `BehaviourValueCount` values; `by_process` holds at most 500 `BehaviourProcessCount` rows (`process`, a `ProcessRef`, `count`, `first_timestamp`, `last_timestamp`); `exits` holds `BehaviourExit` rows (`pid`, `event_id`, `status`, `exit_code`). `status` is `BehaviourExitStatus` (`succeeded`, `failed`, `signalled`, `unknown`, or a new value); `exit_code` is the exit code as an unsigned number (the 32-bit status on Windows, the 8-bit exit status on Linux, macOS and Android), or `None` when the process was signalled, the code is not known, or the code is negative and the platform is not known. | `GET /submissions/:uuid/behaviours/summary` |
| `BehaviourFacets` | `{items, total, page, page_size, next, complete, scanned_rows}`. `items` are `BehaviourValueCount` (`value`, `count`), most frequent first. `complete` is `False` when the read limit stopped the scan, so the counts are too low. | `GET /submissions/:uuid/behaviours/facets` |
| `BehaviourMatches` | `{items, total, page, page_size, next}`. One `BehaviourMatch` for each distinct text of `get_behaviour_matches()`, in the request order; empty when the run has no behaviour file. The "find in events" counts of the web UI. Heavy route. | `GET /submissions/:uuid/behaviours/match` |
| `BehaviourMatch` | `{needle, count, first_event_id, samples, complete, scanned_rows}`. `count` is the number of events whose `subject` contains `needle`, without case. `first_event_id` is the smallest matching `event_id`, or `None`. `samples` holds up to three distinct matching subjects, in file order, not masked. `complete` is `False` when the read limit stopped the scan, so the count is too low. Texts that differ only in case get the same counts. | nested in `BehaviourMatches` |
| `BehaviourEventSort` / `BehaviourFacetField` / `BehaviourFieldFilterKey` | Parameter values of `get_behaviours(sort=...)` (`eventId`, `time`), `get_behaviour_facets(field)` (`operation`, `type`, `processName`, `function`, `subject`) and the `fields` keys (`path`, `key`, `mutex`, `cmd`, `status`, `value`, &hellip;). | parameters |
| `BehaviourOs` | Deprecated compatibility alias; the endpoint derives the OS from the submission. | same |
| `SyscallsResponse` | `{items: List[str], total, page, page_size, next, first_line}`. `items` are raw unparsed log lines. `items[i]` is line `first_line + i`, the same number as `BehaviourEvent.syscall_line_number`. `first_line` is `None` when `items` is empty and when the server omits it. | `GET /submissions/:uuid/syscalls` |
| `SyscallSearchResult` | `{items, total, page, page_size, next, scanned_to, total_count, done, truncated, busy, retry_after_seconds}` (`CursorEnvelopeFields`). `items` are `SyscallSearchLine` (`line`, `raw`). `total` is always `None`. `next` carries `afterLine`, `page` and `pageSize`; it is `None` when the scan read the last line. To get the next page, send `scanned_to` as `after_line`. `busy` is `True` when the server did not scan; then `total_count` is `None` and `retry_after_seconds` gives the wait. | `GET /submissions/:uuid/syscalls/search` |
| `NetworkSummary` | `{dns_count, http_count, tcp_count, udp_count, threat_count, pcap_available, exfil_request_count, counts_available, expired_categories, availability, source_scope, windows_background_count, https_pcap_available, has_https_inspection, unattributed_pcap_available, attribution_counts, unattributed_counts, submission_only_alerts, typed_credential_count}`. `typed_credential_count` is the number of rows of `get_typed_credentials()`. `expired_categories` names the network data that the retention policy removed, for example `network_dns_queries`; a count of 0 for such a category is not a result. `exfil_request_count` gives the entries of `get_network_exfil_requests()`; it is not set to 0 when `counts_available` is `False`. `windows_background_count` and `host_app_background_count` give the rows that the counts and lists omit by default. Legacy reports send `counts_available=True`, `availability=None`, `source_scope=None`; all three are `None` when the server omits them. `https_pcap_available` tells that `download_https_pcap()` has a file. `unattributed_pcap_available` is `True` when `download_pcap()` returns the full capture of a `submission_unattributed` report. `unattributed_counts` and `submission_only_alerts` are `None` when the report has none. Every field after `windows_background_count` is `None` when the server omits it. | `GET /submissions/:uuid/network/summary` |
| `NetworkAvailability` | `{state, reason, coverage}`. Network evidence state of the report. | nested in `NetworkSummary` |
| `NetworkAttributionCounts` / `NetworkSourceCounts` | `{dns, http, tcp, udp, threats}`, each `{sample, sample_child, sensor_only, windows_background, host_app_background}`. Rows of each list by source, also the `windows_background` rows. Rows without a stored source count as `sample`. | nested in `NetworkSummary` |
| `NetworkUnattributedCounts` | `{dns, http, tcp, udp, threats}`. Records of the sensor summary that no sample process is linked to. The lists do not return them. | nested in `NetworkSummary` |
| `NetworkSubmissionOnlyAlerts` | `{scope, source, total, omitted, rows}`. Suricata alerts outside the remote addresses of the sample (`source_scope == "submission_ip_scoped"`). `scope` (which traffic the alerts cover) and `source` (where the alerts come from) are one analyst sentence each, or `None`; they are not codes, and their text can change. `rows` are at most 100 `NetworkSubmissionOnlyAlertRow` (`line_number`, `sid`, `signature`, `severity`, `protocol`, `ip_version`, `source_ip`, `destination_ip`). `get_network_threats()` does not return them. | nested in `NetworkSummary` |
| `NetworkRowSource` | `{attribution, attribution_reason, process}` on every network row. `attribution` is `NetworkAttribution` (`sample`, `sample_child`, `sensor_only`, `windows_background`, `host_app_background`, or a new value). `process` is the `ProcessRef` of the linked process, or `None` when unknown. | base of the network rows |
| `ProcessRef` | `{pid, pid_gen, name, image, cwd}`. The process that a row refers to. `(pid, pid_gen)` identifies one process. | nested in the network rows, `NetworkExfilRequest`, `ArtifactWriter`, `ArtifactDumpOrigin`, the kill chain groups, `BehaviourEvent` and `BehaviourProcessCount` |
| `DnsQuery` | `{id, host, type, rcode, records, answered, timeshift_ms, timeshift_seconds, source_scope}` plus the `NetworkRowSource` fields. `answered` is `False` for a query that got no answer. `rcode` is `DnsRcode`, the DNS response code (`NOERROR`, `FORMERR`, `SERVFAIL`, `NXDOMAIN`, `NOTIMP`, `REFUSED`, `YXDOMAIN`, `YXRRSET`, `NXRRSET`, `NOTAUTH`, `NOTZONE`, `BADVERS`, `BADKEY`, `BADTIME`, `BADMODE`, `BADNAME`, `BADALG`, `BADTRUNC`, `TIMEOUT`, `UNKNOWN`, or a new value); it is `TIMEOUT` for a query that got no answer. | `GET /submissions/:uuid/network/dns` |
| `HttpRequest` | `{id, host, ip, port, country, source_scope, answered, method, path, apis, requests_sent}` plus the `NetworkRowSource` fields &mdash; slimmed-down shape. `answered` is `False` for a request that the sample tried in a run without internet access; no packet was captured for it, and `id` is `None`. `method`, `path`, `apis` and `requests_sent` describe such a connection attempt; they are `None` (`apis` empty) on captured rows. `host`, `ip` and `port` are `None` when the run did not record them, for example on such a request. Read the method, URL, headers and bodies with `get_http_request_packets(uuid, row.id)`. | `GET /submissions/:uuid/network/http` |
| `Connection` | `{id, protocol, ip_version, source_ip, source_port, destination_ip, destination_port, domain, ptr_domain, asn, country, packets, app_proto, hostname, pkts_to_server, pkts_to_client, bytes_to_server, bytes_to_client, packets_total, packets_omitted, connect_outcome, timeshift_ms, timeshift_seconds, source_scope}` plus the `NetworkRowSource` fields. Used for both TCP and UDP. `ip_version` is `4` or `6`, or `None`. `connect_outcome` is `ConnectOutcome`: `established`, `no_response`, `refused` or `not_captured` (the process monitor saw the connect, but the capture holds no flow). `domain` is the best host name of `destination_ip` (DNS answer, TLS SNI, HTTP `Host`, reverse DNS, then sensor host name); `ptr_domain` is the reverse DNS name and can differ. `app_proto`, `hostname` and the `pkts_*`/`bytes_*` counters come from the live network sensor. `packets_omitted` counts the capture packets that the report packet limit left out. | `GET /submissions/:uuid/network/tcp`, `GET /submissions/:uuid/network/udp` |
| `ConnectionPackets` | `{sent, received, empty}`. | nested |
| `NetworkThreat` | Suricata alert: `signature`, `description`, `severity`, `priority`, `protocol`, `ip_version`, `app_proto`, `source_ip`, `source_port`, `destination_ip`, `destination_port`, `timeshift_ms`, `timeshift_seconds`, `details`, optional `tls`, `capture`, `source_scope`, plus the `NetworkRowSource` fields. `timeshift_ms` and `timeshift_seconds` are the alert time from the run start, or `None` when unknown. `severity` is `None` when the alert has no priority. `details` holds the rule details; the TLS fields are in `tls` only. | `GET /submissions/:uuid/network/threats` |
| `NetworkThreatTls` | TLS fingerprint block: `version`, `sni`, `ja3_hash`, `ja3s_hash`, `ja3_string`, `ja3s_string`. `ja3s_hash` and `ja3s_string` are `None` when the capture has no server hello. Present iff `app_proto == "tls"`. | nested in `NetworkThreat` |
| `NetworkExfilRequest` | Chat bot and webhook requests from the decrypted HTTPS capture: `api`, `kind`, `host`, `method`, `api_method`, `target_id`, `target`, `request_bytes`, `reply_status`, `request_count`, `capture`, `first_seen_at`, `score`, `level`, `process`, `text`. `target` is the request target as sent, with the full bot token or webhook secret. `first_seen_at` is the time of the first request. `level` is `ThreatLevel` (or a new value). A chat bot or webhook entry has `score` 80 and `level` `malicious`; a stealer registration (`api` `stealer_panel`, `kind` `register`) has `score` 45 and `level` `suspicious`. `process` is a `ProcessRef`. Every field is `None` when the server omits it. | `GET /submissions/:uuid/network/exfil-requests` |
| `TypedCredential` | `{page_origin, sent_to, channel, method, target, fields, password_sent, server_ip, server_port, first_seen_at, score, level, text}`. One send of the fake identity that Human Simulation typed, to another site. `page_origin` is the login page, or `window:<image>` for a login window. `channel` is `TypedCredentialChannel` (`https`, `http`, `smtp`, `ftp`, `tcp`, `udp`, `dns`, or a new value). `fields` lists `TypedCredentialField` values (`email`, `password`, or a new value). The values are not masked. `get_typed_credentials()` returns `ListEnvelope[TypedCredential]` (query `pageSize` and `skip`); `iter_typed_credentials()` follows `next`. | `GET /submissions/:uuid/network/typed-credentials` |
| `ListEnvelope[T]` | Return type of the six network list methods and `get_typed_credentials()`. `items` holds the rows of the page; `total` counts the rows that match the request without `skip` and `page_size`, with the same filters. `next` is the link of the next page, or `None` on the last page. | network lists |
| `NetworkHttpPackets` | `{items, total, page, page_size, next, truncated, source_scope}`. `items` are at most 200 `NetworkHttpPacket` values (`timeshift_ms`, `timeshift_seconds`, `url`, `method`, `destination_ip`, `destination_port`, `port_known`, `headers`, `body`, `response`). `response` is a `NetworkHttpPacketResponse` (`timeshift_ms`, `timeshift_seconds`, `destination_ip`, `destination_port`, `headers`, `status_code`, `body`) or `None`. When `port_known` is `False` (a sensor summary record), the ports are 0 and the headers and bodies are `None`. | `GET /submissions/:uuid/network/http/:requestId/packets` |
| `NetworkFlowPackets` | `{protocol, source_ip, source_port, destination_ip, destination_port, items, total, page, page_size, next, truncated, source_scope}`. `items` are at most 200 `NetworkFlowPacket` values (`type`, `data`). `type` is `NetworkPacketDirection` (`send`, `receive`, or a new value). | `GET /submissions/:uuid/network/tcp/:connectionId/packets`, `.../udp/:connectionId/packets` |
| `NetworkPacketData` | `{trimmed, sha256, md5, sha1, ssdeep, data}`. `data` is `bytes`: the SDK decodes the base64 text of the API. `model_dump(mode="json")` encodes it as base64 again. `trimmed` is `True` when the sandbox stored only the first part of the payload. The hashes cover the stored bytes and are `None` when the sandbox did not compute them. The payload is not masked. | nested in the packet models |
| `NetworkEndpoints` | `{items, total, page, page_size, next, truncated, summary}`. `items` are `NetworkEndpoint` values (`key`, `host`, `ips`, `ports`, `protocols`, `source`, `first_timeshift_ms`, `last_timeshift_ms`, `request_count`, `alert_count`, `max_alert_severity_level`, `process_ids`, `attribution_note`, and the Hosts fields `group`, `grade`, `reasons`, `label`, `label_detail`, `detection_level`, `patterns`, `ioc_id`, `rank`), in the order of `sort`: by default the Hosts order of the report (`rank`); `sort="default"` gives sample endpoints first. `summary` (`NetworkHostSummary`: `host_count`, `rated_count`, `protocols`, `shared_count`, `background_count`, `background_with_alerts`, `truncated`) counts the Hosts section over every endpoint, or is `None`. `group` is `NetworkHostGroup` (`sample`, `shared`, `background`, or a new value); the `group` filter of `get_network_endpoints()` takes `NetworkHostGroupFilter` (the same values, closed). `patterns` are `NetworkHostPattern` (`beacon`, `restart_loop`, `refused_mail`). `max_alert_severity_level` is the highest alert severity as a number, `1` (high) to `4` (info), the scale of `NetworkThreat.priority`. `protocols` (`list[str]`, also on `NetworkHostSummary`) are the sensor's protocol labels in upper case, for example `DNS`, `TLS` or `QUIC`. `total` is the count before `page_size`, a lower limit when `truncated` is `True`. Send `key` as `host` to `get_network_host_flows()`. | `GET /submissions/:uuid/network/endpoints` |
| `NetworkHostFlows` | `{items, total, page, page_size, next, totals, alerts, truncated}` (`CursorEnvelopeFields`). `items` are `NetworkHostFlow` values (`protocol`, `ip_version`, `remote_ip`, `remote_port`, `local_port`, `count`, `bytes_sent`, `bytes_received`, `first_timeshift_ms`, `last_timeshift_ms`, `process_ids`, `methods`, `sample_paths`), the busiest first. `totals` is `NetworkHostFlowTotals` (`dns_queries`, `http_requests`, `tcp_flows`, `udp_flows`). `alerts` are up to 20 `NetworkHostAlert` groups (`signature`, `severity`, `count`, `first_timeshift_ms`), the most severe first; it is empty when the server omits it. `total` is always `None`. `next` is the link of the next page of flows, or `None` on the last page; `iter_network_host_flows()` follows it. | `GET /submissions/:uuid/network/endpoints/:host/flows` |

**Discriminative fields.**

- `DnsQuery.type` is `DnsRecordType` (`A`, `AAAA`, `CNAME`, `MX`, &hellip;, or any other string) or `None`. It is `None` when the sensor did not record the type, for example on a `TIMEOUT` query.
- `DnsQuery.rcode` is `DnsRcode = Literal["NOERROR", ..., "TIMEOUT", "UNKNOWN"] | str` (20 codes) or `None`.
- `NetworkAvailability.state` is `NetworkAvailabilityState` (`disabled`, `unavailable`, `verified_zero`, `observed`); `coverage` is `NetworkCoverage` (`none`, `partial`, `complete`). When `NetworkSummary.counts_available` is `False`, all counts are 0 and do not mean the sample had no network activity.
- `source_scope` is `NetworkSourceScope` (`sample_attributed`, `submission_ip_scoped`, `submission_unattributed`, `none`) or `None`. Unknown values from a newer server are kept as plain strings.
- The list endpoints send the `X-Network-Evidence-Availability` response header. The SDK does not surface it. Read `get_network_summary().availability` instead.
- `NetworkThreat.priority` is the Suricata priority, `1` to `4` (`1` is the highest).
- Every `protocol` is lower case. `Connection.protocol`, `NetworkThreat.protocol` (`ThreatProtocol`) and `NetworkFlowPackets.protocol` are `ConnectionProtocol = Literal["tcp", "udp"] | str`. `NetworkHostFlow.protocol` is `NetworkHostFlowProtocol = Literal["tcp", "udp", "dns", "http"] | str`. `ProcessNetworkItem.protocol`, `NetworkSubmissionOnlyAlertRow.protocol` and `IoCNetworkRef.protocol` (`IoCNetworkProtocol`) are `NetworkProtocol = Literal["tcp", "udp", "dns", "http", "tls", "other"] | str`. `ip_version` is `4` or `6`.
- `NetworkThreat.app_proto` is `ThreatAppProto = Literal["HTTP", "TLS", "DNS"] | str`, in upper case.
- Every row with `timeshift_seconds` (`DnsQuery`, `Connection`, `NetworkThreat`, `NetworkHttpPacket`, `NetworkHttpPacketResponse`) also has `timeshift_ms`, the same time in milliseconds.
- `NetworkThreat.capture` is `NetworkThreatCapture` (`decrypted_https`, `offline_scan`, or a new value) or `None`. `decrypted_https`: Suricata matched the alert in the decrypted traffic of a relayed HTTPS connection. `offline_scan`: Suricata found the alert by scanning the recorded traffic after the run. `None` for other alerts.
- `NetworkExfilRequest.api` is `NetworkExfilRequestApi` (`telegram_bot`, `discord_webhook`, `slack_webhook`); `kind` is `NetworkExfilRequestKind` (`poll`, `send_message`, `send_file`); `capture` is `NetworkExfilRequestCapture` (`decrypted_https`). Unknown values from a newer server are kept as plain strings.
- `NetworkThreat.severity` is `ThreatSeverity = Literal["high", "medium", "low", "info"] | str`,
  the label of `priority`: `1` high, `2` medium, `3` low, `4` info. Unknown values from a newer
  server are kept as plain strings.

**Kill chain fields.**

- `artifact_id` identifies the stored copy of a file. Download it with
  `download_artifact(uuid, artifact_id)`. The kill chain has no download link. `artifact_id` is
  `None` when no stored artifact of the current analysis exists for the file. Every non-null
  `artifact_id` is also in `get_artifacts()`.
- `analysis_status` is `KillchainAnalysisStatus` and `analysis_reason` is an error code, never
  free text. `analysis_status` is `not_applicable` and `analysis_reason` is `None` when
  `artifact_id` is `None`.
- The file fields of the inventory are `None` when the report does not record them. `retention` is `KillchainFileRetention` (`retained`,
  `observed_only`, `invalid_ref`, `unavailable`, `ambiguous`, `withheld`).
- `KillchainInventoryCoverage.source_error` is one analyst sentence on why the file capture
  source is not available, for example "Not available because the file capture folder was
  missing", or `None` when no cause is recorded. It is free text, not a code
  (`KillchainInventorySourceError` is `str`); do not match on it, as the wording can change.
  When `source_status` is not `available`, the counts are not measured
  values. `artifact_inventory_coverage` is `None` on reports without a dropped-file inventory.
- `dump_collector_enabled` is `False` when the memory dump collector did not run. Then an empty
  `mem_dumps` does not tell that no dump was possible.
- Old reports have no process times, so `started_at` and `exited_at` are `None`.
- Unknown enum values from a newer server are kept as plain strings.

---

## URL Analysis

Full URL analysis report types. Returned by `get_url_analysis()`. URL analysis is a
peer report type to dynamic/static/cdr &mdash; it is guarded separately by
`ReportStatusGuard('url_analysis')`.

| Type | Purpose |
|------|---------|
| `UrlAnalysisResponse` | Top-level report: `level`, `status`, `general_info`, `screenshot`, optional `ip_info`, `dns_records`, optional `whois`, optional `ssl_certificate`, optional `response_headers`, `downloaded_files`, optional `threat_analysis`, `sitemap_urls`, plus the scoring fields `threat_score`, `score_state`, `risk_band`, `privacy_score`, `privacy_risk_band`, `privacy_breakdown`, `privacy_unavailable_reason`, `privacy_provisional`, `privacy_context`, `impersonation_target`, `completeness`, `browser_snapshot`, `intel_detections`, `metafields`, `scored_at`. `risk_band` is `UrlAnalysisRiskBand` (`minimal`, `low`, `medium`, `high`, or a new value). `privacy_risk_band` is `UrlAnalysisPrivacyRiskBand` (`low`, `medium`, `high`, `critical`, or a new value). `metafields` is a `MetafieldMap`; a `null` from the server reads as `{}`. `score_state` is `UrlAnalysisScoreState` (`scored`, `failed`, `not_scored`, or a new value) or `None`. `privacy_unavailable_reason` is `UrlAnalysisPrivacyUnavailableReason` (`collection_failed`, `no_network`, `page_not_loaded`, or a new value): why `privacy_score` is `None`. `privacy_provisional` is `True` when the browser collection was partial. `privacy_context` is `UrlAnalysisPrivacyContext` (`region`, `consent_state`, `excluded_after_consent`). The three are `None` when the server omits them. |
| `UrlAnalysisDownloadedFile` | `{id, artifact_id, filename, detected_type, mime_type, size_bytes, received_bytes, sha256, source_url, initiator, state, limit_reason, captured_at, suggested_filename, frame_url, captured_by, child_submission_uuid}`. One file that the browser downloaded. `state` is `UrlDownloadedFileState` (`completed`, `canceled`, `too_large`, `upload_failed`, `incomplete`, or a new value). `initiator` is `UrlDownloadInitiator` (`navigation`, `script`, `unknown`, or a new value). `limit_reason` is `UrlDownloadLimitReason` (`too_large`, `run_bytes_exceeded`, `file_count_exceeded`, or a new value) or `None`. Pass `artifact_id` of a `completed` file to `download_artifact()` or `analyze_artifact()`. `suggested_filename` is the filename that the page suggested, `frame_url` is the URL of the frame that started the download, `captured_by` is `UrlDownloadCapturedBy` (`browser`, or a new value) and tells what captured the file and `child_submission_uuid` is the UUID of the submission that analyzes the file, or `None`. |
| `UrlAnalysisBrowserSnapshot` | `{sections}`. Browser snapshot of the current run. `sections` lists the names for `get_url_analysis_browser_section()`. |
| `UrlAnalysisGeneralInfo` | `{url, domain, website_title}`. |
| `UrlAnalysisScreenshot` | `{available: bool}`. Fetch actual bytes with `client.get_screenshot(uuid)`. |
| `UrlAnalysisIpInfo` | `{ip, asn, city, country, isp, organization}`. |
| `UrlAnalysisDnsRecord` | `{type, records}`. |
| `UrlAnalysisWhoisInfo` | Parsed WHOIS: `domain_name`, `name_servers`, `creation_date`, `expiration_date`, `registrar`, `email`, `phone`, &hellip; |
| `UrlAnalysisSslCertificate` | Parsed leaf cert: `subject`, `issuer`, `valid_from`, `valid_to`, `serial_number`, `fingerprint`. `valid_from` and `valid_to` are `datetime` or `None`. |
| `UrlAnalysisThreatAnalysis` | `{blacklist, url_results}`. `blacklist` is `True` when any checked URL is on at least two blacklist feeds, or `None` when the server omits it. The `url_results` node with `parent_id=None` holds the verdicts, the blacklist flag and the details of the submitted URL. |
| `UrlAnalysisUrlResult` | `{id, parent_id, hop, via, redirect_status, url, overview, blacklist, threat_details, navigation_context}`. One node of the tree of checked URLs. The node with `parent_id=None` is the submitted URL. `via` is `UrlResultVia` (`submitted`, `http_redirect`, `browser_redirect`, `browser_navigation`, `unknown`, or a new value). |
| `UrlAnalysisNavigationContext` | `{url, dns_records, whois_creation_date, ssl_certificate}`. Lookups of one checked URL. |
| `UrlAnalysisNavigationSslCertificate` | `{subject, issuer, valid_from, valid_to, fingerprint}`. `valid_from` and `valid_to` are `datetime` or `None`. |
| `UrlAnalysisThreatOverviewItem` | `{source, source_label, title, description, verdict}`. Per-intel-source verdict. `source` is a snake ID (for example `threatfox_domain`), or `None` when the source is not known; `source_label` is its display name or `None`. |
| `UrlAnalysisThreatDetailItem` | `{source, source_label, details}`. Per-intel-source raw detail payload. `source` is a snake ID, or `None` when the source is not known; `source_label` is its display name or `None`. |
| `UrlAnalysisPrivacyFactor` | `{factor, label, delta, detail}`. One contributor to the privacy score. |
| `UrlAnalysisImpersonationTarget` | `{brand_name, display_name, canonical_domain, signals, confidence, evidence}`. Brand the page most likely impersonates. `evidence` lists `UrlAnalysisImpersonationEvidence` findings (`source`, `technique`, `matched_token`, `compared_domain`); it is empty when the server sends none. |
| `UrlAnalysisCompleteness` | `{measured_sources, skipped_sources, unavailable_sources, browser_collection, browser_collection_note}`. Which sources produced evidence. `browser_collection_note` is a plain note on the browser evidence, or `None`. |
| `UrlAnalysisIntelDetection` | `{source, source_label, detection_type, level, details}`. `source_label` is the display name of the source, or `None`. `level` is `ThreatLevel` or a new value. One threat-intelligence hit. `source` is a source ID, for example `malware_feed` or `phishing_feed`, or `None` when the source is not known; new IDs can appear. |
| `UrlAnalysisSession` | Interactive browser session state: `state`, `collection_status`, `recording_status`, `queue_position`, `queue_reason`, `vnc_available`, `report_available`, `started_at`, `recording_started_at`, `ready_at`, `expires_at`, `finished_at`, `failure_code`, `extensions_used`, `extensions_max`, `stop_requested_at`, `metafields`, `link`, `expired`, `navigations`, `analyst_actions`. Returned by `get_url_analysis_session()`. `state` is `SessionStateValue` (`running`, `unavailable`, `starting`, `queued`, `finished`, `error`, `capacity`, `stopped`, or a new value). `metafields` is a `MetafieldMap` of the options the session runs with; a `null` from the server reads as `{}`. `metafields["network_config"].source` is `UrlAnalysisNetworkConfigSource` (`submit`, `admin_default`, or a new value). `queue_reason` is `UrlAnalysisSessionQueueReason` (`workspace_queue`, `cluster_capacity`, or a new value): it tells why a `queued` session waits, and it is `None` in every other state. `queue_position` is set only while `queue_reason` is `workspace_queue`. The `*_at` fields are `datetime` or `None`. `stop_requested_at` is the time of a `stop_url_analysis_session()` request. `recording_started_at` is the time of the first frame of the session recording, `None` when no recording started. `navigations` are the `UrlAnalysisNavigation` values (`url`, `committed_at`) of the main frame in commit order, at most 50. `analyst_actions` are the `UrlAnalysisAnalystAction` values (`kind`, `occurred_at`) in arrival order, at most 500; `kind` is `UrlAnalystActionKind` (`pointer`, `keyboard`, `wheel`, or a new value). `committed_at` and `occurred_at` are `datetime` or `None`. |
| `SimilarUrlAnalysis` | `{submission_uuid, host, level, scored_at, matched_dimensions}`. `level` is the current level of the similar report (`ThreatLevel` or a new value). A page of another URL analysis with the same page fingerprints. `matched_dimensions` is a list of `SimilarUrlDimension` (`dom`, `phash`, `favicon`, `title`, `form`, `js`, `kit`, or a new value). `get_similar_url_analyses(uuid, page_size=None)` returns `ListEnvelope[SimilarUrlAnalysis]`; it sends `pageSize` only when set (server default 20, maximum 50). Only the reports that the caller can open are listed and counted. |
| `UrlAnalysisSessionStop` | `{message, expires_at, already_ending}`. Returned by `stop_url_analysis_session()`. `expires_at` is the session deadline after the request (`datetime`). `already_ending` is `True` when the session was already ending, so the call changed nothing. |
| `MetafieldEntry` | `{value, label, source}`. One analysis option of a run. `value` is the stored value (`bool`, `int`, `float`, `str` or `None`; a choice option holds its slug), `label` is its display text or `None`. `source` is `UrlAnalysisNetworkConfigSource` (`submit`, `admin_default`, or a new value), set only on `network_config`. `MetafieldMap` is `dict[str, MetafieldEntry]`, keyed by the create-request option key. |
| `UrlAnalysisIndicators` | `{state, unavailable_reason, snapshot}`. Returned by `get_url_analysis_indicators()`. The `disposition` filter takes one `UrlScoreIndicatorDispositionFilter` value. `state` is `UrlScoreIndicatorsState` (`available`, `pending`, `unavailable`, or a new value). `unavailable_reason` is `UrlScoreExplanationUnavailableReason` (`legacy`, `size_limit`, `scoring_error`, or a new value) or `None`. |
| `UrlScoreExplanation` | `{revision, scored_at, browser_snapshot, threat_score, verdict, indicators, aggregation, verdict_adjustments}`. `revision` (32 hex characters) and `scored_at` select the explanation on the evidence route. `scored_at` is a `datetime`; `scored_at_text` (a property, not a wire key) is the `scoredAt` text exactly as the server sent it. The server compares the text character by character, so pass `scored_at_text` to `get_url_analysis_indicator_evidence()`, which sends a text unchanged and a `datetime` in UTC with milliseconds (`2026-11-12T09:30:00.000Z`). `verdict` is `UrlScoreVerdict` (`unknown`, `informative`, `benign`, `suspicious`, `malicious`, or a new value). |
| `UrlScoreBrowserSnapshot` | `{manifest_hash}`. Browser snapshot that the score used. |
| `UrlScoreIndicator` | `{id, source, family, title, reason, availability, confidence, disposition, level, checked_url, evidence_refs, evidence, evidence_total, artifact_ids}`. `level` is `UrlScoreIndicatorLevel` (the five levels `unknown`, `informative`, `benign`, `suspicious`, `malicious`, or a new value; the server sends `malicious` or `suspicious` when the rule matched and `benign` when it was measured with no match) or `None` when the rule was not measured. `artifact_ids` are the artifact IDs of the downloaded files that the indicator is about. `checked_url` is the URL that the indicator checked, or `None` when the server omits it. `evidence` is a list of 8 or fewer `UrlScoreEvidenceFact`, and `evidence_total` is the fact count before the cut; both are `None` when the server omits them. `availability` is `UrlScoreIndicatorAvailability` (`measured`, `not_measured`, `unavailable`, or a new value). `confidence` is `UrlScoreIndicatorConfidence` (`high`, `heuristic`, or a new value). `disposition` is `UrlScoreIndicatorDisposition` (`contributing`, `informational`, `suppressed`, `no_match`, `not_measured`, `unavailable`, `other_url`, or a new value). `title` and `reason` are display text that can change. |
| `UrlScoreEvidenceRef` | `{kind, id, available, label}`. `kind` is `UrlScoreEvidenceKind` (`network`, `finding`, `intel`, `report`, or a new value). `label` is a short display label, or `None` when the server omits it. |
| `UrlScoreEvidenceFact` | `{kind, label, value, ref}`. One fact that explains an indicator. `kind` is `UrlScoreEvidenceFactKind` (`observed`, `would_confirm`, or a new value). `label` is display text that can change. `ref` is a `UrlScoreEvidenceRef` or `None`. |
| `UrlScoreAggregation` | `{high_score, heuristic_score, reputation_credits, credit_scope, effective_credit, score_before_clamp, score_after_clamp, rounding_adjustment, impersonation_floor_adjustment, band_adjustment, exempt_score}`. `band_adjustment` and `exempt_score` are `None` when the server omits them. `credit_scope` is `UrlScoreCreditScope` (`heuristic`, `all`, or a new value). |
| `UrlScoreReputationCredit` | `{rule_id, eligible, nominal_score, reason}`. |
| `UrlScoreVerdictAdjustment` | `{rule_id, from_, to, reason}`. `from_` maps to the wire field `from`. `from_` and `to` are `UrlScoreVerdict`. `rule_id` is `quorum`, `impersonation`, `allowlist`, `collection_failure`, `captcha_gate`, or a new value. |
| `UrlAnalysisIndicatorEvidence` | `{state, text, truncated}`. Returned by `get_url_analysis_indicator_evidence()`. `state` is `UrlScoreEvidenceState` (`available`, `unavailable`, or a new value). `text` is pretty-printed JSON of 8192 characters or fewer; `truncated` is `True` when the API cut it. Network evidence holds metadata only. |
| `UrlAnalysisBrowserSection` | `{section, manifest_hash, updated_at, data}`. Returned by `get_url_analysis_browser_section()`. `section` is `UrlAnalysisBrowserSectionName` (`overview`, `findings`, `tls`, `network-summary`). `manifest_hash` is the SHA-256 hash of the browser snapshot manifest; `UrlScoreBrowserSnapshot.manifest_hash` has the same value when the score used this snapshot. `updated_at` is a `datetime` or `None`. `data` is free-form; `network-summary` holds only `redirects`, `domainTable` and `ipTable`. The API never returns cookies, full network entries, bodies, or the page script list. |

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
| `AiReport` | HTTP 200 body: `status`, `level`, `confidence`, `agrees_with_engine`, `family`, `family_status`, `report`, `updated_at`, `reason`, `error`, `analysis_finalized`. `report` and the verdict fields are set only when `status` is `completed` or `stale`. `reason` is `finalized`, `regenerate`, or `stale_refresh`. `level` is the AI analyst level; an AI `benign` verdict is `informative`. `error` is set only when `status` is `failed`. `analysis_finalized` is `True` when the analysis score is final; `regenerate_ai_report()` needs a final score. |
| `AiReportError` | `{code}`. Machine-readable failure code, for example `PIPELINE_TIMEOUT`. The API never returns the platform error text. Treat an unknown code as a generic failure. |
| `AiReportRegenerateResult` | HTTP 202 body of `regenerate_ai_report()`: `status` (`AiReportRegenerateStatus`: `queued`, or a new value), `message`. Poll `get_ai_report()` for the new report. |
| `AiReportPending` | HTTP 202 body: `status` (`waiting_for_analysis`, `queued`, `in_progress`), `stage` (`collecting`, `screenshots`, `writing`). `stage` is set only for `in_progress`. Poll again later. |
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
| `AiReportIocReview` / `AiReportIocCandidate` / `AiReportIocReviewSummary` | IoC curation. The curated list is every candidate with `verdict == "valid"`. `ioc_review` is `None` when the report has no IoC review and on URL submissions. `AiReportIocReviewSummary.reviewed_by_model` (an `int` or `None`) is the recorded count of candidates sent to the AI review; it is `None` on reports generated before the platform recorded the count. |
| `AiReportEvidence` | `{source, ref, label}`. Engine evidence for one statement. |

`AiVerdict` (`AiReport.level`, `AiReportSummary.level`) lists `unknown`, `informative`, `benign`, `suspicious` and `malicious`.
Every enum-like field (`AiVerdict`, `AiConfidence`, `AiReportStatus`, `AiReportPendingStatus`,
`AiReportProgressStage`, `AiReportQueueReason`, `AiReportErrorCode`, `AiFamilyStatus`,
`AiReportListStatus`, `AiReportRegenerateStatus`,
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
| `Verdict` | `{score, level, summary, narrative, story}`. `score` is from 0 to 100. Every field is `None` for a stored verdict that does not belong to the committed analysis attempt. `summary`, `narrative` and `story` are `None` when the run was not measured. | `GET /submissions/:uuid/verdict` |
| `VerdictNarrative` | `{sequence, decisive, not_observed, would_raise, would_lower, coverage_note}`. | nested in `Verdict.narrative` |
| `VerdictSequenceEntry` | `{seq, t_offset_seconds, process, text}`. An observed action that led to the verdict, in order. `process` is `ProcessRef` or `None`; `process.name` is the image name that the framework records, and `pid_gen`, `image` and `cwd` are always `None`. | nested in `VerdictNarrative.sequence` |
| `VerdictDecisive` | `{indicator_id, text}`. An indicator row that decided the level. `indicator_id` is the `Indicator.id` of the row, or `None` when no single row stands for it. | nested in `VerdictNarrative.decisive` |
| `VerdictStory` | `{summary, truncated, steps, headline}`. `truncated` is `True` when the framework shortened the story. `headline` is `None` on stories from before the typed segments. | nested in `Verdict.story` |
| `VerdictStoryHeadline` | `{text, parts, detail}`. | nested in `VerdictStory.headline` |
| `VerdictStoryStep` | `{t_offset_seconds, process, category, text, count, evidence_seqs, key, parts, command, reason, caveat}`. `key`, `parts`, `command`, `reason` and `caveat` are `None` when the framework did not write them. `command` is the full command line. `process` is a `ProcessRef`: `name` is the image name that the framework records, and `pid_gen`, `image` and `cwd` are always `None`. | nested in `VerdictStory.steps` |
| `VerdictStoryPart` | `{type, value}`. | nested in `VerdictStoryStep` |
| `RunNotes` | `{java_output, analysis_cut_short, network_notes, submission_hints, run_notes, dump_collector_enabled, human_simulation}`. `human_simulation` is `HumanSimulation` (`on`, `identity`, `extension_seconds`, `login_detection`, `pointer_moves`, `actions`) or `None`; `identity` is `HumanSimulationIdentity` (`name`, `email`, `password`, `culture`) or `None`; `actions` are `HumanSimulationAction` values (`code`, `text`, `at_seconds`). `login_detection` is `https+local` or `local`. The API returns the identity that the run typed, including the password. For a report without run notes, `java_output`, `analysis_cut_short` and `human_simulation` are `None` and the lists are empty. `network_notes` holds `RunNote` rows; the codes are `outgoing_mail_refused` and `internet_connection_failed`, and `network_note` for a sentence with no known start. | `GET /submissions/:uuid/run` |
| `RunJavaOutput` | `{summary, error, cause, text, size_bytes, truncated}`. `text` is the full stored Java console text. The sandbox worker stores only the start of a long output; `truncated` tells if it did. `size_bytes` is the number of bytes the program wrote. The API does not mask secrets in the text. | nested in `RunNotes.java_output` |
| `RunAnalysisCutShort` | `{basis, ended_at_seconds, requested_window_seconds, text, transfer}`. Set only when the framework is certain that the analysis did not see the sample finish. `transfer` (`RunUnfinishedTransfer`: `url`, `received_bytes`, `declared_bytes`) is set only for the `unfinished_download` basis. | nested in `RunNotes.analysis_cut_short` |
| `RunNote` | `{code, text, at_seconds, until_seconds}`. `at_seconds` and `until_seconds` are the seconds into the run when the note starts and ends, or `None`. `code` is a stable snake_case code, or `None` when the server leaves it out; new codes can appear. Show `text`, never the code. | nested in `RunNotes.submission_hints` and `RunNotes.run_notes` |

- `Verdict.level` is a `ThreatLevel` or a new value. `unknown` is a run that rated nothing,
  for example a program that crashed at start. It can differ from `Submission.level`.
- `VerdictStoryStep.category` is `VerdictStoryCategory` (`execution`, `persistence`,
  `network`, `credential`, `evasion`, `injection`, `file`, `registry`, `discovery`, `other`,
  or a new value). `VerdictStoryPart.type` is `VerdictStoryPartType` (`text`, `process`,
  `path`, `api`, `constant`, or a new value).
- `RunAnalysisCutShort.basis` is `RunCutShortBasis` (`monitor_stopped`,
  `unfinished_download`, `manual_stop`, or a new value). Show `text`, not this code.

---

## Account

User, workspace, plan, and quota types. Returned by `get_user_info()`.

| Type | Purpose |
|------|---------|
| `UserInfo` | Top-level response: `user_info`, `plan`, `modules`. Has convenience accessors `email`, `full_name`, `workspace`, `workspace_name`, `workspace_alias`, `plan_permissions`, `ai_report_resets_at`. |
| `UserInfoDetails` | Nested user details: `email`, `full_name`, `workspace`, `limits_count`. |
| `WorkspaceBasicInfo` | `{name, alias, private, type}`. `type` is `Literal["personal", "organization"]`. |
| `LimitsCount` | Current usage: `api_request_count` (deprecated, sunset 2027-06-30: it mirrors the `create` group; use `get_quota()`), `daily_submission_count`, `concurrent_submission_count`, `ai_report_count`, `ai_report_resets_at`. `ai_report_count` counts the AI report quota units used since 00:00 UTC; a report in progress counts as used. `ai_report_resets_at` is the next 00:00 UTC. |
| `PlanInfo` | `{plan_name, starts_at, ends_at, subs_time, file_limits, submission_limits, permissions}`. `starts_at` and `ends_at` are `datetime` or `None`. |
| `PlanPermissions` | `{download_sample, html_report, stix_report, pdf_report, download_report, ai_report, url_download}`. A `False` value means that the matching routes return 403. `url_download` (default `False`) allows `create_url_download_submission()` and `download_url()`. |
| `FileLimits` | `{extensions, file_size_bytes}`. `file_size_bytes` is the largest file size that the plan accepts, in bytes; 0 when the plan sets no limit. |
| `SubmissionLimits` | `{api_limit, daily_limit, concurrent_limit, ai_report_limit}`. `ai_report_limit` is `0` when the plan has no AI report. `api_limit` is deprecated (sunset 2027-06-30): it mirrors the monthly limit of the `create` group. Use `get_quota()`. |
| `ModuleInfo` | One enabled module: `{module_name, starts_at, ends_at}`. `module_name` is `csi`, `cdr`, `unknown` (the module record is missing), or a new value. |

Call `get_quota()` to decide whether to back off before you hit a limit. `api_request_count` and
`api_limit` are deprecated. They mirror the `create` group only. Sunset: 2027-06-30.

### Quota

Returned by `get_quota()` (`GET /quota`).

| Type | Purpose |
|------|---------|
| `Quota` | `{period, resets_at, groups}`. `period` is the UTC month, for example `2026-12`. `resets_at` is the start of the next UTC month. `Quota.group(name)` returns one `QuotaGroup` or `None`. |
| `QuotaGroup` | `{group, monthly, per_minute}`. `group` is `create`, `status`, `read`, `list_search`, `download`, `free`, or a new value (`QuotaGroupName`). `monthly` is `None` for the `free` group (the server sends `null`; an absent key parses the same way). |
| `QuotaMonthly` | `{limit, used, remaining}`. `limit` and `remaining` are `-1` when the group is unlimited. A `limit` of `0` means that the plan does not include the group. |
| `QuotaPerMinute` | `{limit}`. The per-minute limit of one token. `-1` or `0` means no per-minute limit. |

Every AI report quota field and `PlanInfo.permissions` is `None` when the server does not send it.

---

## Errors

Typed error surface. Import from the top-level `threatzone` module or from
`threatzone.types.errors` for the `ApiError` envelope class.

| Class | Kind | Key Fields |
|-------|------|------------|
| `ThreatZoneError` | Base class for every SDK error. | `message`, `idempotency_key` (the `Idempotency-Key` that a failed create request sent, else `None`) |
| `APIError` | Base class for HTTP errors. | `status_code`, `code`, `response`, `body` |
| `AuthenticationError` (401) | Invalid/missing API key. | inherits from `APIError` |
| `PaymentRequiredError` (402) | `WORKSPACE_INACTIVE`: the workspace is not active. Renew the plan or contact the workspace owner. | `code` |
| `PlanFeatureNotAllowedError` (403) | `PLAN_FEATURE_NOT_ALLOWED`: the plan does not include a route permission or a requested option. Subclass of `PermissionDeniedError`. | `code`, `feature` (`details.feature`), `field` (`details.field`, the request field that asked for the feature, or `None`) |
| `PermissionDeniedError` (403) | No access to the module or the submission (`FORBIDDEN`), a plan without API access (`PLAN_API_ACCESS_DENIED`, a retry does not help), or an unlicensed self-hosted deployment (`LICENSE_INVALID`). A missing plan permission raises `PlanFeatureNotAllowedError`. | `code` |
| `NotFoundError` (404) | `NOT_FOUND` for a missing submission and for a private submission of another workspace. Route codes such as `ARTIFACT_NOT_FOUND`, `MEDIA_NOT_FOUND` and `SESSION_NOT_FOUND`. | `code`, `field` (`details.field`), `missing` (`details.missing`, a list; empty when absent) |
| `BadRequestError` (400) | Validation failure (`INVALID_QUERY_PARAM`, also for a malformed UUID or ID; `INVALID_REQUEST_BODY` for a body value or an upload form part: `metafields`, `configurations` or `file`). | `code`, `field` (`details.field`, the first field that failed), `allowed` (`details.allowed`, the accepted values) |
| `ArtifactNotAnalyzableError` (400) | `ARTIFACT_NOT_ANALYZABLE`: `analyze_artifact()` named an artifact type that the sandbox does not run, for example a page source. Subclass of `BadRequestError`. | `code`, `artifact_id`, `artifact_type` |
| `UrlFetchError` (400, 422, 502, 504) | The server cannot fetch the URL of a URL download: `URL_TARGET_NOT_ALLOWED` (400), `URL_HOST_UNRESOLVABLE`, `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE` (422), `URL_FETCH_FAILED` (502), `URL_FETCH_TIMEOUT` (504). Subclass of `APIError` only. | `code`, `details` |
| `ConflictError` (409) | A `409` that is not `*_REPORT_UNAVAILABLE` or `IDEMPOTENCY_IN_PROGRESS`: `CONFLICT` (the tag is already on the submission, or the PDF report waits for the final score), `RESTART_IN_PROGRESS`, `SESSION_NOT_RUNNING`, `SESSION_EXTENSION_LIMIT_REACHED`, `AI_REPORT_IN_PROGRESS`, `AI_REPORT_NOT_FINALIZED`, `RETENTION_CONFLICT`, `RETENTION_HANDLER_BLOCKED`, a `409` without a code, or a new code. | `code` |
| `RetentionHeldError` (409) | `RETENTION_HELD`: the submission is under legal hold, so `delete_submission()` did not delete it. Subclass of `ConflictError`. | `code` |
| `RetentionExpiredError` (410) | `RETENTION_EXPIRED`: the requested data expired under the retention policy. The SDK never retries it. Subclass of `APIError` only. | `code`, `category`, `expired_at`, `reason` (each `None` when the server does not send it) |
| `TagLimitReachedError` (409) | `TAG_LIMIT_REACHED`: `add_submission_tag()` would add a fourth user tag. A submission holds at most 3 user tags. Subclass of `ConflictError`, not a `ReportUnavailableError`. | `code` |
| `UnprocessableEntityError` (422) | The server cannot process a valid request, for example `UNSUPPORTED_FILE_TYPE`. | `code` |
| `IdempotencyKeyReusedError` (422) | `IDEMPOTENCY_KEY_REUSED`: an `idempotency_key` sent again with a different request (another file, URL or option). Use a new key for a new submission. Subclass of `UnprocessableEntityError`. | `code`, `idempotency_key` |
| `FileTooLargeError` (413) | `FILE_TOO_LARGE`: the fetched file is larger than the plan file size limit. | `code`, `max_bytes` |
| `RateLimitError` (429) | `RATE_LIMIT_EXCEEDED` (heavy-route limit), `SUBMISSION_LIMIT_EXCEEDED` (daily or concurrent submission limit) or `AI_REPORT_QUOTA_EXCEEDED`. | `code`, `retry_after` (from the `Retry-After` header, else `details.retryAfterSeconds`), `limit` (`details.limit`) |
| `QuotaExceededError` (429) | `QUOTA_EXCEEDED`: the monthly limit of a request group is used up. The SDK never retries it. Subclass of `RateLimitError`. | `code`, `group`, `limit_value`, `resets_at`, `retry_after` |
| `MinuteRateLimitError` (429) | `RATE_LIMITED`: one token sent too many requests of a group in one UTC minute. Subclass of `RateLimitError`. | `code`, `group`, `limit_value`, `retry_after` |
| `QuotaGroupNotInPlanError` (403) | `QUOTA_GROUP_NOT_IN_PLAN`: the monthly limit of the group is `0` on the plan. Subclass of `PermissionDeniedError`. | `code`, `group` |
| `ReportUnavailableError` (409) | `*_REPORT_UNAVAILABLE`: required report not yet available. | `code`, `submission_uuid`, `required_report`, `current_status`, `available_reports` |
| `BehaviourIndexingError` | Base class of `BehaviourIndexBuildingError`. The SDK does not raise it. Subclass of `ReportUnavailableError`. | `code`, `retry_after` |
| `BehaviourIndexBuildingError` (503) | `BEHAVIOUR_INDEX_BUILDING`: the server builds the behaviour index and the direct read cannot answer. Subclass of `BehaviourIndexingError` and `ServiceUnavailableError`. | `code`, `retry_after` |
| `BehaviourTooLargeError` (413) | `BEHAVIOUR_TOO_LARGE`: the behaviour file or the index scan is above the read limit. Use `download_behaviour()`. | `code`, `size_bytes`, `max_bytes`, `download_route` |
| `BehaviourUnreadableError` (502) | `BEHAVIOUR_UNREADABLE`: the stored behaviour file is not a valid JSON array. Subclass of `InternalServerError`. | `code` |
| `YaraRulePendingError` (202) | YARA rule generation still in progress. | `retry_after` |
| `PdfReportPendingError` (202) | The PDF report is not ready: `download_pdf_report(wait=False)` got 202, or `download_pdf_report(wait=True)` reached its timeout. | `retry_after` |
| `ServiceUnavailableError` (503) | Any other `503`. Subclass of `InternalServerError`. | `code`, `retry_after`, `limit` |
| `RetentionUnresolvedError` (503) | `RETENTION_UNRESOLVED`: the server cannot tell now if the data is available. Subclass of `ServiceUnavailableError`. | `code`, `retry_after`, `category` |
| `StoragePressureError` (503) | `STORAGE_PRESSURE`: the storage is almost full. The routes that start an analysis can raise it, and the server did not start the analysis. On-premise, the ten routes that start an analysis send it while an administrator turned on the intake pause and a disk is at the critical level. Subclass of `ServiceUnavailableError`. | `code`, `retry_after` |
| `StorageUnavailableError` (503) | `STORAGE_UNAVAILABLE`: the storage of the platform is temporarily unavailable, because the sample store is busy or stored report data cannot be read. A create route that raises it made no submission. Subclass of `ServiceUnavailableError`. | `code`, `retry_after` |
| `QuotaUnavailableError` (503) | `QUOTA_UNAVAILABLE`: the server cannot check the submission quota, so it did not create the submission. Subclass of `ServiceUnavailableError`. | `code`, `retry_after` |
| `InternalServerError` (5xx) | Server-side failure. | inherits from `APIError` |
| `TimeoutError` | HTTP request timed out. | `message` |
| `ConnectionError` | Network-level failure. | `message` |
| `AnalysisTimeoutError` | `wait_for_completion()` passed its deadline. The message has the last `lifecycle`. | `uuid`, `elapsed` |
| `ApiError` (model) | Pydantic model of the canonical error envelope: `status_code`, `error`, `message`, `code`, `details`. | &mdash; |
| `ErrorLimit` (literal) | The limit named in `details.limit` of a `429` or `503`: `monthly_api`, `heavy_route`, `daily_submissions`, `concurrent_submissions`, `url_download_concurrency`, or any other string. | &mdash; |
| `ApiErrorCode` (literal) | The known error codes of the API, or any other string. A code that a newer server adds does not fail the parse. | &mdash; |

**ApiErrorCode values:**

`INVALID_QUERY_PARAM`, `UNAUTHORIZED`, `LICENSE_INVALID`, `PLAN_API_ACCESS_DENIED`,
`WORKSPACE_INACTIVE`, `FORBIDDEN`, `NOT_FOUND`, `METHOD_NOT_ALLOWED`, `CONFLICT`,
`IDEMPOTENCY_IN_PROGRESS`, `ARTIFACT_NOT_FOUND`, `NETWORK_ROW_NOT_FOUND`,
`MEDIA_NOT_FOUND`, `SAMPLE_NOT_AVAILABLE`, `DYNAMIC_REPORT_UNAVAILABLE`,
`STATIC_REPORT_UNAVAILABLE`, `CDR_REPORT_UNAVAILABLE`, `URL_ANALYSIS_REPORT_UNAVAILABLE`,
`URL_SCORE_EVIDENCE_NOT_FOUND`, `URL_BROWSER_SECTION_NOT_FOUND`,
`URL_BROWSER_SECTION_UNAVAILABLE`, `RATE_LIMIT_EXCEEDED`, `SUBMISSION_LIMIT_EXCEEDED`,
`QUOTA_UNAVAILABLE`, `INTERNAL_ERROR`, `STORAGE_UNAVAILABLE`, `BEHAVIOUR_TOO_LARGE`,
`BEHAVIOUR_UNREADABLE`, `BEHAVIOUR_INDEX_BUILDING`, `SESSION_SERVICE_UNAVAILABLE`,
`SESSION_NOT_FOUND`, `SESSION_NOT_RUNNING`, `AI_REPORT_NOT_FOUND`, `AI_REPORTS_DISABLED`,
`AI_REPORT_NOT_FINALIZED`, `AI_REPORT_IN_PROGRESS`, `AI_REPORT_QUOTA_EXCEEDED`,
`AI_REPORT_QUEUE_UNAVAILABLE`, `ARCHIVE_PASSWORD_INCORRECT`, `ARCHIVE_EXTRACTION_FAILED`,
`ARTIFACT_NOT_ANALYZABLE`, `URL_TARGET_NOT_ALLOWED`, `URL_HOST_UNRESOLVABLE`,
`URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE`, `FILE_TOO_LARGE`,
`URL_FETCH_TIMEOUT`, `URL_FETCH_FAILED`, `URL_EGRESS_UNAVAILABLE`,
`URL_DOWNLOAD_CONCURRENCY_LIMIT_EXCEEDED`, `INVALID_REQUEST_BODY`, `INVALID_METAFIELD`,
`UNKNOWN_METAFIELD`, `INVALID_ENVIRONMENT`, `ENTRYPOINT_NOT_FOUND`,
`UNSUPPORTED_FILE_TYPE`, `PLAN_FEATURE_NOT_ALLOWED`, `RESTART_IN_PROGRESS`,
`DISPATCH_FAILED`, `PAYLOAD_TOO_LARGE`, `BAD_GATEWAY`, `GATEWAY_TIMEOUT`,
`IDEMPOTENCY_KEY_REUSED`, `TAG_LIMIT_REACHED`, `SESSION_EXTENSION_LIMIT_REACHED`,
`UNPROCESSABLE_ENTITY`, `SERVICE_UNAVAILABLE`, `RETENTION_CONFLICT`, `RETENTION_EXPIRED`,
`RETENTION_UNRESOLVED`, `RETENTION_NOT_PRODUCED`, `RETENTION_HANDLER_BLOCKED`, `RETENTION_HELD`,
`STORAGE_PRESSURE`.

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
| `CursorEnvelopeFields` | `{total, page, page_size, next}` of a list that follows a cursor. `total` is always `None`; `page` counts the pages along the chain of `next` links. Base of `NetworkHostFlows` and `SyscallSearchResult`. |
| `ListEnvelope[T]` | `ListEnvelopeFields` plus `items: List[T]`. Returned by `search_by_sha256()` (`ListEnvelope[SubmissionListItem]`) and the six network list methods. |
| `Hashes` | `{md5, sha1, sha256}`. Each hash is `str` or `None` (a list row sends `null` for a hash that the server does not have). Used by `Submission.hashes` and `SubmissionListItem.hashes`. |
| `FileInfo` | File metadata on a submission: `name`, `size_bytes`, `mime_type` (each `None` when the submission does not record it), `is_mimetype_checked`, `declared_extension`, `real_extension`, `is_mimetype_mismatched`, `entrypoint`, `source`, `history` (`FileHistory`, detail only). `declared_extension` is the lowercased extension of the original filename; `real_extension` is the extension detected from the content; `is_mimetype_mismatched` is `True` when they disagree (display only). The three fields are `None` when the server omits them. |
| `FileSource` | `{type: Literal["upload", "url"], url}`. How the file arrived at the platform. |
| `FileEntrypoint` | `{filename, file_limit_reached, total_files, analyzed_files}`. Entrypoint inside an archive submission. `file_limit_reached` is `True` when the archive held more files than the archive file limit (1,000 files by default), so only `analyzed_files` of its `total_files` files were analyzed; `False` within the limit; `None` when the server does not report it. `total_files` and `analyzed_files` are `None` unless `file_limit_reached` is `True`. |
| `FileHistory` | `{filenames, last_received_at}`. `FileInfo.history` on `get_submission()`: every file name of the same sample (same SHA256) on the platform, newest first, without duplicates. The list includes names from other workspaces, the same as the web UI. `last_received_at` is a `datetime`. `None` when the sample has one file name. |
| `Tag` | `{type, value, origins, author}`. `type` is `TagType`: the source and tone of the tag, not a level (`user` for a tag of a workspace member, a level name or `general` for an engine tag, or a new value). `origins` is a list of `TagOrigin` (`dynamic`, `network`, `static`, `yara`, `config_extractor`, `signature`, `email`, `url`, `import`, or a new value): the engines that wrote a system tag. The list is empty for user tags. `author` is `TagAuthor` (`system`, `user`, or a new value); `None` when the server omits it. |
| `ReportStatus` | Per-report state &mdash; see Submissions section. |
| `Message` | `{message}`. One-line acknowledgement returned by an action endpoint. |
| `ReportOperatingSystem` | `{name, platform}`. `platform` is `OperatingSystemPlatform` (`windows`/`linux`/`android`/`macos`) or another string. The API can send `""` when it does not know the platform. |
| `ThreatLevel` | Literal union in priority order: `unknown` / `informative` / `benign` / `suspicious` / `malicious`. |
| `LEVEL_PRIORITY` | Mapping from level to sort position (`unknown` 0 to `malicious` 4). |
| `ReportType` | Literal union: `dynamic` / `static` / `cdr` / `url_analysis`. |
| `ReportStatusValue` | Literal union: `error` / `not_started` / `accepted` / `in_progress` / `clean_up` / `completed`. |
| `ReportTypeFilter` / `ReportStatusFilter` / `AiReportStatusFilter` / `SubmissionScopeFilter` | Closed request types of the `report_type`, `report_status`, `ai_report_status` and `scope` filters of `list_submissions()`. `SubmissionScopeFilter` is `workspace`, `public` or `all`. `AiReportStatusFilter` is `in_progress`, `completed`, `failed` or `stale`; the response type `AiReportStatus` also has `skipped_quota`. |
| `OperatingSystemPlatform` | Literal union: `windows` / `linux` / `android` / `macos`. |

---

## Config & Downloads

| Type | Purpose | Endpoint |
|------|---------|----------|
| `Metafields` | Metafields grouped by scan type: `sandbox`, `static`, `cdr`, `url_analysis`, `open_in_browser`. The keys are the scan-type IDs, as in `get_metafields(scan_type)`. | `GET /config/metafields` |
| `MetafieldScanType` | Literal union for `get_metafields(scan_type)`: `sandbox` / `static` / `cdr` / `url_analysis` / `open_in_browser`. | `GET /config/metafields/{scan_type}` |
| `MetafieldOption` | Single metafield: `key`, `label`, `description`, `short_description`, `long_description`, `type`, `default`, optional `options`, optional `defaults` (the default value for each environment key). `default` and each option `value` are `bool`, `int`, `float` or `str`. `description` holds `long_description` when there is one, otherwise `short_description`. | same |
| `ApiVersion` | `{version, api_version}`: the build of the service and the SemVer version of the API contract. | `GET /version` |
| `EnvironmentOption` | `{key, name, platform, default, formats, architecture, default_for}`. One available OS environment. `formats` and `default_for` are lists of `EnvironmentFormat` (`dynamic`, `open_in_browser`, or a new value). `architecture` is `EnvironmentArchitecture` (`x64`, `arm64`, `x86`, or a new value) or `None`. | `GET /config/environments` |
| `DevicePresetOption` | `{value, name, category, base_key, default, accessible}`. One selectable browser device preset. Pass `value` as the `device_preset` metafield. `accessible` is `True` when the plan of the caller can select the preset; a create request with a preset that is not accessible gets 403. | `GET /config/device-presets` |
| `MediaFile` | `{id, name, size_bytes, kind, download_link, url, ordinal}`. `id` is the file ID for `get_media_file()`; for URL media it is a hash, not the file name. `name` is the file name. `url` is the page URL of a `page`, `interaction` or `linked_visit` capture of a URL analysis and `ordinal` is its order among the captures of its kind; both are `None` for other files. `kind` is `MediaKind` (`video`, `screenshot`, `interaction`, `page`, `linked_visit`, or a new value) or `None`. `download_link` is the path of the media file route with the `source` it was listed from. | `GET /submissions/:uuid/media` |
| `PdfReportStatus` | `{status, message, retry_after_seconds}`. `status` is `PdfReportStatusValue` (`analysis_in_progress`, `queued`, `generating`, `ready`, `failed`, or a new value). | `GET /submissions/:uuid/download/pdf-report/status` |
| `UrlDownloadFile` | Returned by `download_url()` (`AsyncUrlDownloadFile` on the async client). A `DownloadResponse` of the AES-256 ZIP (password `infected`) plus the facts of the fetched file from the response headers: `file_name` (percent-decoded `X-File-Name`), `detected_type`, `mime_type`, `size_bytes` (the file, not the ZIP), `sha256`, `final_url`, `tls_error`. The names are the same as on `UrlDownloadSubmission`. `filename` is `<file_name>.zip`. | `POST /submissions/url-download` (`mode: "return"`) |
| `IocExportFormat` | Literal union for `download_iocs(uuid, format=...)`: `csv`, `text`, `stix` (STIX 2.1 bundle), `misp` (MISP event JSON). `stix` and `misp` need the `stixReport` plan permission. | `GET /submissions/:uuid/download/iocs` |
| `ArchivePart` | Literal union for `download_archive(uuid, parts=...)`: `raw-report` (the report JSON file), `raw-eve` (`eve.json`), `raw-network` (`network_data.json`). The SDK sends `parts` comma-separated. | `GET /submissions/:uuid/download/archive` |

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
`download_archive(uuid, parts=...)` streams a ZIP archive with the raw files of the dynamic
analysis that `parts` names. An empty `parts` raises `ValueError`.
`download_https_pcap()` streams the HTTPS inspection capture (`{uuid}_https.pcap`) with
the decrypted HTTPS traffic of the relayed connections. It needs the `downloadReport` plan
permission. Read `NetworkSummary.https_pcap_available` first.

# Changelog

All notable changes to the Threat.Zone Python SDK are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.6.0] - Unreleased

SDK 1.6.0 models the retention responses of Threat.Zone 3.11.0. It also reads Threat.Zone 3.10.0 and later.

### Added

- `RetentionExpiredError` (410, `RETENTION_EXPIRED`) for data that expired under the retention policy. It has `category`, `expired_at` and `reason`. The SDK never retries it. Before, a `410` raised the base class `APIError`; code that catches `APIError` still works.
- `RetentionUnresolvedError` (503, `RETENTION_UNRESOLVED`), `StoragePressureError` (503, `STORAGE_PRESSURE`) and `StorageUnavailableError` (503, `STORAGE_UNAVAILABLE`). They are subclasses of `ServiceUnavailableError` and have `retry_after`. On-premise, the ten routes that start an analysis send `STORAGE_PRESSURE` while an administrator turned on the intake pause and a disk is at the critical level.
- `RetentionHeldError` (409, `RETENTION_HELD`), a subclass of `ConflictError`. `delete_submission()` raises it for a submission under legal hold.
- `Submission.availability`, a list of `RetentionAvailability`, one for each data category. It is `None` when the server cannot read the retention state, and on older servers. Types: `RetentionAvailability`, `RetentionCategory`, `RetentionState`, `RetentionExpiryReason`. An unknown category, state or reason does not fail the parse.
- `NetworkSummary.expired_categories` and `OverviewSummary.network.expired_categories`, the network data that the retention policy removed. A count of 0 for a category in this list is not a result. It is `None` on older servers.
- The codes `RETENTION_CONFLICT`, `RETENTION_EXPIRED`, `RETENTION_UNRESOLVED`, `RETENTION_NOT_PRODUCED`, `RETENTION_HANDLER_BLOCKED`, `RETENTION_HELD` and `STORAGE_PRESSURE` in `ApiErrorCode`.
- The in-process fake API sends `availability` in the submission detail (default `[]`). `FakeThreatZoneAPI.set_availability()` sets the value.

## [1.5.2] - 2026-12-22

SDK 1.5.2 adds the API quota groups of the Public API. Each kind of request has its own monthly limit and its own per-minute limit. See the API guide "Quotas and rate limits".

### Added

- `get_quota()` on `ThreatZone` and `AsyncThreatZone` (`GET /quota`). It returns `Quota`: the UTC month, the reset time, and one `QuotaGroup` for each request group with `monthly` (`limit`, `used`, `remaining`) and `per_minute`. Types: `Quota`, `QuotaGroup`, `QuotaGroupName`, `QuotaMonthly`, `QuotaPerMinute`.
- `QuotaExceededError` (429, `QUOTA_EXCEEDED`), `MinuteRateLimitError` (429, `RATE_LIMITED`) and `QuotaGroupNotInPlanError` (403, `QUOTA_GROUP_NOT_IN_PLAN`). The two 429 classes are subclasses of `RateLimitError` and carry `group`, `limit_value` and `retry_after`. `QuotaExceededError` also has `resets_at`.
- The three codes are in `ApiErrorCode`.

### Changed

- The SDK never retries `QUOTA_EXCEEDED`. The wait is up to the end of the month. It still retries an idempotent request after `RATE_LIMITED` when `Retry-After` is 60 seconds or less.
- A month limit refusal has the code `QUOTA_EXCEEDED` where it had `RATE_LIMIT_EXCEEDED`. Code that checks `error.code == "RATE_LIMIT_EXCEEDED"` for the month limit must also check `QUOTA_EXCEEDED`. Catching `RateLimitError` still works. `RATE_LIMIT_EXCEEDED` of the heavy-route limit does not change.
- The in-process fake API answers `GET /quota`.

### Deprecated

- `LimitsCount.api_request_count` and `SubmissionLimits.api_limit`. They mirror the `create` group. Use `get_quota()`. Sunset: 2027-06-30 (D-153).

## [1.5.1] - 2026-12-18

SDK 1.5.1 models the Public API of Threat.Zone 3.10.3. It also reads Threat.Zone 3.10.0 to 3.10.2.

### Breaking

- `ExtractedConfig.c2s` is a list of strings: each entry is a URL or `host:port`, as the extractor stored it. Threat.Zone 3.10.3 sends strings there, the type that the API had before 3.10.0. The parsed entries (`raw`, `host`, `port`, `url`) are in the new field `ExtractedConfig.c2_details`, in the same order. Replace `config.c2s[i].host` with `config.c2_details[i].host`, and `config.c2s[i].raw` with `config.c2s[i]`.

### Added

- `ExtractedConfig.c2_details`, a list of `ConfigC2`. Against Threat.Zone 3.10.0 to 3.10.2, the SDK fills `c2s` and `c2_details` from the objects that those releases send in `c2s`.

## [1.5.0] - 2026-12-11

SDK 1.5.0 models the Public API of Threat.Zone 3.10.0. It does not parse older API releases, and SDK 1.4.0 does not parse this API release. Upgrade the SDK and the server on the same day.

### Breaking

- The AI report field `verdict` is now `level` on `AiReport` and `AiReportSummary`. `AiVerdict` drops `inconclusive` and adds `unknown` and `informative`. An AI `benign` verdict is `informative`.
- `Tag.origin` is now `Tag.origins`, a list. A tag that no engine set has an empty list.
- `search_by_sha256()` returns `ListEnvelope[SubmissionListItem]`. It shares one row type with `list_submissions()`. The row has no `file`, `score_breakdown` or `mitre_techniques`.
- `wait_for_completion()` waits until the result is final: `finalized` is `True`, or `lifecycle` is `done` or `failed`. It returns later than in 1.4.0, which returned when every report was `completed` or `error`. A `failed` submission is returned, not raised.
- `wait_for_completion(timeout=None)` is the new default. The deadline is the requested analysis time of the dynamic report plus 600 seconds (`WAIT_PADDING_SECONDS`), or 600 seconds when the submission has no dynamic report or no requested time. The `AnalysisTimeoutError` message has the last `lifecycle`.
- `Submission.is_complete()` returns `True` when `finalized` is `True`, or `lifecycle` is `done` or `failed`. The report statuses do not count, so a submission with no reports is not complete.
- `Submission.finalized` is a `bool` (default `False`), not `bool | None`.
- `IoC.first_seen` is now `IoC.first_seen_seconds` (wire name `firstSeenSeconds`): seconds from the start of the run.
- The `get_iocs()` and `iter_iocs()` keyword `type` is now `types` (`Sequence[IoCTypeFilter]`), sent as a repeated `types` parameter.
- `YaraRule.category` is now `YaraRule.level` (`ThreatLevel | str`). A rule class that the server does not map gives `unknown`.
- The `category` parameter of `get_yara_rules()` and `iter_yara_rules()` is now `level` (`ThreatLevel`), sent as `level`.
- `ExtractedConfig.c2s` is now a list of `ConfigC2` (`raw`, `host`, `port`, `url`), not a list of strings. `raw` is a URL or `host:port`.
- `ExtractedConfig.family` is `str | None`. A configuration without a family is `None`, not `""`.
- `ArtifactType` drops `dropped_file` and `screenshot` and adds `page_source`.
- A kill chain memory dump is now `KillchainDumpFile`, and its `path` is now `file_name` (wire name `fileName`, `str | None`): the name of the stored dump file, not a path in the analysis machine, or `None` when the sandbox did not record a name. `KillchainDroppedFile` is a model of its own and keeps `path`.
- `NetworkExfilRequest.masked_target` is now `target` (wire name `target`): the request target as sent, with the full bot token or webhook secret.
- `NetworkExfilRequest.tier` is now `level` (`ThreatLevel | str`), a lower-case level.
- `NetworkExfilRequest.first_seen` is now `first_seen_at` (wire name `firstSeenAt`).
- `NetworkThreat.severity` follows one map: Suricata priority `1` is `high`, `2` is `medium`, `3` is `low` and `4` is `info`. In 1.4.0, `2` was `low` and `3` was `info`. `ThreatSeverity` adds `medium`.
- `DnsQuery.status` is now `rcode` (`DnsRcode | None`). `DnsRcode` is an open type of the 20 response codes (`NOERROR` ... `TIMEOUT`, `UNKNOWN`).
- Every network `protocol` value is lower case. `NetworkThreat.protocol` (`ThreatProtocol`) is `tcp` or `udp`. `NetworkHostFlow.protocol` (`NetworkHostFlowProtocol`) is `tcp`, `udp`, `dns` or `http`. `NetworkSubmissionOnlyAlertRow.protocol` and `ProcessNetworkItem.protocol` are `NetworkProtocol` (`tcp`, `udp`, `dns`, `http`, `tls` or `other`; `TCPv4` is now `tcp` with `ip_version` 4). `NetworkThreat.app_proto` (`ThreatAppProto`) stays upper case: `HTTP`, `TLS` or `DNS`. `NetworkEndpoint.protocols` and `NetworkHostSummary.protocols` are `list[str]`: the sensor's protocol labels in upper case, for example `DNS`, `TLS` or `QUIC`.
- `ProcessNetworkItem.protocol` is `None` when the sandbox did not record the protocol.
- `NetworkEndpoint` and `NetworkHostFlow` `first_timeshift` and `last_timeshift` are now `first_timeshift_ms` and `last_timeshift_ms` (milliseconds, wire names `firstTimeshiftMs` and `lastTimeshiftMs`). `NetworkHostAlert.first_timeshift` is now `first_timeshift_ms`.
- `DnsQuery.type` is `None` when the sensor did not record the record type. In 1.4.0 the API sent `"-"`.
- `process_id` and `process_image` on the network rows (`DnsQuery`, `HttpRequest`, `Connection`, `NetworkThreat`) and on `NetworkExfilRequest` are now `process` (`ProcessRef`: `pid`, `pid_gen`, `name`, `image`, `cwd`).
- `ArtifactWriter.pid` and `process_name` are now `ArtifactWriter.process` (`ProcessRef`).
- `KillchainDroppedFileGroup.pid`, `pid_gen`, `process_name` and `executable_path`, and `KillchainMemoryDumpGroup.pid`, `process_name` and `executable_path`, are now `process` (`ProcessRef`). `executable_path` is `process.image`.
- `BehaviourEvent.pid`, `pid_gen` and `process_name` are now `BehaviourEvent.process` (`ProcessRef`). `BehaviourProcessCount.process_id` and `process_name` are now `BehaviourProcessCount.process` (`ProcessRef`). The `get_behaviours()` filters do not change.
- `Process.timestamp` and `exit_timestamp`, and `KillchainProcess.timestamp` and `exit_timestamp`, are now `started_at` and `exited_at` (wire names `startedAt` and `exitedAt`): UTC `datetime` values, not unix seconds.
- `KillchainDroppedFile.timestamp` is now `dropped_at` (wire name `droppedAt`) and the memory dump `timestamp` is now `KillchainDumpFile.dumped_at` (wire name `dumpedAt`): UTC `datetime` values, not unix seconds.
- `timeshift` (milliseconds) on `DnsQuery`, `Connection`, `NetworkThreat`, `NetworkHttpPacket` and `NetworkHttpPacketResponse` is now `timeshift_ms` (wire name `timeshiftMs`). `NetworkThreat.timeshift_ms` is `None` when the alert time is unknown. `timeshift_seconds` stays.
- `NetworkHostFlows.flows` is now `NetworkHostFlows.items`. The page is a cursor list envelope (`CursorEnvelopeFields`): `total` is always `None`, and `page` and `page_size` are new.
- `SyscallSearchResult.lines` is now `SyscallSearchResult.items`, and `next_from_line` is removed. The result is a cursor list envelope (`CursorEnvelopeFields`): `total` is always `None`; `next` carries `afterLine`, `page` and `pageSize` and is `None` after the last page. To get the next page, send `scanned_to` as `after_line`.
- `HttpRequest.id` is `str | None`. A connection attempt (`answered` is `False`) has no ID.
- `NetworkThreat.severity` is `ThreatSeverity | None`. It is `None` when the alert has no priority.
- `FakeThreatZoneAPI.register_sample(network_threats=...)` takes the severities `high`, `medium`, `low` and `info` and the lower-case application protocols `http`, `tls` and `dns`.
- `get_url_analysis_indicator_evidence()` keyword `job_id` is now `revision` and is sent as `revision`. When `revision` or `scored_at` is `None`, the SDK reads `UrlScoreExplanation.revision` and `scored_at_text` from `get_url_analysis_indicators()`.
- `UrlScoreAggregation.high_points`, `heuristic_points` and `exempt_points` are now `high_score`, `heuristic_score` and `exempt_score` (wire names `highScore`, `heuristicScore`, `exemptScore`).
- `UrlScoreReputationCredit.nominal_points` is now `nominal_score` (wire name `nominalScore`).
- `UrlAnalysisResponse.risk_level` is now `risk_band` (`UrlAnalysisRiskBand`: `minimal`, `low`, `medium`, `high`), and `privacy_risk_level` is now `privacy_risk_band` (`UrlAnalysisPrivacyRiskBand`: `low`, `medium`, `high`, `critical`). The values are lower case.
- `UrlAnalysisResponse.pages` is now `sitemap_urls` (wire name `sitemapUrls`).
- `UrlAnalysisSslCertificate` and `UrlAnalysisNavigationSslCertificate` `renewed_at` and `expires_at` are now `valid_from` and `valid_to` (`datetime | None`, wire names `validFrom` and `validTo`). In 1.4.0 the report certificate held Unix seconds and the hop certificate held ISO text.
- `UrlAnalysisThreatOverviewItem.source`, `UrlAnalysisThreatDetailItem.source` and `UrlAnalysisIntelDetection.source` hold a snake source ID (for example `threatfox_domain`), not a display name.
- `UrlAnalysisIntelDetection.severity` is now `level` (`ThreatLevel | str`).
- `UrlAnalysisSession.session_config` is now `metafields` (`MetafieldMap`), keyed by the create-request option key (`timeout`, `device_preset`, `network_config`, ...). `deviceProfileId` has no replacement.
- `UrlAnalysisResponse.metafields` is a `MetafieldMap` (`{key: MetafieldEntry}`), not a dict of raw values. It is `{}` when the run has no options.
- `UrlAnalysisSession.state` is `SessionStateValue`.
- `UrlAnalysisNetworkConfigSource` value `admin-default` is now `admin_default`.
- `ReportStatus.metafields` is now a `MetafieldMap`: each option key maps to `{value, label}`. The option values are slugs, for example `heavy`, `linux_light`, `tr` and `desktop`. A report without options gives `{}`.
- `ReportStatus.operating_system` is sent on `dynamic` rows only.
- `RunNotes.is_dump_collector_activated` is now `RunNotes.dump_collector_enabled` (wire name `dumpCollectorEnabled`). `Killchain.dump_collector_active` is now `Killchain.dump_collector_enabled`.
- `requested_analysis_seconds()` reads the `timeout` entry of `ReportStatus.metafields`.
- Every file size is now `size_bytes` (wire name `sizeBytes`, `int | None`): `FileInfo.size`, `SubmissionListItem.size`, `UrlDownloadSubmission.size`, `IoCFile.size`, `Artifact.size`, `MediaFile.size`, `EmlAnalysisAttachment.size`, `RunJavaOutput.size`, `UrlAnalysisDownloadedFile.size`, `StaticScanOneNoteEmbeddedFile.size`, `KillchainDumpFile.file_size`, `KillchainDroppedFile.file_size` and `CdrSanitizedFileInfo.file_size`.
- `StaticScanFileInfo.filesize` (display text) is now `size_bytes` (`int | None`, wire name `sizeBytes`).
- `KillchainDroppedFile.guest_size` is now `guest_size_bytes` (wire name `guestSizeBytes`).
- `ReportStatus.duration` and `SubmissionOverview.duration` are now `duration_seconds` (wire name `durationSeconds`).
- `StaticScanResponse.analysis_time` (display text) is now `analysis_time_seconds` (`float | None`, wire name `analysisTimeSeconds`).
- `CdrResponse.elapsed_time` (display text) is now `elapsed_seconds` (`float | None`, wire name `elapsedSeconds`).
- These times are now `datetime | None` (ISO 8601 UTC on the wire), not Unix milliseconds or text: `FileHistory.last_received_at`, `DynamicSession.expires_at`, `UrlAnalysisSession` `started_at`, `recording_started_at`, `ready_at`, `expires_at`, `finished_at` and `stop_requested_at`, `UrlAnalysisSessionStop.expires_at`, `UrlAnalysisBrowserSection.updated_at`, `UrlScoreExplanation.scored_at` and `NetworkConfigListItem` `created_at` and `updated_at`.
- `get_url_analysis_indicator_evidence()` keyword `scored_at` is a `datetime` or a text. The server compares the text character by character, so pass `UrlScoreExplanation.scored_at_text`: the SDK sends a text unchanged. A `datetime` is sent in UTC with milliseconds, for example `2026-11-12T09:30:00.000Z`.
- `SignatureCheckResult.artifact` is now `artifact_id` (wire name `artifactId`), and `SignatureCheckResult.data` is the typed `SignatureCheckData`, not a dict.
- `BehaviourExit.status` is `BehaviourExitStatus` (`succeeded`, `failed`, `signalled`, `unknown`). `Indicator.outcome` is `IndicatorOutcome` (`observed`, `returned`, `succeeded`, `threw`, `failed`, `unknown`).
- `FileInfo.mimetype`, `SubmissionListItem.mimetype` and `UrlDownloadSubmission.mimetype` are now `mime_type` (wire name `mimeType`).
- `StaticScanResponse.report_format` is now `format` (wire name `format`).
- `KillchainProcess.process_name` and `work_dir` are now `name` and `cwd`, the same names as on `Process`.
- `Process.method` and `KillchainProcess.method` are `ProcessMethod` (`spawn`, `fork`, `exec`, `adopted`, or a new value).
- `Metafields.url` is now `url_analysis` (wire name `url_analysis`, the scan-type ID).
- `create_url_download_submission()` keyword `archive_password` is now `password`, sent as `password`.
- The `get_behaviours()` and `iter_behaviours()` keyword `text` is now `search`, sent as `search`.
- The `get_behaviour_facets()` keyword `contains` is now `search`, sent as `search`.
- The `search_syscalls()` keyword `query` is now `search`, sent as `search`.
- `get_behaviour_matches()` sends each text as a `search` parameter, not `text`. The keyword `texts` does not change.
- `get_metafields(scan_type)` takes `MetafieldScanType` (`sandbox`, `static`, `cdr`, `url_analysis`, `open_in_browser`). Pass `url_analysis`, not `url`; the SDK calls `/config/metafields/url_analysis`.
- These keys are now camelCase on the wire; the Python names do not change: `StaticScanFileInfo` `mimeType` and `fileType`, `StringItem.fromSource`, `EmlAnalysisHeaders` `messageId`, `fromEmail`, `toEmails`, `ccEmails` and `bccEmails`, `EmlAnalysisAttachment.mimeType`, and `EmlAnalysis` `otherHeaders` and `qrResults`.
- `RateLimitError.retry_after` and `ServiceUnavailableError.retry_after` read the `Retry-After` header, then `details.retryAfterSeconds`. They no longer read the top-level `retryAfter` body field.
- A `422` error with a code other than `IDEMPOTENCY_KEY_REUSED` raises `UnprocessableEntityError`. In 1.4.0 it raised `APIError`.
- `HttpRequest.host`, `ip` and `port` are `str | None` and `int | None`. A request that the sample tried in a run without internet access (`answered` is `False`) can have no host, address or port.
- A file submission whose `idempotency_key` was sent before with another file or other options raises `IdempotencyKeyReusedError`. In 1.4.0 the server matched the key alone.
- `KillchainDroppedFile.analysis_status` and `KillchainDumpFile.analysis_status` are `not_applicable`, not `None`, when the file has no stored artifact. Their type is the new `KillchainAnalysisStatus`.
- `ScoreContributor.points` is now `score`.
- `ScoreBreakdown.verdict` is now `level` (`ThreatLevel | str`). It can differ from `Submission.level`.
- `DynamicVerdictBrief.tier` is now `level` (`ThreatLevel | str`), a lower-case level instead of a title-case tier.
- `Verdict.tier` is now `level` (`ThreatLevel | str`), a lower-case level instead of a title-case tier.
- `t_offset_s` is now `t_offset_seconds` on `VerdictSequenceEntry`, `VerdictStoryStep`, `Indicator` and `CompactIndicator`.
- `Indicator.span_s` is now `span_seconds`.
- `Indicator.why_this_tier` is now `why_this_level`.
- `RunAnalysisCutShort.ended_at_s` and `requested_window_s` are now `ended_at_seconds` and `requested_window_seconds`.
- `RunNotes.network_notes` is now `list[RunNote]` with `code` and `text`. The codes are `outgoing_mail_refused` and `internet_connection_failed`, and `network_note` for a sentence with no known start.
- The `level` parameter of `list_submissions()` and `iter_submissions()` is `Sequence[ThreatLevel]`. The `level` parameter of `get_indicators()` and `iter_indicators()` is `ThreatLevel`. `IndicatorLevel` includes `unknown` and `informative`.
- Every response `Literal` is open (`Literal[...] | str`), so a value that the server adds later does not fail the parse.
- Request parameters that take a fixed set of values accept only those values in type checks; runtime behavior does not change. The fixed-value filter parameters of `get_iocs()`, `iter_iocs()`, `download_iocs()`, `get_artifacts()`, `iter_artifacts()`, `get_behaviours()`, `iter_behaviours()`, `get_behaviour_facets()`, `get_network_endpoints()`, `iter_network_endpoints()` and `get_url_analysis_browser_section()` no longer accept any `str`. Where the response type of the same values is open, the request side uses a closed `*Filter` alias.
- `verify_ssl` defaults to `True` (it was `False` in 1.4.0) and accepts a CA bundle path, a file or a directory. An on-premise server with a private CA needs `verify_ssl="/path/to/ca-bundle.pem"`.
- Every `limit=` keyword is now `page_size=` and is sent as `pageSize`.
- `get_dns_queries()`, `get_http_requests()`, `get_tcp_connections()`, `get_udp_connections()`, `get_network_threats()` and `get_network_exfil_requests()` return `ListEnvelope[Row]`. Read the rows from `.items`.
- A list response that is not an envelope raises `ThreatZoneError`.
- `MitreResponse`, `SignatureCheckResponse`, `BehaviourFacets`, `BehaviourMatches`, `NetworkHttpPackets`, `NetworkFlowPackets` and `StringsPage` carry the envelope fields. `MitreResponse.items` is required. `StringsPage.page_size` is the window size (`end - start`) and `StringsPage.next` is the path of the next window.
- `BehaviourSummary.total_count` is now `total`, and `StringsPage.items_count` is now `total`.
- `NetworkThreatTls.ja3s_hash` and `ja3s_string` are `str | None`. The server sends `null`, not `""`, when the capture has no server hello. The same applies to `Process.cwd`, `KillchainProcess.cwd` and `Indicator.outcome`.
- `FakeThreatZoneAPI` sends the static-scan `imports` section in the API shape `{files, entries}`, not a list of `{library, functions}`.
- `FakeThreatZoneAPI.register_url_analysis()` keyword `safe_browsing` is now `session_started`.
- `DevicePresetOption.id` is now `DevicePresetOption.value` (wire name `value`), the option slug to send as the `device_preset` metafield.
- `UrlAnalysisBrowserSection.revision` is now `manifest_hash` (wire name `manifestHash`), the SHA-256 hash of the browser snapshot manifest.
- `VerdictSequenceEntry.pid` and `image` are now `VerdictSequenceEntry.process` (`ProcessRef` or `None`). `process.name` is the image name that the framework records.
- `VerdictStoryStep.process` is now a `ProcessRef` (`pid`, `pid_gen`, `name`, `image`, `cwd`), and `VerdictStoryProcess` is removed. The image name is `process.name`; `process.image`, `pid_gen` and `cwd` are `None`.
- `BehaviourExit.process_id` is now `BehaviourExit.pid` (wire name `pid`).
- `UrlDownloadFile.mimetype` and `file_size` (also on `AsyncUrlDownloadFile`) are now `mime_type` and `size_bytes`, the names of `UrlDownloadSubmission`. They still read the `X-File-Mimetype` and `X-File-Size` headers.
- `AiReportRegenerateResult` is no longer a subclass of `AiReportPending` and has no `stage`. Its `status` is `AiReportRegenerateStatus` (`queued`).
- `ModuleInfo.module_name` is `csi`, `cdr` or `unknown` (the module record is missing), in lower case.
- These fields are now `str | None`: `Hashes.md5`, `sha1` and `sha256`, `EmlAnalysisHeaders.message_id`, `subject`, `date` and `from_email`, `EmlAnalysisAttachment.filename`, `extension` and `mime_type`, `EmlAnalysisQrResult.data` and `filename`, and `StringItem.from_source`, `FileInfo.name` and `mime_type`, `ArtifactHashes.md5`, `sha1` and `sha256`, `SignatureCheckResult.artifact_id`, and `source` on `UrlAnalysisThreatOverviewItem`, `UrlAnalysisThreatDetailItem` and `UrlAnalysisIntelDetection`. A `null` from the server reads as `None`. `EmlAnalysisAttachment.hash` reads a `null` as `{}`.
- `UrlAnalysisThreatAnalysis.blacklist` is `bool | None`: `True` when any checked URL is on at least two blacklist feeds.
- A `409` that is not a report-unavailable code raises `ConflictError`, not `ReportUnavailableError`: `CONFLICT`, `RESTART_IN_PROGRESS`, `SESSION_NOT_RUNNING`, `SESSION_EXTENSION_LIMIT_REACHED`, `AI_REPORT_IN_PROGRESS`, `AI_REPORT_NOT_FINALIZED`, a `409` without a code, and a new code. `ReportUnavailableError` is for the `*_REPORT_UNAVAILABLE` codes. `TagLimitReachedError` (a `ConflictError`) and `SubmissionInProgressError` do not change.
- `get_network_host_flows()` keyword `first` is now `page_size` and is sent as `pageSize`.
- A plan refusal of a create option (`private`, a metafield value or the `environment`) raises `PlanFeatureNotAllowedError` (`403 PLAN_FEATURE_NOT_ALLOWED`; `field` names the option), not `BadRequestError`.
- A file larger than the plan file size limit raises `FileTooLargeError` (`413 FILE_TOO_LARGE`), not `BadRequestError`, on `create_sandbox_submission()`, `create_static_submission()`, `create_cdr_submission()` and `analyze_artifact()`.
- `create_cdr_submission()` with an email container raises `UnprocessableEntityError` (`422 UNSUPPORTED_FILE_TYPE`), not `BadRequestError`.
- `restart_url_analysis()` raises `ConflictError` (`409 RESTART_IN_PROGRESS`, not `BadRequestError`) while the URL analysis runs, `ReportUnavailableError` (`409 URL_ANALYSIS_REPORT_UNAVAILABLE`, not `NotFoundError`) for a submission without a URL analysis report, and `ServiceUnavailableError` (`503 DISPATCH_FAILED`, not `BadRequestError`) when the server cannot start the run.
- `get_url_analysis_session()` on a file submission raises `ReportUnavailableError` (`409 URL_ANALYSIS_REPORT_UNAVAILABLE`). It does not return a session with `state` `unavailable`.
- A missing plan permission raises `PlanFeatureNotAllowedError` (`403 PLAN_FEATURE_NOT_ALLOWED`; `feature` names the permission), not `PermissionDeniedError` with `code` `FORBIDDEN`. `PlanFeatureNotAllowedError` is a `PermissionDeniedError`. The calls are `download_sample()`, `download_artifact()`, `download_html_report()`, `download_stix_report()`, `download_iocs()`, `download_pdf_report()`, `get_pdf_report_status()`, `download_https_pcap()`, `download_behaviour()`, `download_syscalls()`, `get_ai_report()`, `regenerate_ai_report()`, `create_url_download_submission()` and `download_url()`.
- `create_url_submission()` and `create_open_in_browser_submission()` take only the metafield keys that `get_metafields("url_analysis")` and `get_metafields("open_in_browser")` list. `dynamic_mimetype_check` and every other common metafield raise `BadRequestError` (`400 UNKNOWN_METAFIELD`); they are not stored.

### Added

- `PlanFeatureNotAllowedError` (`403 PLAN_FEATURE_NOT_ALLOWED`, subclass of `PermissionDeniedError`) with `feature` (`details.feature`) and `field` (`details.field`, the request field that asked for the feature, or `None`).
- `ConflictError` (HTTP 409, subclass of `APIError`) for a `409` that is not about a missing report. `code` tells the cause.
- `NotFoundError.field` (`details.field`) and `NotFoundError.missing` (`details.missing`, a list of strings, empty when absent). `download_archive()` raises `NotFoundError` with `field` `parts` and the missing parts.
- `BadRequestError.allowed` (`details.allowed`), the values that the failed field accepts.
- `RateLimitError.limit` and `ServiceUnavailableError.limit` (`details.limit`, type `ErrorLimit`): `monthly_api`, `heavy_route`, `daily_submissions`, `concurrent_submissions` or `url_download_concurrency`.
- `ApiErrorCode` holds the 67 codes of the API. It adds `INVALID_REQUEST_BODY`, `INVALID_METAFIELD`, `UNKNOWN_METAFIELD`, `INVALID_ENVIRONMENT`, `ENTRYPOINT_NOT_FOUND`, `UNSUPPORTED_FILE_TYPE`, `PLAN_FEATURE_NOT_ALLOWED`, `RESTART_IN_PROGRESS`, `DISPATCH_FAILED`, `PAYLOAD_TOO_LARGE`, `UNPROCESSABLE_ENTITY`, `BAD_GATEWAY`, `SERVICE_UNAVAILABLE`, `GATEWAY_TIMEOUT`, `IDEMPOTENCY_IN_PROGRESS`, `IDEMPOTENCY_KEY_REUSED`, `TAG_LIMIT_REACHED`, `SESSION_EXTENSION_LIMIT_REACHED`, `ARCHIVE_PASSWORD_INCORRECT`, `ARCHIVE_EXTRACTION_FAILED`, `ARTIFACT_NOT_ANALYZABLE`, `FILE_TOO_LARGE`, `URL_TARGET_NOT_ALLOWED`, `URL_HOST_UNRESOLVABLE`, `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE`, `URL_FETCH_TIMEOUT`, `URL_FETCH_FAILED`, `URL_EGRESS_UNAVAILABLE` and `URL_DOWNLOAD_CONCURRENCY_LIMIT_EXCEEDED`.
- `IoCsResponse.labelled_count`, the number of labelled values.
- `extend_dynamic_session(uuid)`, `stop_dynamic_session(uuid)` and `extend_url_analysis_session(uuid)` return `SessionState` (`state`, `expires_at`, `remaining_seconds`, `extensions_used`, `extensions_max`). The calls send no `Idempotency-Key` and are not retried.
- `IoCReason.ref` (`IoCReasonRef`: `yara_rule`, `artifact_id`, `pid`, `family`, `alert_count`) and `IoC.network_refs` (`IoCNetworkRef`: `protocol`, `endpoint_key`, `connection_id`, `request_id`).
- `get_iocs()` and `iter_iocs()` parameters `artifacts`, `pid` and `search`. `artifacts` is sent as a repeated parameter.
- `IoCTypeFilter`, the closed type of the `types` parameter of `get_iocs()`.
- `YaraRule.tag` (the rule class as the engine names it) and `YaraRule.family` (the malware family that the rule names).
- `ExtractedConfig.config_hash`. The same configuration on two artifacts is one item with both artifact IDs.
- `Artifact.dump_origins` (`ArtifactDumpOrigin`: `process`, `offset_start`, `offset_end`, `dumped_at`) on `memory_dump` artifacts. `Artifact.analysis_reason` is `AUTO_ANALYSIS_LIMIT` when the automatic analysis limit of the submission was full.
- `get_artifact(uuid, artifact_id)` on both clients (`GET /submissions/{uuid}/artifacts/{artifact_id}`). An unknown ID raises `NotFoundError` (`ARTIFACT_NOT_FOUND`).
- `artifact_index(uuid, refresh=False)` on both clients: every artifact of a submission by `id`, read once and kept on the client. Use it to join the artifact IDs of YARA rules, IoCs, the kill chain and configurations.
- `type` and `analysis_status` parameters on `get_artifacts()` and `iter_artifacts()`, sent as `type` and `analysisStatus` (comma-separated). `ArtifactTypeFilter` (every `ArtifactType` value except `page_source`, which the list does not show) and `ArtifactAnalysisStatusFilter` are their closed types.
- `FakeThreatZoneAPI` serves `GET /submissions/{uuid}/artifacts/{artifact_id}`, the YARA `level` filter and the artifact `type` and `analysisStatus` filters.
- `NetworkThreat.priority`, the Suricata priority of the rule (`1` to `4`).
- `ip_version` (`4` or `6`) on `Connection`, `NetworkThreat`, `NetworkHostFlow`, `NetworkSubmissionOnlyAlertRow` and `ProcessNetworkItem`.
- `KillchainMemoryRegion.protection` and `region_detail`.
- `HttpRequest.method`, `path`, `apis` and `requests_sent`, the request facts of a connection attempt. They are `None` (`apis` empty) on captured rows.
- `SummaryNetwork.typed_credential_count`, the number of rows of `get_typed_credentials()`.
- `TypedCredentialChannel` (`https`, `http`, `smtp`, `ftp`, `tcp`, `udp`, `dns`) and `TypedCredentialField` (`email`, `password`), the open types of `TypedCredential.channel` and `TypedCredential.fields`.
- `NetworkProtocol` (`tcp`, `udp`, `dns`, `http`, `tls`, `other`, or a new value), the protocol type of `ProcessNetworkItem`, `NetworkSubmissionOnlyAlertRow` and `IoCNetworkRef` (`IoCNetworkProtocol`).
- `CursorEnvelopeFields`, the paging fields of a cursor list (`total` is always `None`). `NetworkHostFlows` and `SyscallSearchResult` use it.
- `ProcessRef`, the process that a row points at: `pid`, `pid_gen`, `name`, `image`, `cwd`.
- The `informative` level. `ThreatLevel` lists `unknown`, `informative`, `benign`, `suspicious` and `malicious` in priority order. `LEVEL_PRIORITY` maps each level to its sort position. `IndicatorLevels`, `SubmissionIndicatorLevels` and `SummaryIndicatorLevels` carry `informative`.
- 19 `iter_*` methods on both clients that follow `next` and yield every row: `iter_submissions`, `iter_indicators`, `iter_iocs`, `iter_yara_rules`, `iter_extracted_configs`, `iter_artifacts`, `iter_processes`, `iter_behaviours`, `iter_syscalls`, `iter_dns_queries`, `iter_http_requests`, `iter_tcp_connections`, `iter_udp_connections`, `iter_network_threats`, `iter_network_exfil_requests`, `iter_network_endpoints`, `iter_network_host_flows`, `iter_network_configs` and `iter_typed_credentials`. On `AsyncThreatZone` they are async generators. An iterator raises `ThreatZoneError` when the server sends the same `next` twice.
- `ListEnvelope` is exported from `threatzone`. `ListEnvelopeFields` has the required fields `total`, `page`, `page_size` and `next`.
- `FakeThreatZoneAPI` returns the envelope on every list route and adds `last_request`, `requests_for(route)`, `force_next(path_and_query)` and the lazy scenarios `default_uuid`, `url_uuid`, `paged_uuid` (23 indicators) and `empty_uuid`.
- `Submission.families`, `SubmissionListItem.families` and `OverviewSummary.families`: a list of `SubmissionFamily` (`name`, `source`, `artifacts`, `rules`), one for each malware family. `family` stays the first family that a configuration named.
- `config_extracted`, `config_count` and `level_reasons` on `Submission`, `SubmissionListItem` and `OverviewSummary`. `OverviewSummary.level` is the submission level.
- `SubmissionListItem` carries `score`, `level_reasons`, `family`, `families`, `config_extracted`, `config_count`, `updated_at`, `hashes` and `ai_report` (`SubmissionAiReportBrief`: `status`, `level`, `confidence`).
- `family` (repeatable) and `config_extracted` parameters on `list_submissions()` and `iter_submissions()`.
- `FakeThreatZoneAPI.coper_octo_uuid`: one Android APK with two configurations, Coper and Octo.
- `FakeThreatZoneAPI.running_dynamic_uuid`, `running_url_session_uuid` and `finished_url_session_uuid`: lazy scenarios for the session extend and stop commands (a running dynamic report, a running URL session and an ended URL session).
- `lifecycle` (`SubmissionLifecycle`: `queued`, `running`, `finalizing`, `done`, `failed`), `finalized` and `finalized_at` on `Submission` and `SubmissionListItem` (list and SHA-256 search rows). `finalized` and `finalized_at` on `OverviewSummary`, the values of `get_submission()`.
- `requested_analysis_seconds(submission)` in `threatzone.types`: the requested analysis time of the dynamic report in seconds, or `None`.
- `FakeThreatZoneAPI` walks a submission through `queued`, `running`, `finalizing` and `done`, and adds the lazy scenarios `finalizing_uuid`, `failed_uuid`, `stuck_uuid_timeout_300`, `stuck_static_uuid`, `future_lifecycle_uuid` and `no_reports_uuid`.
- `disposition` parameter on `get_url_analysis_indicators()`: one `UrlScoreIndicatorDispositionFilter` value. The server takes one value.
- `UrlScoreExplanation.revision`, the revision of the explanation (32 hex characters).
- `source_label` on `UrlAnalysisThreatOverviewItem`, `UrlAnalysisThreatDetailItem` and `UrlAnalysisIntelDetection`: the display name of the source.
- `MetafieldEntry` (`value`, `label`, `source`) and `MetafieldMap` (`dict[str, MetafieldEntry]`).
- `SessionStateValue`: `running`, `unavailable`, `starting`, `queued`, `finished`, `error`, `capacity` and `stopped`. `UrlAnalysisSession.state` and `DynamicSession.state` use it.
- `FakeThreatZoneAPI` serves the URL evidence route by `revision`, filters URL indicators by `disposition` and sends a URL report certificate.
- `BehaviourExit.exit_code`, `Indicator.return_value`, and `md5`, `sha1` and `download_link` on `CdrSanitizedFileInfo`.
- `SignatureCheckData` (`signed`, `verified`, `verification_status`, the file version facts with `product_version`, `signed_at`, `verified_at`, `signers`, `counter_signers`, `tags`) and `SignatureCheckCertificate`. `signed` and `verified` are `bool | None`. `verification_status` is `SignatureVerificationStatus` (`verified`, `unsigned`, `invalid_signature`, `revoked_certificate`, `expired_certificate`, `self_signed_certificate`, `untrusted_certificate`, `not_verified`, `failed`, `unknown`).
- `BehaviourExitStatus` and `IndicatorOutcome` in `threatzone.types`.
- `ProcessMethod`, the type of `Process.method` and `KillchainProcess.method`.
- `create_url_submission()`, `create_open_in_browser_submission()`, `analyze_artifact()` and `create_url_download_submission()` send an `Idempotency-Key` header: a new UUID4 per call, or the new `idempotency_key=` keyword. An error raised by these calls carries the key as `idempotency_key`. `download_url()` sends no key.
- `UnprocessableEntityError` (HTTP 422) and its subclass `IdempotencyKeyReusedError` (`422 IDEMPOTENCY_KEY_REUSED`): a key sent again with a different request.
- `MetafieldScanType`, the scan type of `get_metafields()`.
- `create_url_submission(metafields=...)` accepts a list of `{"key": ..., "value": ...}` objects, as the other create methods do.
- `FakeThreatZoneAPI` starts the browser session on every URL create.
- `FakeThreatZoneAPI` serves the canonical paths and keeps the old paths as aliases. It stores the first response of each `Idempotency-Key` on the url-analysis, open-in-browser, url-download (submit mode) and artifact analyze routes, returns it for the same request and answers `422 IDEMPOTENCY_KEY_REUSED` for a different one.
- `stream_media_file(uuid, file_id, *, source=None)` on both clients returns a `DownloadResponse` (`AsyncDownloadResponse` on the async client). Use it for a large video. `get_media_file()` and `get_screenshot()` still return `bytes`.
- Closed request types: `MediaSource` (`source` of the media routes), `SubmissionSort` and `SortOrder` (`sort` and `order` of `list_submissions()` and `iter_submissions()`), `SubmissionTypeFilter` (`type` of the same methods) `NetworkAttributionFilter` (`attribution` of the network routes), `IoCSourceFilter` (`source` of `get_iocs()`), `ArtifactSourceFilter` (`source` of `get_artifacts()`) and `NetworkHostGroupFilter` (`group` of `get_network_endpoints()`).
- `NetworkConfigListItem.type` and `protocol`, `ProcessEventItem.type` and `mode`, `PlanInfo.subs_time`, `ModuleInfo.module_name`, `Tag.type` and `StaticScanResponse.level` are typed as `Literal[...] | str`. `Tag.type` is `TagType` (`user`, `unknown`, `informative`, `benign`, `suspicious`, `malicious`, `general`): the source and tone of the tag, not a level.
- Typed static-scan models: `StaticScanResponse.pe` (`exe`, `dotnet`), `.elf`, `.office`, `.pdf` and `.apk` return `StaticScanPe`, `StaticScanElf`, `StaticScanOffice`, `StaticScanPdf` and `StaticScanApk`, or `None` for another format. The keys of other formats stay in `.model_extra`.
- `get_submission_metrics()` on both clients (`GET /submissions/metrics`) returns `SubmissionMetrics` (`total`, `levels`). It takes the filters of `list_submissions()` without `page`, `page_size`, `sort` and `order`.
- `scope`, `report_type`, `report_status`, `environment`, `ai_report_status`, `search`, `min_score` and `max_score` parameters on `list_submissions()` and `iter_submissions()`, sent as `scope`, `reportType`, `reportStatus`, `environment`, `aiReportStatus`, `search`, `minScore` and `maxScore`. `SubmissionScopeFilter`, `ReportTypeFilter`, `ReportStatusFilter` and `AiReportStatusFilter` (`in_progress`, `completed`, `failed` or `stale`; the response type `AiReportStatus` also has `skipped_quota`) are their closed types.
- `get_typed_credentials(uuid, page_size=None, skip=None)` and `iter_typed_credentials()` on both clients (`GET /submissions/{uuid}/network/typed-credentials`, query `pageSize` and `skip`) return `TypedCredential` rows: the sends of the fake Human Simulation identity to another site. `NetworkSummary.typed_credential_count` counts them.
- `get_similar_url_analyses(uuid, page_size=None)` on both clients (`GET /submissions/{uuid}/url-analysis/similar`) returns `ListEnvelope[SimilarUrlAnalysis]`. It sends `pageSize` only when set; the server default is 20 and the maximum is 50.
- `download_archive(uuid, parts=...)` on both clients (`GET /submissions/{uuid}/download/archive`) streams a ZIP archive with the raw files that `parts` names. `ArchivePart` is `raw-report`, `raw-eve` or `raw-network`.
- `RunNotes.human_simulation` (`HumanSimulation`: `on`, `identity`, `extension_seconds`, `login_detection`, `pointer_moves`, `actions`; `HumanSimulationIdentity`: `name`, `email`, `password`, `culture`; `HumanSimulationAction`: `code`, `text`, `at_seconds`). The API returns the identity that the run typed, including the password.
- `RunNote.at_seconds` and `RunNote.until_seconds`.
- `HttpRequest.answered`: `False` for a request that the sample tried in a run without internet access.
- `MitreTechniqueUsage.tactic_names`: the ATT&CK tactic names in the order of `tactic_ids`. An item is `None` when the catalog has no tactic with that ID.
- `UrlAnalysisDownloadedFile` `suggested_filename`, `frame_url`, `captured_by` and `child_submission_uuid`.
- `UrlAnalysisSession.navigations` (`UrlAnalysisNavigation`: `url`, `committed_at`) and `analyst_actions` (`UrlAnalysisAnalystAction`: `kind`, `occurred_at`).
- `MediaFile.url` and `MediaFile.ordinal`.
- `DynamicSession.remaining_seconds` (whole seconds left at the time of the response), `extensions_used` and `extensions_max`.
- `EmlAnalysis.authentication` (`EmlAuthentication`: `spf`, `dkim`, `dmarc`), `links` (`EmlLink`: `url`, `text`) and `sender_domain`, and `EmlAnalysisAttachment.artifact_id`.
- `StringObservable.artifact_id` and `StringObservable.offset`.
- `add_submission_tag()`, `remove_submission_tag()`, `set_submission_private()` and `delete_submission()` on both clients (`POST /submissions/{uuid}/tags`, `DELETE /submissions/{uuid}/tags/{value}`, and `PATCH` and `DELETE /submissions/{uuid}`). The tag methods return `ListEnvelope[Tag]`. `delete_submission()` returns `None`.
- `TagLimitReachedError` (`409 TAG_LIMIT_REACHED`, subclass of `ConflictError`): a submission holds at most 3 user tags. A tag that the submission already has raises `ConflictError` (`409 CONFLICT`).
- `FakeThreatZoneAPI` serves `GET /submissions/metrics`, `GET /submissions/{uuid}/network/typed-credentials`, `GET /submissions/{uuid}/url-analysis/similar` and `GET /submissions/{uuid}/download/archive`, and sends the new response fields.
- `DevicePresetOption.accessible`: `True` when the plan of the caller can select the preset.
- Open types of response values in `threatzone.types`: `AiReportListStatus` (`SubmissionAiReportBrief.status`: `in_progress`, `completed`, `failed`, `stale`), `AiReportRegenerateStatus`, `TagType`, `LevelReason` (the 24 codes of `level_reasons` on `Submission`, `SubmissionListItem` and `OverviewSummary`), `IndicatorSource` (`Indicator.source`), `EnvironmentArchitecture` and `EnvironmentFormat` (`EnvironmentOption.architecture`, `formats` and `default_for`), `MediaKind` (`MediaFile.kind`: `video`, `screenshot`, `interaction`, `page`, `linked_visit`), `SignatureVerificationStatus`, `UrlAnalystActionKind`, `UrlDownloadCapturedBy` (`UrlAnalysisDownloadedFile.captured_by`) and `SimilarUrlDimension` (`SimilarUrlAnalysis.matched_dimensions`).
- `metafields` parameter on `create_static_submission()` and `create_cdr_submission()`, sent as the form field `metafields`. It takes the same values as `create_sandbox_submission(metafields=...)`.
- `page` parameter on `get_network_endpoints()` and `search_syscalls()`, sent as `page`.
- `UrlScoreExplanation.scored_at_text`: `scoredAt` exactly as the server sent it.
- `FakeThreatZoneAPI.mark_session_service_unavailable(retry_after=30)`: the session commands answer `503 SESSION_SERVICE_UNAVAILABLE` until `reset()`.

### Changed

- `FakeThreatZoneAPI` sends `total` on the MITRE route as the number of `items`.
- `list_submissions()` and `iter_submissions()` without `scope` return the rows of the server default `all`: the workspace submissions and the public submissions. Pass `scope="workspace"` for the workspace submissions only.
- The SDK calls the canonical paths: `create_url_submission()` posts to `/submissions/url-analysis`, `create_open_in_browser_submission()` to `/submissions/open-in-browser`, `create_url_download_submission()` and `download_url()` to `/submissions/url-download`, `restart_url_analysis()` to `/submissions/{uuid}/url-analysis/restart`, and `list_network_configs()` and `iter_network_configs()` read `/network-configs`.
- `create_static_submission()` and `create_cdr_submission()` send `dynamic_mimetype_check` as the form field `dynamicMimetypeCheck`.
- Every create method drops a metafield whose value is `None` before it sends the request. An empty string stays.
- The two url_download methods use a 120 second timeout.
- `NetworkThreat.timeshift_seconds` is the alert time from the run start, or `None` when unknown.
- `NetworkEndpoint.max_alert_severity_level` is `int | None`, on the scale of `NetworkThreat.priority`.
- `UrlScoreVerdict` and `UrlScoreIndicatorLevel` list the five levels `unknown`, `informative`, `benign`, `suspicious` and `malicious`.
- `MetafieldOption.default` and the option `value` accept a `float`.
- `FakeThreatZoneAPI` sends `finalized`, `finalizedAt` and the detail `score` on `/summary`, and sends an AI `benign` verdict as `informative`.
- `FakeThreatZoneAPI` answers a media call on a submission without the report for the source with `409 DYNAMIC_REPORT_UNAVAILABLE` or `409 URL_ANALYSIS_REPORT_UNAVAILABLE`, not `409 MEDIA_NOT_FOUND`, and serves `source="url_analysis"` media of a submission that also has a dynamic report.
- `list_media_files()`, `get_media_file()` and `stream_media_file()` on a submission without the report for the source raise `ReportUnavailableError` with `code` `DYNAMIC_REPORT_UNAVAILABLE` or `URL_ANALYSIS_REPORT_UNAVAILABLE`.
- `OverviewSummary.score` is the score of `get_submission()`: `None` for a pure URL submission until the final URL verdict.
- An upload form part that is not valid (`metafields`, `configurations` or `file`) raises `BadRequestError` with `code` `INVALID_REQUEST_BODY` and `field` naming the part, not `INVALID_QUERY_PARAM`.
- `start_url_analysis_session()`, `restart_url_analysis_session()` and `stop_url_analysis_session()` on a file submission raise `ReportUnavailableError` (`409 URL_ANALYSIS_REPORT_UNAVAILABLE`), also for a file submission that `create_url_download_submission()` created.
- `Tag.origins` follows the order of the server origin set, so one tag set always gives the same list.
- The server sends `None`, not `""`, for a value that it did not record: `StaticScanFileInfo` `md5`, `sha1`, `sha256` and `ssdeep`; `name`, `type`, the hashes, `artifact_id`, `download_link`, `display_name` and `mime_type` of the static-scan embedded file items; the hashes and text fields of the static EML attachments, bodies and QR results, and `result` and `detail` of their SPF, DKIM and DMARC checks; `name`, `cmd` and `image` of `Process` and `KillchainProcess`; and `Indicator.why_this_level`. An artifact tag without text is left out of `Artifact.tags`.
- `FileInfo.declared_extension` and `real_extension` are `None`, not `""`, when the submission does not record them, and `FileInfo.size_bytes` is `None`, not `0`. `SubmissionListItem.filename` and `sha256` are `None` for a file submission that stores no name or hash.
- The `configurations` parameter of `create_sandbox_submission()`, `create_open_in_browser_submission()`, `analyze_artifact()`, `create_url_download_submission()` and `create_url_submission()` is a `Mapping[str, str | int | None]`: `sessionDurationSeconds` is an `int` and `networkConfig` can be `None`.
- `download_pcap()` needs the `downloadReport` plan permission. Without it the call raises `PlanFeatureNotAllowedError`.
- `get_iocs()` and `iter_iocs()` without `tier` and `group` return the report set (`tier="ioc"`, `group="file"`), not every stored value. Pass `tier="all"` and `group="value"` for every stored value.
- A `benign` level filter of `list_submissions()` matches only the rows that an analyst set or that an older analysis stored. Filter `informative` to get the rows that `benign` matched in 1.4.0.
- The keys of the static-scan EML objects in `StaticScanResponse.model_extra` are camelCase, for example `smtpMailfrom`, `clientIp`, `signatureExpired`, `expiryDate`, `fromDomain`, `spfAligned`, `dkimAligned`, `messageId`, `fromEmail`, `toEmails`, `mimeTypeShort` and `contentType`.
- The static-scan embedded files of Office, PDF, RTF and EML files and the EML attachments send `sizeBytes`, not `size`. `StaticScanEmbeddedFile.size_bytes` reads it.
- The `MetafieldOption` values and `default` of `trace_profile`, `region_preset` and `device_preset` are option slugs (for example `heavy`, `tr`, `desktop`), not database IDs.
- `Tag` lists no `config_extracted` or `blazekit` system tag.
- `OverviewSummary.artifact_count` and `SubmissionIndicatorsRollup.artifact_count` count with the rule of `get_artifacts()`: the dynamic artifacts of an older or uncommitted analysis attempt do not count.
- The server sends every documented key. A value that is not set is `null`, which the SDK reads as `None`.
- `FakeThreatZoneAPI` writes a user tag with `type` `user`. It answers a bad tag value or `private` flag with `400 INVALID_REQUEST_BODY` and `details.field`, a tag that the submission already has with `409 CONFLICT`, and a deleted submission with `404 NOT_FOUND`, not `SUBMISSION_NOT_FOUND`.
- `FakeThreatZoneAPI` names the failed query parameter in `details.field`, not `details.param`. It answers a missing `downloadReport` or `stixReport` permission with `403 PLAN_FEATURE_NOT_ALLOWED` and `details.feature`, not `403 FORBIDDEN`.
- `FakeThreatZoneAPI` reads the host flow page size from `pageSize` (`first` and `limit` are aliases) and sends `pageSize` and `after` in `next`. It answers more than one `disposition` value with `400 INVALID_QUERY_PARAM` and sends the stored `scoredAt` text.
- `FakeThreatZoneAPI` answers the session commands with the server codes: `409 SESSION_NOT_RUNNING` when the dynamic report is not in progress, `503 SESSION_SERVICE_UNAVAILABLE` for a second dynamic stop and for an extend after a stop while the dynamic report is in progress (the server can answer so until the run state settles), `404 SESSION_NOT_FOUND` for a URL extend without a session, and `409 SESSION_NOT_RUNNING` for a URL stop of the ended session of `finished_url_session_uuid`.

### Removed

- `ApiErrorCode` drops `ANNOTATION_PIN_LIMIT_REACHED`, `ANNOTATION_PIN_NOT_FOUND` and `BEHAVIOUR_INDEXING`.
- `IoC.artifacts`. Read `IoC.found_in` for the files and processes of a value.
- `Artifact.process_attribution` and `ArtifactProcessAttribution`. Read `Artifact.writer`.
- `KillchainMemoryDump`. Read `KillchainDumpFile` for memory dumps and `KillchainDroppedFile` for dropped files.
- `YaraRuleCategory`. Read `YaraRule.level` (`ThreatLevel | str`).
- `NetworkThreat.severity_level` and `NetworkThreatSeverityLevel`. Read `NetworkThreat.priority`.
- `DnsQuery.status_text` and `DnsStatus`. Read `DnsQuery.rcode`.
- The TLS keys (`sni`, `version`, `ja3_hash`, `ja3s_hash`, `ja3_string`, `ja3s_string`) in `NetworkThreat.details`. Read `NetworkThreat.tls`.
- `SubmissionListItem.source_url`. Read `url`.
- `list_envelope` on `ThreatZone`, `AsyncThreatZone` and `ClientConfig`. The SDK no longer sends `envelope=1`; every list route returns the envelope.
- `TotalCountList`. The SDK no longer reads the `X-Total-Count` header.
- `limit` and `total_pages` on every list model. Use `page_size` and `next`.
- `NetworkHostFlowsPageInfo` and `NetworkHostFlows.page_info`. Use `NetworkHostFlows.next` or `iter_network_host_flows()`.
- `VerdictTier`. Use `level` (`ThreatLevel | str`).
- `ScoreContributor.indicator_id`. There is no replacement.
- `ScoreBreakdown.deciding_layer` and `ScoreLayer`. There is no replacement.
- `ScoreBreakdown.what_would_change`. There is no replacement.
- `DynamicVerdictBrief.headline`, `tier_reason` and `comparison`. Read `summary`.
- `Verdict.format`. There is no replacement.
- `VerdictNarrative.headline`, `tier_reason` and `text`. Read `Verdict.summary`.
- `Indicator.summary`, `what_happened`, `why_it_matters` and `why_matched`. Read `description`.
- `IndicatorRelated.t_offset_s` and `IndicatorRelated.actor`, and the `IndicatorRelatedActor` model. There is no replacement.
- `UrlAnalysisResponse.job_id`, `UrlAnalysisBrowserSnapshot.job_id` and `revision`, `UrlScoreBrowserSnapshot.job_id`, `UrlAnalysisBrowserSection.job_id` and `UrlScoreExplanation.job_id`. Read `UrlScoreExplanation.revision` for the evidence route and `UrlAnalysisBrowserSection.manifest_hash` for a browser section.
- `UrlScoreExplanation.schema_version`, `scoring_version` and `pass_`, and `UrlScorePass`. There is no replacement.
- `UrlScoreIndicator.rule_id`, `original_rule_score`, `weighted_points` and `suppressed_by`. Read `id`, `source`, `level` and `disposition`.
- `UrlAnalysisThreatAnalysis.overview` and `threat_details`. Read the `url_results` node with `parent_id=None`.
- `UrlAnalysisIpInfo.threat_status` and `UrlAnalysisThreatStatus`. Read `UrlAnalysisResponse.threat_analysis`.
- `UrlAnalysisResponse.extracted_file` and `UrlAnalysisExtractedFile`. Read `downloaded_files`.
- `UrlAnalysisResponse.verdict_provenance` and `UrlAnalysisVerdictProvenance`. There is no replacement.
- `UrlAnalysisSessionConfig`. Read `UrlAnalysisSession.metafields`.
- `DynamicSessionState`. Use `SessionStateValue`.
- `Indicator.score_maximum`, `author`, `rule_source`, `score_factors`, `score_result`, `score_cap` and `finding_source`. Read `score`, `id` and `source`.
- `IndicatorRelated.signal_id`. Read `event_id`.
- `MitreTechniqueUsage.score_maximum`. Every score is on the 0-100 scale.
- `IoC.raw_type`. Read `type`.
- `VerdictDecisive.source`. Read `text`.
- `SubmissionOverviewJobs.completed`. Read `finished`.
- `ModuleInfo.module_id`. Read `module_name`.
- `NetworkThreat.metadata`. There is no replacement.
- `NetworkEndpoint.max_alert_severity`. Read `max_alert_severity_level`.
- `tid` on `Process`, `ProcessTreeNode` and `KillchainProcess`. There is no replacement.
- `KillchainInventoryCoverage.counts`. There is no replacement.
- `KillchainDroppedFile.raw_path`, `path_authority`, `path_authority_reason`, `source_actor_bound` and `capture_closed`. Read `path`, `retention` and `retention_detail`.
- `AiReport.job_id`, `AiReportPending.job_id` and `AiReportRegenerateResult.job_id`. There is no replacement.
- `KillchainCoverageCount`. Its only user was `KillchainInventoryCoverage.counts`.
- `KillchainPathAuthority`. Its only user was `KillchainDroppedFile.path_authority`.
- `IndicatorAuthor`. Its only user was `Indicator.author`.
- The `type`, `pid`, `operation` and `process_name` parameters of `get_behaviours()`. Use `types`, `pids`, `operations` and `process_name_contains`.
- `PlanInfo.start_time`, `PlanInfo.end_time`, `ModuleInfo.start_time` and `ModuleInfo.end_time` (display text). Read `starts_at` and `ends_at`.
- `FileLimits.file_size` (display text). Read `FileLimits.file_size_bytes`.
- `StaticScanOneNoteEmbeddedFile.filesize` (display text). Read `size_bytes`.
- `Submission.filename`. Read `Submission.file.name`; `file` is `None` for a URL submission.
- `FileInfo.extension`. Read `declared_extension` and `real_extension`.
- `MitreResponse.techniques`. Read `MitreResponse.items`.
- `StringObservable.display`. Read `value`.
- The behaviour `details` keys `api`, `function`, `Method`, `semanticOperation`, `args` and `processImage`. They repeated `subject`, `operation` and the process image.
- `create_url_submission()` keyword `safe_browsing`. The server ignores `safeBrowsing`: every URL analysis starts the interactive browser session. Poll `get_url_analysis_session(uuid)` for the viewer link.
- `create_open_in_browser_submission()` keyword `auto_select_environment`. The server ignores `autoSelectEnvironment` on this route; it uses the `open_in_browser` OS of the plan unless you pass `environment`.
- `get_annotations()`, `pin_evidence()`, `unpin_evidence()` and `set_note()` on both clients, and the `Annotations`, `AnnotationPin`, `AnnotationNote` and `AnnotationPinKind` types. The API removed the `/submissions/{uuid}/annotations` routes. The fake API no longer serves them.
- The `409 BEHAVIOUR_INDEXING` branch of the error mapper. A `409` with this code raises `ConflictError`. `BehaviourIndexingError` stays as the base class of `BehaviourIndexBuildingError` (`503 BEHAVIOUR_INDEX_BUILDING`). The fake behaviour index routes answer `503 BEHAVIOUR_INDEX_BUILDING` with `retryAfterSeconds` 90, not `409 BEHAVIOUR_INDEXING`.
- `open_in_browser` from the closed part of `ReportType`.
- `ReportStatus.metafield_values` and `ReportStatus.metafield_value_labels`. Read `ReportStatus.metafields`: each entry has `value` and `label`.
- `MetafieldValue`, the value type of `ReportStatus.metafield_values`. There is no replacement alias; `MetafieldEntry.value` holds the value.
- `ReportStatus.execution_duration_seconds`. Call `requested_analysis_seconds(submission)`.
- `MediaFile.content_type`. The API does not send it.
- `list_submissions()` keyword `filename`. Use `search`: the server reads `filename` as `search`.
- `StaticScanResponse.metafields` and `CdrResponse.metafields`. The server always sent `null`.

## [1.4.0] - 2026-11-28

The SDK now models the Public API of Threat.Zone v3.9.6. Every new field is `None` when an
older server leaves it out.

### Added

- `get_dynamic_session(uuid)` returns `DynamicSession` (`state`, `vnc_available`, `link`,
  `expires_at`; `DynamicSessionState`) from `GET /submissions/{uuid}/dynamic/session`: the
  live VNC view of the sandbox VM that runs a file submission. `state` is `running` while the
  dynamic report is `in_progress` and the VM is live, else `unavailable`. Only the submitter and the admins of
  its workspace get `link`; treat it as a credential. A URL submission raises
  `ReportUnavailableError` (`DYNAMIC_REPORT_UNAVAILABLE`), and a server before v3.9.6 raises
  `NotFoundError`. Since Threat.Zone v3.9.6 the token in the link is a random value of the
  run, so a `cloudvnc?token=<submission UUID>` URL built by hand no longer opens a VM.
- `FileEntrypoint.file_limit_reached`, `total_files` and `analyzed_files` on
  `get_submission()` and `search_by_sha256()`: `file_limit_reached` is `True` when the archive
  held more files than the archive file limit, so only `analyzed_files` of its `total_files`
  files were analyzed. It is `None` on submissions created before Threat.Zone v3.9.6.
- `DeclineReasonCode` adds `ended_without_behaviour`: a `dynamic` report with `status`
  `error` whose run ended without recording any behaviour. Before v3.9.6 such a report had
  `decline_reason` `None`.
- The fake API serves `GET /submissions/{uuid}/dynamic/session` (`running` with a link while
  the dynamic report is `in_progress`, 409 for a URL submission), and its `GET /version`
  says `3.9.6`. Recipe 17 and `examples/recipe_17_live_sandbox_view.py` show the route.

### Changed

- Since Threat.Zone v3.9.6 the detected type of an Office document comes from its content, so
  `FileInfo.real_extension` and the member mimetypes can be `xlsm`, `docm`, `pptm` and the
  other Office types, not only `docx`, `xlsx` or `pptx`. The SDK types do not change.
- Since Threat.Zone v3.9.6 an archive member whose Office extension does not match its content
  gets the extension that its content needs (`book.xlsx` that holds macros becomes
  `book.xlsm`). The `entrypoint` argument of the create methods can name such a member by its
  new name or by its name in the archive.

## [1.3.0] - 2026-11-25

The SDK now models the Public API of Threat.Zone v3.9.5. Every new field is `None` or empty
when an older server leaves it out, and every new parameter is left out of the request
unless you pass it.

### Added

- `Submission.dynamic_verdict` and `OverviewSummary.dynamic_verdict` (`DynamicVerdictBrief`:
  `tier`, `score`, `summary`, `headline`, `tier_reason`, `run_notes`, `comparison`): the
  verdict of the behaviour run alone. `level` and `score` stay the submission verdict.
- `ReportStatus.decline_reason` (`DeclineReason`: `code`, `text`; `DeclineReasonCode`) on a
  `dynamic` report with `status` `error`, when the run did not start for a cause the
  submitter can fix, for example an OpenVPN profile without credentials.
- `ReportStatus.metafield_value_labels`: the names of the options stored as database ids
  (`trace_profile`, `region_preset`, `device_preset`).
- `dynamic_skipped` (`DynamicSkipped`: `reason`, `platform`, `architecture`) on
  `SubmissionCreated`, `UrlDownloadSubmission` and `Submission`: the sandbox submission was
  accepted for static analysis only, because no environment of the plan can run the sample.
- `get_indicators(in_verdict_chain=...)`, and `get_compact_indicators()` for `view=compact`
  (`CompactIndicator`, `CompactIndicatorsResponse`).
- `VerdictDecisive.indicator_id`: the `Indicator.id` of the row behind a decisive row.
- The IoC row fields on `IoC`: `id`, `source`, `sources`, `state`, `binding`,
  `description`, `recorded_value`, `grade`, `reasons` (`IoCReason`), `label`, `label_detail`,
  `exported`, `not_exported_reason`, `first_seen`, `process` (`IoCProcess`), `found_in`
  (`IoCFoundIn`), `file` (`IoCFile`), `resolved_ips` and `family`, with the literals of
  `threatzone.types.ioc_rows`.
- `get_iocs()` parameters `source`, `grade`, `exported`, `labelled`, `group` and `sort`.
  `IoCType` adds `mutex`, `pipe`, `scheduled_task`, `service`, `registry_value`,
  `root_certificate`, `config_hash` and `file`.
- `download_iocs()` filters `types`, `artifacts` and `search`.
- `Artifact.writer` (`ArtifactWriter`: `guest_path`, `pid`, `process_name`), and
  `get_artifacts(page=..., limit=...)` with `ArtifactsResponse.page`, `limit` and
  `total_pages`.
- The Hosts fields on `NetworkEndpoint` (`group`, `grade`, `reasons`, `label`,
  `label_detail`, `detection_level`, `patterns`, `ioc_id`, `rank`), `NetworkEndpoints.summary`
  (`NetworkHostSummary`), and `get_network_endpoints(sort=..., group=...)`.
- `MediaFile.download_link`, `MetafieldOption.short_description` and `long_description`,
  and `timeshift_seconds` on `NetworkHttpPacket` and `NetworkHttpPacketResponse`.
- `get_version()` returns `ApiVersion` (`version`, `api_version`) from `GET /version`.
- The fake API serves the new fields, parameters and `GET /version`. Its verdicts say
  `Unknown` for a run that rated nothing, its endpoints come in the Hosts order, and the
  `timeshift` of its HTTP packets is in milliseconds, as the API sends it (`0.75` is now
  `750`; read `timeshift_seconds` for seconds).

### Changed

- `auto_select_environment` of `create_sandbox_submission()`, `analyze_artifact()` and
  `create_url_download_submission()` is `bool | None` and defaults to `None`, which sends
  nothing. Since Threat.Zone v3.9.5 the server auto-selects the environment by default, so a
  call without the argument now runs on the environment of the file type. Pass `False` to
  start from the plan's default OS. The SDK now sends `False` when you pass it; before, it
  left the field out, so the server default applied.
- `VerdictTier` adds `Unknown`. Since Threat.Zone v3.9.5, `tier` of `get_verdict()` and of
  `dynamic_verdict` is `Unknown`, not `Not Measured`, for a run that rated nothing, also for
  reports stored before. Code that compares `tier` with `"Not Measured"` must accept
  `"Unknown"`.
- A mail submitted through the API is an `email_file` artifact, not `sample`, since
  Threat.Zone v3.9.5, and its attachments are `email_attachment`, not
  `compressed_file_entry`. `ArtifactType` already lists both values. Code that finds the
  submitted mail by `type == "sample"` must accept `email_file`.
- Overview rows of `get_indicators()` have a stable `id` since Threat.Zone v3.9.0, and
  `ScoreContributor.indicator_id` is set for them. Tell overview rows apart by `source`.
- `get_network_endpoints()` lists the endpoints in the Hosts order of the report by default
  since Threat.Zone v3.9.0. Pass `sort="default"` for the order of before.
- The `download_iocs()` docstring describes the export of the IoC rows of v3.9.0.
- `ModuleInfo.module_id`, `UrlScoreBrowserSnapshot.job_id` and
  `UrlAnalysisBrowserSection.job_id` are now `str | None`, so type checkers see them as
  optional. The v3.9.5 API marks them deprecated and its documented responses leave the two
  `job_id`s out. Reading them, and `AiReport.job_id` and `AiReportPending.job_id`, raises a
  `DeprecationWarning` (see Deprecated).

### Deprecated

- `get_annotations()`, `pin_evidence()`, `unpin_evidence()` and `set_note()`, on the sync and
  the async client. The Threat.Zone API removed their routes (`/submissions/{uuid}/annotations`)
  on 2026-10-19, so every call fails with `NotFoundError`. Each call now raises a
  `DeprecationWarning`. The methods and the `Annotations`, `AnnotationPin`, `AnnotationNote`
  and `AnnotationPinKind` types are removed in SDK 2.0.
- The API removes these fields in its next release: `ModuleInfo.module_id` (read
  `module_name`), `AiReport.job_id`, `AiReportPending.job_id`, `UrlScoreBrowserSnapshot.job_id`
  and `UrlAnalysisBrowserSection.job_id` (read `revision`). They are optional now, so a
  response without them parses.

## [1.2.0] - 2026-11-19

### Added

- `create_sandbox_submission()`, `create_static_submission()` and `create_cdr_submission()`
  send an `Idempotency-Key` header: a new UUID4 per call, or the `idempotency_key=` you pass.
  An SDK error raised by these calls carries the key as `idempotency_key`. Pass that key to
  send the submission again after a timeout or a server error. If the first request
  succeeded, the server returns its submission instead of creating a second one. If the
  first request failed, the server runs the new one.
- `SubmissionInProgressError`, a `ReportUnavailableError`, is raised for
  `409 IDEMPOTENCY_IN_PROGRESS`: a submission with the same key is still running.
- A transport failure of these calls that the SDK did not map before, such as a response the
  server dropped, raises `ConnectionError` carrying the key.
- `analyze_artifact(uuid, artifact_id, ...)` submits a stored artifact of a submission for
  sandbox analysis (`POST /submissions/{uuid}/artifacts/{artifact_id}/analyze`). It takes the
  options of `create_sandbox_submission()` and returns `SubmissionCreated`.
- `create_url_download_submission(url, ...)` fetches a file from a URL on the server and
  submits it for sandbox analysis (`POST /submissions/url_download`, `mode: "submit"`). It
  accepts `archive_password` and the sandbox options, and returns `UrlDownloadSubmission`.
- `download_url(url)` fetches a file from a URL on the server and returns it in an AES-256
  ZIP with the password `infected` (`mode: "return"`). The result is a streamed
  `UrlDownloadFile` (`AsyncUrlDownloadFile` on the async client) with the file facts from the
  response headers: `file_name`, `detected_type`, `mimetype`, `file_size`, `sha256`,
  `final_url` and `tls_error`.
- `UrlAnalysisResponse.downloaded_files` (`UrlAnalysisDownloadedFile`) lists the files that
  the browser downloaded. `state`, `initiator` and `limit_reason` accept new server values.
- `UrlAnalysisResponse.score_state` (`scored`, `failed`, `not_scored`),
  `UrlAnalysisResponse.browser_snapshot` (`UrlAnalysisBrowserSnapshot`),
  `UrlAnalysisCompleteness.browser_collection_note`, `UrlScoreIndicator.checked_url` and
  `UrlAnalysisThreatAnalysis.url_results` (`UrlAnalysisUrlResult`,
  `UrlAnalysisNavigationContext`, `UrlAnalysisNavigationSslCertificate`). Every new field is
  `None` or empty when an older server omits it.
- `PlanPermissions.url_download` (default `False`).
- `UrlFetchError` for the codes `URL_TARGET_NOT_ALLOWED`, `URL_HOST_UNRESOLVABLE`,
  `URL_TOO_MANY_REDIRECTS`, `URL_DID_NOT_RETURN_A_FILE`, `URL_FETCH_TIMEOUT` and
  `URL_FETCH_FAILED`, with `details`. `FileTooLargeError` for `413 FILE_TOO_LARGE`, with
  `max_bytes`. `ArtifactNotAnalyzableError` (subclass of `BadRequestError`) for
  `400 ARTIFACT_NOT_ANALYZABLE`.
- The fake API supports `analyze_artifact()`, `create_url_download_submission()` and
  `download_url()`, and its URL report lists downloaded files.
- `UrlScoreIndicator.evidence` (`UrlScoreEvidenceFact`: `kind`, `label`, `value`, `ref`) and
  `UrlScoreIndicator.evidence_total` give the facts that explain an indicator.
  `UrlScoreEvidenceRef.label` gives a short display label. The three fields are `None` on older
  explanations and older servers. `UrlScoreExplanation.schema_version` stays an integer.
- `stop_url_analysis_session(uuid)` ends the running interactive browser session now
  (`POST /submissions/{uuid}/url-analysis/session/stop`). The browser report is built from what
  the browser collected so far. It returns `UrlAnalysisSessionStop` (`message`, `expires_at`,
  `already_ending`). `already_ending` is `True` when the session was already ending, so a
  second call and a race with the natural expiry both succeed. A session that has not reached
  its browser yet raises `ReportUnavailableError` with `code == "SESSION_NOT_RUNNING"`. No
  session raises `NotFoundError` with `code == "SESSION_NOT_FOUND"`.
- `UrlAnalysisSession.stop_requested_at` (Unix milliseconds of the stop request) and
  `UrlAnalysisSession.queue_reason` (`UrlAnalysisSessionQueueReason`: `workspace_queue`,
  `cluster_capacity`, or a new value). `queue_reason` tells why a `queued` session waits. A
  `cluster_capacity` session has `queue_position=None`. Both fields are `None` when an older
  server omits them.
- `ApiErrorCode` adds `SESSION_NOT_RUNNING`.
- The fake API supports `stop_url_analysis_session()`. Its session state reports
  `stop_requested_at` and `queue_reason`.
- `SubmissionListItem.source_url` reads the `sourceUrl` field of the deprecated v2 list. The v1
  list sends the source URL of a fetched file in `url`. `url` is `None` for an upload.
- The score explanation of the fake API returns evidence facts and evidence labels.
- Fields that the API already sends and the SDK dropped: `Submission.finalized`, `IoC.tier`
  (`IoCTier`: `ioc` or `strings`), `IoC.ports`, `BehavioursResponse.total_exact`,
  `KillchainDroppedFile.guest_size`, `OverviewSummary.behavior_event_count_available`,
  `SummaryNetwork.exfil_request_count` / `windows_background_count` /
  `host_app_background_count`, `NetworkSummary.host_app_background_count`,
  `NetworkSourceCounts.host_app_background`, `Indicator.url_analysis`
  (`IndicatorUrlAnalysis`), `UrlAnalysisResponse.privacy_context` /
  `privacy_provisional` / `privacy_unavailable_reason`,
  `UrlAnalysisSession.recording_started_at`, `UrlScoreIndicator.level` / `artifact_ids`,
  `UrlScoreAggregation.band_adjustment` / `exempt_points` and
  `UrlAnalysisImpersonationTarget.display_name` / `evidence`. Each is `None` (or empty) on
  older servers.
- `get_iocs(uuid, tier=...)` filters by tier: `ioc`, `strings` or `all` (the server
  default). Servers before the release that adds IoC tiers reject `tier` with
  `BadRequestError`; Recipe 1 and the README then read the list without it. The fake API
  supports the filter and sends `tier` and `finalized`.
- A parity test parses recorded staging responses of five runs (shape only) and fails on
  every key that a model drops.

### Fixed

- `get_dns_queries()` no longer raises `ValidationError` on a query whose record type the
  sensor did not record. The API sends `type: "-"` for it. `DnsRecordType` now accepts any
  string, and `DnsQuery.type` is optional.

### Changed

- The SDK needs `pydantic>=2.7` (for deprecated fields).
- `IndicatorRelated.signal_id`, `VerdictDecisive.source` and `RunNote.code` are optional, so
  a response without them parses. Every deprecated field below is optional too.
- `NetworkSubmissionOnlyAlerts.scope` and `.source` are now `str | None` (default `None`).
  The server sends one analyst sentence for each, or `null`, in place of the codes
  `submission_unattributed` and `pinned_offline_eve`. The SDK no longer fails to parse
  `get_network_summary()` when either is `null`. Do not match on their text; it can change.
- `KillchainInventoryCoverage.source_error` is documented as one analyst sentence or `None`
  (for example "Not available because the file capture folder was missing"), which is what
  the server sends. `KillchainInventorySourceError` is now `str` and no longer lists codes
  such as `sidecar_dir_missing`; parsing is unchanged.

### Deprecated

- `UrlAnalysisResponse.extracted_file`: never populated; always `None`. Use
  `downloaded_files`.
- `UrlAnalysisIpInfo.threat_status`: no source writes it.
- The API removes these fields in its next release. Reading one now raises a
  `DeprecationWarning`; docs/TYPES.md lists what to read instead:
  `Indicator.rule_source`, `score_factors`, `score_result`, `score_cap`, `finding_source`,
  `author`, `score_maximum`; `MitreTechniqueUsage.score_maximum`;
  `IndicatorRelated.signal_id`; `VerdictDecisive.source`;
  `Verdict.format`; `ScoreBreakdown.deciding_layer`; `IoC.raw_type`;
  `KillchainDroppedFile.raw_path`, `path_authority`, `path_authority_reason`,
  `source_actor_bound`, `capture_closed`; `KillchainInventoryCoverage.counts`;
  `KillchainProcess.tid`, `Process.tid`, `ProcessTreeNode.tid`;
  `Artifact.process_attribution`; `NetworkEndpoint.max_alert_severity`;
  `NetworkThreat.metadata`; `SubmissionOverviewJobs.completed`;
  `UrlAnalysisResponse.job_id`, `verdict_provenance`, `extracted_file`;
  `UrlAnalysisBrowserSnapshot.job_id`, `revision`; `UrlAnalysisIpInfo.threat_status`;
  `UrlScoreExplanation.schema_version`, `scoring_version`, `pass_`;
  `UrlScoreIndicator.original_rule_score`, `weighted_points`, `suppressed_by`.

### Removed

- `get_previous_run()` and `compare_runs()`, with `PreviousRun`, `RunComparison`,
  `CompareDetection`, `CompareDetectionDiff`, `CompareTechniqueDiff`, `CompareIoc`,
  `CompareIocDiff`, `CompareDroppedFile` and `CompareDroppedFileDiff`. The API removed
  `GET /submissions/{uuid}/previous-run` and `GET /submissions/{uuid}/compare/{otherUuid}`;
  both return 404. The fake API no longer serves them.
- `get_url_analysis_similar_pages()`, with `UrlSimilarPages`, `UrlSimilarPage`,
  `UrlSimilarPageDimension`, `FakeThreatZoneAPI.register_similar_page()` and the
  `seed_similar_pages` scenario. The API removed
  `GET /submissions/{uuid}/url-analysis/similar-pages` before an SDK release shipped it.

## 1.1.4

### Added

- Public API fields of the 2026-10-19 release. Every new field is `None` when an older server
  omits it:
  - `Connection.connect_outcome` (`ConnectOutcome`: `established`, `no_response`, `refused`,
    `not_captured`), `DnsQuery.answered`, and `timeshift_seconds` on `DnsQuery`, `Connection`
    and `NetworkThreat`.
  - `NetworkEndpoint.max_alert_severity_level` (`1` high to `4` info).
  - `MitreResponse.attack_version` and `MitreResponse.domain` (`AttackDomain`),
    `MitreTechniqueUsage.attempted`, `Indicator.attempted_attack_codes` and `Indicator.source`.
  - `SubmissionListItem.url`, `ReportStatus.metafield_values` (`MetafieldValue`) and
    `ReportStatus.execution_duration_seconds`.
  - `PlanInfo.starts_at`, `PlanInfo.ends_at`, `ModuleInfo.starts_at`, `ModuleInfo.ends_at`
    and `FileLimits.file_size_bytes`.
  - `SyscallSearchResult.retry_after_seconds`.
- `APIError.code` holds the error code of every HTTP error, for example `WORKSPACE_INACTIVE`
  (402) or `PLAN_API_ACCESS_DENIED` (403). `BadRequestError.field` gives `details.field`.
- `ServiceUnavailableError` (503, subclass of `InternalServerError`) with `retry_after`.
  `QuotaUnavailableError` is now its subclass.
- `BehaviourIndexBuildingError` for `503 BEHAVIOUR_INDEX_BUILDING`. It is a subclass of
  `BehaviourIndexingError` and of `ServiceUnavailableError`.
- `ApiErrorCode` adds `WORKSPACE_INACTIVE`, `PLAN_API_ACCESS_DENIED` and
  `BEHAVIOUR_INDEX_BUILDING`. `DnsStatus` adds `UNKNOWN` and accepts any other string.
- `list_envelope=True` on `ThreatZone` and `AsyncThreatZone` sends `envelope=1` to every list
  route. The methods return the same types: the flat lists read `items` and take
  `total_count` from the envelope, and the list models add `page_size` and `next` (new base
  model `ListEnvelopeFields`; new generic model `ListEnvelope`). The default is `False`,
  because servers before the 2026-10-19 Public API reject the parameter. The fake API
  supports the envelope.
- `search_by_sha256()` returns a `TotalCountList[Submission]`. `total_count` is the number of
  matching submissions on all pages (`X-Total-Count`).
- `get_network_exfil_requests()` accepts `attribution=[...]`.

- Network rows (`DnsQuery`, `HttpRequest`, `Connection`, `NetworkThreat`) add `attribution`,
  `attribution_reason`, `process_id` and `process_image` (new base model `NetworkRowSource`,
  new type `NetworkAttribution`). `DnsQuery` adds `status_text`. `NetworkSummary` adds
  `windows_background_count`. The network list methods accept `attribution=[...]`; when it is
  unset, the server omits `windows_background` rows. Every new field is `None` when an older
  server omits it, and existing fields do not change.
- `Indicator.summary` (`str | None`) carries the one-sentence analyst summary of Windows V2 schema 2.1 rows. It is `None` on legacy rows and when an older server omits it. On rows with a summary, `Indicator.description` holds the long analyst text.
- `Indicator.score_maximum` (`10` legacy, `100` Windows V2) gives the scale of `Indicator.score`.
- `NetworkSummary` adds `counts_available`, `availability` (new `NetworkAvailability` model
  with `state`, `reason`, `coverage`) and `source_scope`. `DnsQuery`, `HttpRequest`,
  `Connection` and `NetworkThreat` add `source_scope`. Legacy reports send `counts_available=True`, `availability=None` and `source_scope=None`. Every new field is `None` when an older server omits it. Enum-like fields accept unknown values, so a new server value does not fail the call.
  `SummaryNetwork` (`OverviewSummary.network`) adds the same three fields.
  The `X-Network-Evidence-Availability` header of the list endpoints is not exposed. Use
  `get_network_summary().availability`.
- `create_url_submission()` accepts `metafields` and `configurations`. Use
  `metafields={"timeout": ..., "device_preset": ...}` to set the interactive session
  duration and the emulated device. Use
  `configurations={"networkConfig": ..., "sessionDurationSeconds": ...}` to select an
  egress profile and the session duration (30-600 seconds).
- `get_url_analysis_session(uuid)` returns the interactive browser session state and the
  viewer link as a `UrlAnalysisSession`.
- `start_url_analysis_session(uuid)` opens a session on an existing URL submission.
- `restart_url_analysis_session(uuid)` ends the current session and starts a clean one
  with the same device and network choice.
- `restart_url_analysis(uuid)` re-runs a completed or errored URL-analysis report.
- `get_device_presets()` lists the selectable browser device presets as
  `DevicePresetOption` values.
- `list_media_files()` and `get_media_file()` accept `source="dynamic"` or
  `source="url_analysis"`. The parameter is omitted from the request when unset.
- `MediaFile.kind` reports `"video"`, `"screenshot"`, or `None`.
- `UrlAnalysisResponse` carries the scoring fields: `threat_score`,
  `risk_level`, `privacy_score`, `privacy_risk_level`, `privacy_breakdown`,
  `verdict_provenance`, `impersonation_target`, `completeness`, `intel_detections`,
  `metafields`, and `scored_at`. Each is `None` or empty until scoring finishes.
- New types: `Message`, `DevicePresetOption`, `UrlAnalysisSession`,
  `UrlAnalysisSessionConfig`, `UrlAnalysisPrivacyFactor`, `UrlAnalysisVerdictProvenance`,
  `UrlAnalysisImpersonationTarget`, `UrlAnalysisCompleteness`, and
  `UrlAnalysisIntelDetection`.
- The bundled `FakeThreatZoneAPI` serves the session, restart, and device-preset routes,
  and returns the extended URL-analysis report. The new
  `scenarios.seed_interactive_url_session()` seeds a submission with a running session.
- `Indicator` adds `why_matched` and `in_verdict_chain`. `Artifact` adds
  `process_attribution`. `SyscallsResponse` adds `page`, `limit` and `total_pages`.
  `FileInfo` adds `declared_extension`, `real_extension` and `is_mimetype_mismatched`.
  `Tag` adds `origin` (new type `TagOrigin`). `NetworkSummary` adds `exfil_request_count`.
  `NetworkThreat` adds `capture` (new type `NetworkThreatCapture`). The API already sends
  these fields. Every new field is `None` when an older server omits it.
- `get_network_exfil_requests(uuid, *, limit, skip)` returns the chat bot and webhook
  requests of the decrypted HTTPS capture as `NetworkExfilRequest` values.
  `masked_target` holds the full bot token or webhook secret as sent.
- `search_by_sha256(sha256, *, page, limit)` reads more than the first page. Without the
  parameters, the server returns the first 20 rows, as before. The SDK omits unset
  parameters.
- `download_stix_report(uuid)` downloads the STIX 2.1 bundle.
- `get_pdf_report_status(uuid)` returns a `PdfReportStatus` (`status`, `message`,
  `retry_after_seconds`).
- `download_pdf_report(uuid, *, wait=True, timeout=600, poll_interval=None)` downloads the
  PDF report. With `wait=True` it polls `get_pdf_report_status()` until the status is
  `ready`, and raises `PdfReportPendingError` after `timeout` seconds. With `wait=False` it
  raises `PdfReportPendingError` when the server answers 202.
- `get_ai_report(uuid)` returns the AI analyst report as an `AiReport`, or an
  `AiReportPending` when the server answers 202. New AI report types: `AiReportContent`,
  `AiReportSummary`, `AiReportClassification`, `AiReportFamily`, `AiReportIoc`,
  `AiReportTechnique`, `AiReportAttackFlow`, `AiReportFlowNode`, `AiReportFlowEdge`,
  `AiReportNarrative`, `AiReportScreenshot`, `AiReportEngineAgreement`,
  `AiReportRecommendation`, `AiReportIocReview`, `AiReportIocCandidate`,
  `AiReportIocReviewSummary` and `AiReportEvidence`.
- New exception: `PdfReportPendingError` (HTTP 202, `retry_after`).
- The docstrings of `download_html_report()` and `download_pdf_report()` state that the
  report shows the pinned evidence of the caller workspace. The docstrings of
  `start_url_analysis_session()` and `restart_url_analysis_session()` state that the server
  returns 409 when the URL report is in `error`.
- The bundled `FakeThreatZoneAPI` serves the exfil-request, AI report, STIX and PDF routes,
  pages the SHA-256 search, and returns the new fields.
- `Submission.score_breakdown` (new types `ScoreBreakdown`, `ScoreContributor` and
  `ScoreLayer`) explains the submission score: `deciding_layer`, `verdict`, `score`, `cap`,
  `contributors` and `what_would_change`. Only `get_submission()` sends it. The contributor
  titles and the `what_would_change` sentences can change between releases. Do not parse
  them; match on `indicator_id`.
- `Submission.score` from `get_submission()` is the live score that the web UI shows. A pure
  URL submission returns `None` until the final URL verdict.
- `get_submission()` adds `overview.duration` (the longest report run time in seconds),
  `file.history` (new type `FileHistory` with `filenames` and `last_received_at`) and
  `reports[].metafields` (the analysis options as the web UI shows them).
- `Tag.author` (new type `TagAuthor`: `system`, `user`, or a new value) tells who added
  the tag.
- Every new field is `None` when an older server omits it, and on routes that do not send
  it (`list_submissions()`, `search_by_sha256()`).
- The bundled `FakeThreatZoneAPI` returns these fields on `GET /submissions/{uuid}` only.
  `scenarios.seed_malicious_pe()` seeds a score breakdown, a file name history and report
  metafields.
- `regenerate_ai_report(uuid)` queues a new AI analyst report and returns an
  `AiReportRegenerateResult` (`status == "queued"`, `message`). The result is an
  `AiReportPending`. Poll `get_ai_report()` for the new report. The caller must be the
  submitter or a workspace admin, the plan must have the `aiReport` permission, and the
  analysis score must be final. A 409 raises `ReportUnavailableError` with
  `code == "AI_REPORT_NOT_FINALIZED"` or `"AI_REPORT_IN_PROGRESS"`. A used daily quota raises
  `RateLimitError`; `retry_after` gives the seconds until 00:00 UTC.
- `AiReport` adds `reason` (new type `AiReportQueueReason`: `finalized`, `regenerate`,
  `stale_refresh`), `error` (new type `AiReportError` with only `code`, new type
  `AiReportErrorCode`) and `analysis_finalized`. The API never returns the platform error
  text. `AiReportIocReviewSummary.reviewed_by_model` is `None` on reports generated before the
  platform recorded the count.
- `get_user_info()` adds `LimitsCount.ai_report_count`, `LimitsCount.ai_report_resets_at`,
  `SubmissionLimits.ai_report_limit` and `PlanInfo.permissions` (new type `PlanPermissions`:
  `download_sample`, `html_report`, `stix_report`, `pdf_report`, `download_report`,
  `ai_report`). `UserInfo.plan_permissions` and `UserInfo.ai_report_resets_at` are shortcuts.
  Every new field is `None` when an older server omits it.
- The bundled `FakeThreatZoneAPI` serves `POST /submissions/{uuid}/ai-report/regenerate`. It
  returns 409 `AI_REPORT_NOT_FINALIZED` before the analysis completes. After a regenerate, the
  next `get_ai_report()` returns `queued`, and the read after that returns the report with
  `reason == "regenerate"`. `GET /me` returns the AI report quota and the plan permissions.
- `Indicator` adds the Windows V2 fields `pid_gens`, `rule_source`, `what_happened`,
  `why_it_matters`, `why_this_tier`, `not_observed`, `outcome`, `score_note`,
  `score_factors`, `score_result`, `score_cap`, `related`, `actor`, `target`, `t_offset_s`,
  `span_s` and `occurrences`. New types: `IndicatorRelated`, `IndicatorRelatedActor`,
  `IndicatorActor` and `IndicatorTarget`. `related` is not cut. The `score_note` text can
  change; read `score_factors`, `score_result` and `score_cap` for machine use.
- Overview rows of `get_indicators()` (rows with an empty `id`) add `finding_source`,
  `artifacts` and `dynamic_indicator_id`. `finding_source` has the same value as
  `category[0]` on these rows.
- `IoC.raw_type` holds the type text as the extractor stored it, before the server maps it to
  `type`.
- `Artifact` adds `analysis_status` (new type `ArtifactAnalysisStatus`), `analysis_trigger`
  (new type `ArtifactAnalysisTrigger`), `analysis_reason` and `download_link`.
- `get_artifacts(uuid, *, source=None)` returns only the artifacts with the given stored
  source value (new type `ArtifactSource`). An unknown value raises `BadRequestError`. The
  SDK omits the parameter when it is unset.
- `get_artifact_jobs(uuid, artifact_id)` returns the engine analysis jobs of an artifact as a
  list of `ArtifactJob` (`engine_type`, `status`, `error_code`), oldest first. New types:
  `ArtifactJobEngineType`, `ArtifactJobStatus` and `ArtifactJobErrorCode`. The API returns
  only a fixed error code, never the platform error text. An artifact of another submission
  raises `NotFoundError` (`ARTIFACT_NOT_FOUND`).
- Every new field is `None` when an older server omits it. Enum-like fields accept unknown
  values, so a new server value does not fail the call.
- The bundled `FakeThreatZoneAPI` serves `GET /submissions/{uuid}/artifacts/{artifactId}/jobs`,
  applies the `source` filter of `GET /submissions/{uuid}/artifacts`, and returns the new
  indicator, IoC and artifact fields. `scenarios.seed_malicious_pe()` seeds an IoC stored as
  `IP`, which the fake returns as `type == "ip"` and `raw_type == "IP"`.
- `MitreResponse.items` (`list[MitreTechniqueUsage] | None`) has one entry for each matched
  technique that is in the ATT&CK catalog of the platform, sorted by `technique_id`. New type
  `MitreTechniqueUsage` gives `technique_id`, `name`, `tactic_ids`, `score` (0 to 100),
  `score_maximum` (always `100`), `in_verdict_chain` and `indicator_ids` (`Indicator.id`
  values). A code that is not in the catalog is in `techniques` but not in `items`, so `items`
  can be shorter than `techniques`. `items` is `None` when an older server omits it.
- `Process` adds `pid_gen`, `origin` (new type `ProcessOrigin`: `sample`, `shell`, or a new
  value), `image`, `method`, `timestamp` and `exit_timestamp` (unix seconds, `float`).
  `ProcessTreeNode` adds `pid_gen`, `origin` and `cwd`. `(pid, pid_gen)` identifies one
  process when the OS reuses a pid; the server gives each incarnation its own tree node.
- `BehaviourEvent` adds `pid_gen` and `subject` (the object the event acted on, as the web UI
  shows it). `BehavioursResponse` adds `sorted_by` (new type `BehaviourPageOrder`) and
  `many_processes_match`.
- `get_behaviours()` accepts `event_ids` and the index filters `pids`, `parent_pids`, `types`,
  `operations`, `statuses`, `process_name_contains`, `from_timestamp`, `to_timestamp`,
  `syscall_line_from`, `syscall_line_to`, `text`, `fields` (sent as `field.<key>`, new type
  `BehaviourFieldFilterKey`) and `sort` (new type `BehaviourEventSort`). All are keyword-only
  and the SDK omits unset values. A call without the new parameters sends the same request
  as before.
- `get_behaviour_summary(uuid)` returns a `BehaviourSummary` (new types `BehaviourValueCount`,
  `BehaviourProcessCount` and `BehaviourExit`). `get_behaviour_facets(uuid, field, *,
  contains=None, first=None, ...)` returns a `BehaviourFacets` (new type
  `BehaviourFacetField`) and accepts the same filters as `get_behaviours()`, without `text`.
- `SyscallsResponse.first_line` gives the line number of `items[0]`.
  `search_syscalls(uuid, *, query, pids=None, failed_only=None, apis=None, after_line=None,
  limit=None)` returns a `SyscallSearchResult` (new type `SyscallSearchLine`).
- `download_behaviour(uuid)` and `download_syscalls(uuid)` stream the raw `behaviour.json` and
  `syscalls.txt` files. Both need the `downloadReport` plan permission.
- New exceptions: `BehaviourIndexingError` (409 `BEHAVIOUR_INDEXING`, subclass of
  `ReportUnavailableError`, `retry_after`), `BehaviourTooLargeError` (413
  `BEHAVIOUR_TOO_LARGE`, `size_bytes`, `max_bytes`, `download_route`) and
  `BehaviourUnreadableError` (502 `BEHAVIOUR_UNREADABLE`, subclass of
  `InternalServerError`). `ApiErrorCode` adds the three codes. The behaviour index routes and
  the index parameters raise `BehaviourIndexingError` when the index is not ready; the public
  API never builds the index.
- `get_behaviour_summary()`, `get_behaviour_facets()` and `search_syscalls()` are heavy routes
  with a per-token request limit. Above the limit they raise `RateLimitError`.
  `RateLimitError.retry_after` reads the `Retry-After` header and, when the header is absent,
  the `retryAfter` body field.
- The bundled `FakeThreatZoneAPI` serves the summary, facet, syscall search and raw download
  routes, applies the behaviour index filters, and returns the new process, behaviour and
  syscall fields. `mark_behaviour_index_missing(uuid)` makes the index routes return 409
  `BEHAVIOUR_INDEXING`. `deny_download_report(uuid)` makes the raw downloads return 403. The
  fake run has a second behaviour event and Windows-style syscall lines.
- `get_killchain(uuid)` returns the kill chain timeline of the dynamic analysis as a
  `Killchain`: `dump_collector_active`, `artifact_inventory_coverage`, `created_processes`,
  `dropped_files` and `mem_dumps`. New types: `KillchainProcess`, `KillchainDroppedFileGroup`,
  `KillchainDroppedFile`, `KillchainMemoryDumpGroup`, `KillchainMemoryRegion`,
  `KillchainMemoryDump`, `KillchainInventoryCoverage`, `KillchainCoverageCount`,
  `KillchainPathAuthority`, `KillchainFileRetention` and `KillchainInventorySourceError`.
  Each file has an `artifact_id` instead of a download link. Download the file with
  `download_artifact(uuid, artifact_id)`. `artifact_id` is `None` when no stored artifact of
  the current analysis exists for the file. The route is a heavy route; above the per-token
  limit it raises `RateLimitError`. A missing dynamic report raises `ReportUnavailableError`.
- The bundled `FakeThreatZoneAPI` serves `GET /submissions/{uuid}/killchain`. The dropped file
  links to the first seeded artifact; the memory dump has no stored artifact.
- `Connection` adds `source_ip`, `source_port`, `ptr_domain` and the live network sensor
  fields `app_proto`, `hostname`, `pkts_to_server`, `pkts_to_client`, `bytes_to_server`,
  `bytes_to_client`, `packets_total` and `packets_omitted`. `ptr_domain` is the reverse DNS
  name of `destination_ip`; `domain` stays the best host name. `NetworkThreat` adds
  `source_ip`, `source_port` and `severity_level` (new type `NetworkThreatSeverityLevel`,
  `1` is the highest). Every new field is `None` for rows of older reports and when an older
  server omits it.
- `NetworkSummary` adds `https_pcap_available`, `has_https_inspection`,
  `unattributed_pcap_available`, `attribution_counts` (new types `NetworkAttributionCounts`,
  `NetworkSourceCounts`), `unattributed_counts` (new type `NetworkUnattributedCounts`) and
  `submission_only_alerts` (new types `NetworkSubmissionOnlyAlerts`,
  `NetworkSubmissionOnlyAlertRow`). Every new field is `None` when an older server omits it.
- `get_http_request_packets(uuid, request_id)` returns the stored request and response pairs
  of one HTTP row as `NetworkHttpPackets`. `get_tcp_connection_packets(uuid, connection_id)`
  and `get_udp_connection_packets(uuid, connection_id)` return the stored packets of one
  connection as `NetworkFlowPackets`. `NetworkPacketData.data` holds the payload as `bytes`,
  decoded from base64, with the `sha256`, `md5`, `sha1` and `ssdeep` hashes and `trimmed`.
  The payloads are not masked. A row ID of another submission raises `NotFoundError`
  (`NETWORK_ROW_NOT_FOUND`, added to `ApiErrorCode`).
- `get_network_endpoints(uuid, *, attribution, limit)` returns the network map endpoints as
  `NetworkEndpoints`. `get_network_host_flows(uuid, host, *, attribution, first, after)`
  returns one page of the flows, totals and alert groups of one endpoint as
  `NetworkHostFlows`. The SDK percent-encodes `host`. Both are heavy routes; above the
  per-token limit they raise `RateLimitError`.
- `download_https_pcap(uuid)` downloads the HTTPS inspection capture with the decrypted
  HTTPS traffic. The plan needs the `downloadReport` permission; without it the call raises
  `PermissionDeniedError`.
- The network list methods (`get_dns_queries`, `get_http_requests`, `get_tcp_connections`,
  `get_udp_connections`, `get_network_threats`, `get_network_exfil_requests`) return a
  `TotalCountList`. It is a `list` subclass, so existing code does not change.
  `total_count` is the `X-Total-Count` header: the rows that match the request without
  `skip` and `limit`. It is `None` when an older server does not send the header.
- The bundled `FakeThreatZoneAPI` serves the packet, endpoint, host flow and HTTPS capture
  routes, pages the network lists with `limit` and `skip`, and sends `X-Total-Count`.
  `mark_https_pcap_missing(uuid)` makes the HTTPS capture download return 404.
- `StaticScanFileInfo` adds `real_filename` and `real_sha256` from the NSRL (National
  Software Reference Library) check. Both are `None` when the engine did not record a value.
- `StaticScanResponse.one_note_embedded_files` returns the `oneNoteEmbeddedFiles` entries of
  an `onenote` report as `StaticScanOneNoteEmbeddedFile` values (common embedded-file fields
  plus `extension`, `identity`, `filesize`, `entropy`, `last_modified_time`,
  `embedded_file_name` and `source_filepath`). The raw list stays in `.model_extra`.
- `CdrSanitizedFileInfoDetail` adds `count`, `sha256` (`list[str] | None`), `description`,
  `file_name` and nested `details` (same shape). `action` is `CdrAction` (`removed`,
  `sanitized`, `skipped`, or a new value).
- `get_static_scan_string_facts(uuid)` returns the observables and facts of the extracted
  strings as `StringFacts` (new types `StringObservable`, `StringObservableKind` and
  `StringFact`). `value`, `display` and `source` always hold the full text. `secret` is a
  label for filters only. The SDK does not mask, cut or hide secret values.
- `get_static_scan_strings_page(uuid, *, start=None, end=None, search=None)` returns one
  window of the extracted strings as `StringsPage` (new type `StringItem`). The server filters
  by `search` first and then applies the window. `end - start` must be 1000 or less. The SDK
  omits unset parameters. Both string routes are heavy routes; above the per-token limit they
  raise `RateLimitError`.
- The bundled `FakeThreatZoneAPI` serves the string facts and strings window routes, applies
  the window and search rules, and returns the NSRL fields and nested CDR details.

- `UrlAnalysisResponse.job_id` identifies the URL analysis run. A restart starts a new run
  with a new `job_id`. `UrlAnalysisSessionConfig` adds `network_config_source` (`submit`,
  `admin-default`, or a new value) and `network_config_name`. All three are `None` on older
  servers.
- `get_url_analysis_indicators(uuid)` returns the URL score explanation as
  `UrlAnalysisIndicators` (new types `UrlScoreExplanation`, `UrlScoreIndicator`,
  `UrlScoreEvidenceRef`, `UrlScoreAggregation`, `UrlScoreReputationCredit`,
  `UrlScoreVerdictAdjustment` and `UrlScoreBrowserSnapshot`). All plans can use it.
- `get_url_analysis_indicator_evidence(uuid, indicator_id, reference_id, *, job_id=None,
  scored_at=None)` returns one evidence item as `UrlAnalysisIndicatorEvidence`. When
  `job_id` or `scored_at` is `None`, the SDK reads the explanation first and uses the
  snapshot values.
- `get_url_analysis_browser_section(uuid, section)` returns one approved browser section as
  `UrlAnalysisBrowserSection`: `overview`, `findings`, `tls` or `network-summary`. The API
  never returns cookies, full network entries, or request and response bodies.
- `ApiErrorCode` adds `URL_SCORE_EVIDENCE_NOT_FOUND`, `URL_BROWSER_SECTION_NOT_FOUND` and
  `URL_BROWSER_SECTION_UNAVAILABLE`.
- The bundled `FakeThreatZoneAPI` serves the URL score explanation, evidence and browser
  section routes, and returns the run `jobId` and the network configuration source and name.
- `download_iocs(uuid, *, format)` downloads the IP, domain, URL and SHA-256 indicators of a
  submission as one file. `format` is `IocExportFormat`: `csv`, `text`, `stix` (STIX 2.1
  bundle) or `misp` (MISP event JSON). `stix` and `misp` need the `stixReport` plan
  permission; without it the call raises `PermissionDeniedError`. The file has no grade field
  and the values are not masked. The server reads at most the first 50,000 IoC records.
- `get_verdict(uuid)` returns the Windows V2 verdict with its narrative and story as a
  `Verdict`. New types: `VerdictNarrative`, `VerdictSequenceEntry`, `VerdictDecisive`,
  `VerdictStory`, `VerdictStoryHeadline`, `VerdictStoryStep`, `VerdictStoryProcess`,
  `VerdictStoryPart`, `VerdictTier`, `VerdictStoryCategory` and `VerdictStoryPartType`. Every
  field is `None` for a legacy report.
- `get_run(uuid)` returns the run facts as `RunNotes`: `java_output` (`RunJavaOutput`, the
  full stored Java console text), `analysis_cut_short` (`RunAnalysisCutShort`,
  `RunUnfinishedTransfer`, `RunCutShortBasis`), `network_notes`, `submission_hints`,
  `run_notes` (`RunNote`) and `is_dump_collector_activated`. Both routes need a dynamic report
  and raise `ReportUnavailableError` without it.
- `get_annotations(uuid)` returns the evidence pins and the note of your workspace as
  `Annotations` (`AnnotationPin`, `AnnotationNote`, `AnnotationPinKind`).
  `pin_evidence(uuid, *, kind, ref, label)`, `unpin_evidence(uuid, pin_id)` and
  `set_note(uuid, text)` change them and return the full view. These are the first SDK
  methods that write data. Your workspace can annotate every submission that it can see, also
  a public submission of another workspace; the annotations stay in your workspace. A caller
  never reads or changes the annotations of another workspace. An empty note text removes the
  note.
- `get_previous_run(uuid)` returns the latest earlier run of the same sample or URL as
  `PreviousRun`. `compare_runs(uuid, other_uuid)` returns the detection, technique, IoC and
  dropped-file difference of two runs as `RunComparison` (`CompareDetectionDiff`,
  `CompareTechniqueDiff`, `CompareIocDiff`, `CompareDroppedFileDiff`, `CompareDetection`,
  `CompareIoc`, `CompareDroppedFile`). Each list holds at most 200 items; `added_total` and
  `removed_total` count the items before that cap.
- `search_by_sha256(sha256, *, page, limit, scope)` accepts `scope` (new type
  `SubmissionSearchScope`): `workspace` (the server default) or `public`. `public` returns
  only public submissions of all workspaces, also URL submissions whose downloaded payload has
  the SHA256. The SDK omits `scope` when it is `None`, so the request does not change.
- `ApiErrorCode` adds `FORBIDDEN`, `NOT_FOUND`, `ANNOTATION_PIN_LIMIT_REACHED` and
  `ANNOTATION_PIN_NOT_FOUND`.
- The bundled `FakeThreatZoneAPI` serves the verdict, run, annotation, previous-run, compare
  and IoC export routes, and applies the `scope` rule of the SHA-256 search. On these routes a
  private submission of another workspace returns 404 `NOT_FOUND`. New helpers:
  `register_previous_run(uuid, ...)` seeds an earlier run of the same sample, and
  `deny_stix_report(uuid)` makes the `stix` and `misp` exports return 403.
- `download_artifact_yara_rule(uuid, artifact_id)` downloads the generated YARA rule of one
  artifact (`{uuid}_{artifact_id}.yar`), as the "Generate YARA rule" window of the web UI
  shows it. The first request starts the generation and raises `YaraRulePendingError` with
  `retry_after`. The route needs no plan permission. An artifact of another submission raises
  `NotFoundError` (`ARTIFACT_NOT_FOUND`); a failed generation raises `NotFoundError`
  (`NOT_FOUND`).
- `get_behaviour_matches(uuid, texts)` returns the "find in events" counts of the web UI as
  `BehaviourMatches` (new type `BehaviourMatch`: `needle`, `count`, `first_event_id`,
  `samples`, `complete`, `scanned_rows`). The SDK sends each text as one `text` parameter, so
  a comma is part of the text. The route reads the behaviour index, raises
  `BehaviourIndexingError` when the index is not ready, and is a heavy route.
- `RateLimitError.code` holds the code of the `429` body: `RATE_LIMIT_EXCEEDED`,
  `SUBMISSION_LIMIT_EXCEEDED` or `AI_REPORT_QUOTA_EXCEEDED`. It is `None` when an older server
  omits the code.
- New exception: `QuotaUnavailableError` (503 `QUOTA_UNAVAILABLE`, subclass of
  `InternalServerError`, `code`, `retry_after`). The create methods and
  `restart_url_analysis()` raise it when the server cannot check the submission quota.
  Code that catches `InternalServerError` still catches it.
- `ApiErrorCode` adds the codes that the API declares: `LICENSE_INVALID`,
  `METHOD_NOT_ALLOWED`, `CONFLICT`, `QUOTA_UNAVAILABLE`, `SAMPLE_INDEX_UNAVAILABLE`,
  `SAMPLE_INDEX_ERROR`, `SESSION_SERVICE_UNAVAILABLE`, `SESSION_NOT_FOUND`,
  `AI_REPORT_NOT_FOUND`, `AI_REPORTS_DISABLED`, `AI_REPORT_NOT_FINALIZED`,
  `AI_REPORT_IN_PROGRESS`, `AI_REPORT_QUOTA_EXCEEDED` and `AI_REPORT_QUEUE_UNAVAILABLE`.
- The bundled `FakeThreatZoneAPI` serves the artifact YARA rule and behaviour match routes,
  and sends `items` on `GET /submissions/{uuid}/mitre` for the seeded techniques that are in a
  small built-in catalog. `rate_limit_heavy_routes(retry_after=60)` makes the heavy routes
  return 429 `RATE_LIMIT_EXCEEDED` with a `Retry-After` header, after the access, report and
  permission checks. `mark_quota_unavailable(retry_after=30)` makes the create routes and the
  URL analysis restart return 503 `QUOTA_UNAVAILABLE`. `reset()` ends both.

Every method above is mirrored on `AsyncThreatZone`.

### Changed

- Retries. A `POST` is never sent again after a read or write timeout, so an upload is not
  submitted twice; the `TimeoutError` says so. A connect failure, a connect timeout and a pool
  timeout are still retried for every method, because the request was not sent. `GET`, `PUT`
  and `DELETE` requests, also downloads, are retried on `429` and `503` after the
  `Retry-After` wait (or `1`, `2`, `4`... seconds without the header). A wait above 60 seconds
  is not retried; the error is raised at once. `max_retries` (default `2`) bounds every retry,
  also with `http_client=`; `max_retries=0` turns retries off.
- A download error keeps the error body, so the exception has `code` and the server message.
- README and recipes use `APIError.code` and the current error codes (`WORKSPACE_INACTIVE`,
  `PLAN_API_ACCESS_DENIED`, `BEHAVIOUR_INDEX_BUILDING`) and describe the retries and the list
  envelope.

- `retry_after` on `RateLimitError` and the `503` errors falls back to
  `details.retryAfterSeconds` when the header and the `retryAfter` body field are absent.
- The fake API (`threatzone.testing`) sends the new fields.
- `ApiErrorCode` no longer lists `SAMPLE_INDEX_UNAVAILABLE` and `SAMPLE_INDEX_ERROR`. The API
  never sent them.

- `ReportStatus.score`, `Indicator.score`, `UrlAnalysisResponse.threat_score`,
  `UrlAnalysisResponse.privacy_score` and `UrlAnalysisPrivacyFactor.delta` change from `int`
  to `float`. Integer values from the API stay valid. A strict type checker can now report
  code that uses these fields as `int`.
- `BehaviourEvent.timestamp` changes from `int` to `float | None`.
- `Artifact.source` changes from `str` to `ArtifactSource` (the known values, or any other
  string). Runtime values do not change.
- `ApiErrorCode`, `IoCType` and `IndicatorLevel` accept any other string, so a value that a
  newer server adds does not fail the parse. Before, `ApiError.model_validate()` failed on
  codes that the API already sends, for example `LICENSE_INVALID` and `CONFLICT`.
- A private submission of another workspace raises `NotFoundError` with code `NOT_FOUND`, the
  same error as a missing submission. Before, the API returned `403` and the SDK raised
  `PermissionDeniedError`. The API does not tell the caller that the private submission
  exists. Code that catches `PermissionDeniedError` for this case must catch `NotFoundError`.
  The bundled `FakeThreatZoneAPI` follows the API on every route, and returns `NOT_FOUND` for
  a missing submission and for an unknown route.
- An empty list filter (`event_ids`, `pids`, `parent_pids`, `types`, `operations`,
  `statuses`, a `fields` value, or `apis` of `search_syscalls()`) raises `ValueError` before
  the SDK sends the request. Before, the SDK sent an empty value and the server returned
  `400`. Pass `None` to leave out a filter. A single string is sent as it is, not split into
  characters.
- `RateLimitError.retry_after` and `QuotaUnavailableError.retry_after` read the `retryAfter`
  body field when the `Retry-After` header is not a number (for example an HTTP date). Before,
  such a header made the SDK raise `ValueError` instead of `RateLimitError`.
- `download_yara_rule()` documents `YaraRulePendingError`. The docstrings of the create
  methods, `restart_url_analysis()`, `get_behaviours()`, `download_behaviour()`,
  `download_syscalls()`, `get_mitre_techniques()`, `unpin_evidence()` and
  `get_url_analysis_indicator_evidence()` name the errors and fields that the API now sends.

### Deprecated

- The singular filters `type`, `pid`, `operation` and `process_name` of `get_behaviours()`
  warn with `DeprecationWarning`, as the API marks them deprecated. Use `types`, `pids`,
  `operations` and `process_name_contains`. They keep working.
- `Indicator.score_maximum` (always `100`) and `NetworkEndpoint.max_alert_severity` (read
  `max_alert_severity_level`).

### Removed

- `ApiErrorCode` no longer lists `INVALID_UUID`, `SUBMISSION_PRIVATE` and
  `SUBMISSION_NOT_FOUND`. The API never sends them: a malformed UUID gives
  `INVALID_QUERY_PARAM`, and a missing submission or a private submission of another
  workspace gives `NOT_FOUND`. `ApiErrorCode` accepts any string, so code that compares
  `code` with the old values still type-checks, but the comparison is never true. The SDK
  keeps no alias, because the codes were literal values, not names.
- `UrlAnalysisResponse.verdict_state` is removed. The API no longer sends `verdictState`.
  Read `UrlAnalysisResponse.status`: the URL report stays `in_progress` until the final score
  and is `completed` after that. Code that reads `verdict_state` now raises `AttributeError`.

### Fixed

- Concurrent file uploads on one client no longer fail with `ValueError: read of closed file`.
  When a submission method got a file path, the SDK closed every file it had opened on that
  client after each upload, so an upload that finished first cut off the uploads still in
  progress (for example `asyncio.gather()` over `AsyncThreatZone.create_sandbox_submission()`).
  Each upload now closes only its own file. File objects you pass in stay open.
- The SDK version and `User-Agent` header are now `1.1.4`. The `1.1.2` and `1.1.3` releases
  were not published because their tags did not match the package version.
- `get_behaviours` no longer fails on Windows V2 events. Their `timestamp` has fractional
  seconds (for example `1790376279.35`).
- `get_network_threats` no longer fails on `info` alerts. `ThreatSeverity` adds `info` and
  keeps unknown values as plain strings.
- `get_artifacts` no longer fails on EML, Office, PDF, RTF and OneNote submissions.
  `ArtifactType` adds `email_file`, `email_attachment` and `embedded_file`, and keeps unknown
  values as plain strings.
- `get_cdr_results` no longer fails when `CdrSanitizedFileInfoDetail.data` is a list of
  strings. `data` accepts a list of strings, an object or a string.
- A fractional score no longer fails the whole call (`ReportStatus.score`, `Indicator.score`,
  the URL-analysis scores and `UrlAnalysisPrivacyFactor.delta`).
- `ReportOperatingSystem.platform` accepts an empty string and other values outside
  `OperatingSystemPlatform`.
- Server fix: `get_overview_summary()` counts each Windows V2 schema 2.1 dynamic indicator
  row once. Before the fix, `indicators.total` and `indicators.levels` counted such a row two
  times: once as the dynamic row and once as its overview row. The counts can drop for those
  reports. They now match `get_indicators()` without filters.
- Server fix: `IoC.type` is always lowercase. The server compares the stored type text without
  case, so an IoC stored as `IP` returns `type == "ip"` instead of `path`, and
  `get_iocs(uuid, type="ip")` also returns it. Read `IoC.raw_type` for the stored text.
- `FakeThreatZoneAPI` follows the API window rule of `get_static_scan_strings_page()`: a
  request with `end` below `start` returns `end == start`, and a request without `start`
  and with `end` above 1000 returns the window `0` to `1000` instead of `400`.
- `FakeThreatZoneAPI` checks the access and the URL report of
  `get_url_analysis_indicator_evidence()` before the parameters, as the API guards do, and
  `unpin_evidence()` accepts only a version 4 UUID as the pin ID, as the API does.
- An empty string filter (for example `types=""` or `apis=""`) raises `ValueError` before the
  request, as an empty list does. Before, the SDK sent an empty value and the server returned
  `400`.
- `ApiError.error` is optional (`None` default). The documented `500` body of the API has no
  `error` field, so `ApiError.model_validate()` failed on it. `ApiError.status_code` also reads
  the `statusCode` key of the raw body. `raise_for_status()` does not change: the exception
  message is the body `message`, or the HTTP reason phrase when the body has no message.
- `FakeThreatZoneAPI` returns `400` `INVALID_QUERY_PARAM` for a malformed artifact ID on
  `download_artifact_yara_rule()`, as the API does. An unknown well-formed ID still returns
  `404` `ARTIFACT_NOT_FOUND`. The seeded artifact IDs of the fake keep their format and work.

## 1.1.1

### Fixed

- `get_behaviours` no longer requires or sends the obsolete `os` query parameter.
- `BehavioursResponse` now matches the Public API pagination envelope with `page`,
  `limit`, and `total_pages` instead of the obsolete `os` field.
- The SDK version and `User-Agent` header are now `1.1.1`.

## 1.1.0

API-sync release: brings the SDK into exact agreement with the current
`public-api` HTTP contract. Includes three breaking response-shape changes
(jobs, CDR, static-scan) alongside additive fields and endpoints.

### Breaking

- **Submission overview `jobs` reshape:** `SubmissionOverviewJobs` now carries
  `total`, `succeeded`, `failed`, `skipped`, and `finished`. `completed` is
  retained as a **deprecated** alias of `finished` (always equal) for
  backward compatibility; new code should use `finished`.
- **CDR response is a per-submission singleton:** `CdrResponse` was rewritten
  from an items envelope to a single object
  (`submission`, `status`, `sanitized`, `removed`, `sanitizedFileInfo`,
  `elapsedTime`, `metafields`). The old `CdrResult` envelope is gone.
- **Static-scan response is a per-format singleton:** `StaticScanResponse` was
  rewritten from an items envelope to a single object discriminated by
  `reportFormat` (`submission`, `status`, `reportFormat`, `level`, `score`,
  `fileInfo`, `strings`, `dieResults`, `analysisTime`, `metafields`).
  Format-specific inlined keys are preserved as model extras
  (`extra="allow"`). The old `StaticScanResult` envelope is gone.

### Added

- `Submission.score` (`float | None`) and `Submission.family` (`str | None`).
- `ReportStatus.duration` (`float | None`).
- `OverviewSummary.score` (`float | None`) and `OverviewSummary.family`
  (`str | None`).
- Config `active` / `accessible` flags on metafield options, metafield option
  values, and environment options.
- `get_static_scan_strings(uuid)` — streams the raw extracted-strings JSON
  for a static report.
- `list_network_configs()` — lists the workspace's network configurations via
  `GET /v1/network-configs`; new `NetworkConfigListItem` /
  `NetworkConfigListResponse` models.
- Request parameters: `safe_browsing` on `create_url_submission`;
  `sort` / `order` on `list_submissions`; `type` / `process_name` on
  `get_behaviours`.

### Changed

- `Indicator.category` is now `list[str]` (was a scalar `str`).
- `User-Agent` header bumped to `threatzone-python-sdk/1.1.0`.
- Fixed the `configurations` docstring key on `create_sandbox_submission` /
  `create_open_in_browser_submission` to `networkConfig` (the only key the
  API accepts).

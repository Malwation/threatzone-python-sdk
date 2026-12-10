"""Process, kill chain, behaviour, network and syscall search response shapes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, get_args

import pytest

from threatzone import AsyncThreatZone, ThreatZone
from threatzone._pagination import next_params
from threatzone.testing import FakeThreatZoneAPI
from threatzone.types import (
    Artifact,
    ArtifactDumpOrigin,
    ArtifactWriter,
    BehaviourEvent,
    BehaviourProcessCount,
    Connection,
    ConnectionProtocol,
    DnsQuery,
    DnsRcode,
    HttpRequest,
    IoCNetworkRef,
    KillchainDroppedFile,
    KillchainDroppedFileGroup,
    KillchainDumpFile,
    KillchainMemoryDumpGroup,
    KillchainMemoryRegion,
    KillchainProcess,
    NetworkEndpoint,
    NetworkFlowPackets,
    NetworkHostFlow,
    NetworkHostFlowProtocol,
    NetworkHostFlows,
    NetworkHostSummary,
    NetworkHttpPacket,
    NetworkHttpPacketResponse,
    NetworkProtocol,
    NetworkSubmissionOnlyAlertRow,
    NetworkThreat,
    Process,
    ProcessNetworkItem,
    ProcessRef,
    SummaryNetwork,
    SyscallSearchResult,
    ThreatAppProto,
    ThreatProtocol,
    TypedCredential,
    TypedCredentialChannel,
    TypedCredentialField,
)

STARTED_AT = datetime(2026, 11, 20, 8, 30, 1, 250000, tzinfo=timezone.utc)

PROCESS_REF: dict[str, Any] = {
    "pid": 1508,
    "pidGen": 4,
    "name": "payload.exe",
    "image": "C:\\Users\\analyst\\Desktop\\payload.exe",
    "cwd": None,
}


def _literal_values(alias: object) -> set[str]:
    literal, _ = get_args(alias)
    return set(get_args(literal))


def _process_payload() -> dict[str, Any]:
    return {
        "pid": 1508,
        "ppid": 800,
        "startedAt": "2026-11-20T08:30:01.250Z",
        "exitedAt": None,
        "network": {
            "items": [{"ip": "192.0.2.10", "port": 443, "protocol": None, "ipVersion": 4}],
            "count": 1,
        },
        "events": {"items": [], "count": 0},
    }


class TestProcessTimes:
    def test_process_reads_iso_start_and_exit(self) -> None:
        process = Process.model_validate(_process_payload())
        assert process.started_at == STARTED_AT
        assert process.exited_at is None
        assert {"timestamp", "exit_timestamp"}.isdisjoint(Process.model_fields)

    def test_killchain_process_reads_iso_start_and_exit(self) -> None:
        process = KillchainProcess.model_validate(
            {**_process_payload(), "exitedAt": "2026-11-20T08:30:05.000Z"}
        )
        assert process.started_at == STARTED_AT
        assert process.exited_at == datetime(2026, 11, 20, 8, 30, 5, tzinfo=timezone.utc)
        assert {"timestamp", "exit_timestamp"}.isdisjoint(KillchainProcess.model_fields)

    def test_process_network_protocol_can_be_null_or_other(self) -> None:
        [item] = Process.model_validate(_process_payload()).network.items
        assert item.protocol is None
        assert (
            ProcessNetworkItem.model_validate(
                {"ip": "192.0.2.10", "port": 5, "protocol": "other", "ipVersion": 4}
            ).protocol
            == "other"
        )


class TestKillchainShapes:
    def test_dropped_file_group_reads_the_process_ref(self) -> None:
        group = KillchainDroppedFileGroup.model_validate(
            {
                "process": PROCESS_REF,
                "files": [
                    {
                        "path": "C:\\a.dll",
                        "sizeBytes": 3,
                        "droppedAt": "2026-11-20T08:30:01.250Z",
                        "analysisStatus": "analyzed",
                        "guestSizeBytes": None,
                    }
                ],
            }
        )
        assert group.process == ProcessRef.model_validate(PROCESS_REF)
        assert group.files[0].dropped_at == STARTED_AT
        assert {"pid", "pid_gen", "process_name", "executable_path"}.isdisjoint(
            KillchainDroppedFileGroup.model_fields
        )
        assert "timestamp" not in KillchainDroppedFile.model_fields

    def test_memory_dump_group_reads_process_region_and_dump_time(self) -> None:
        group = KillchainMemoryDumpGroup.model_validate(
            {
                "process": PROCESS_REF,
                "regions": [
                    {
                        "offsetStart": "0x400000",
                        "offsetEnd": "0x401000",
                        "protection": "PAGE_EXECUTE_READWRITE",
                        "regionDetail": "private",
                        "dumps": [
                            {
                                "fileName": "1508_payload.exe_0x400000-0x401000.bin",
                                "sha256": None,
                                "sizeBytes": 4096,
                                "dumpedAt": None,
                                "artifactId": None,
                                "analysisStatus": "not_applicable",
                                "analysisReason": None,
                            }
                        ],
                    }
                ],
            }
        )
        assert group.process.pid == 1508 and group.process.pid_gen == 4
        [region] = group.regions
        assert (region.protection, region.region_detail) == ("PAGE_EXECUTE_READWRITE", "private")
        assert region.dumps[0].dumped_at is None
        assert {"pid", "process_name", "executable_path"}.isdisjoint(
            KillchainMemoryDumpGroup.model_fields
        )
        assert "timestamp" not in KillchainDumpFile.model_fields
        assert {"protection", "region_detail"} <= set(KillchainMemoryRegion.model_fields)

    def test_fake_killchain_uses_process_refs_and_iso_times(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        killchain = sync_client.get_killchain(fake_api.default_uuid)
        assert killchain.created_processes[0].started_at is not None
        assert killchain.dropped_files[0].process.name == "malware.exe"
        assert killchain.dropped_files[0].files[0].dropped_at is not None
        assert killchain.mem_dumps[0].process.image == "C:\\Users\\test\\malware.exe"
        assert killchain.mem_dumps[0].regions[0].dumps[0].dumped_at is not None

    async def test_async_fake_killchain_uses_process_refs(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        killchain = await async_client.get_killchain(fake_api.default_uuid)
        assert killchain.dropped_files[0].process.pid == 1508
        assert killchain.mem_dumps[0].process.pid == 1508


class TestArtifactShapes:
    def test_writer_and_dump_origin_read_the_process_ref(self) -> None:
        writer = ArtifactWriter.model_validate({"guestPath": "C:\\a.dll", "process": PROCESS_REF})
        assert writer.process.name == "payload.exe"
        origin = ArtifactDumpOrigin.model_validate(
            {
                "process": PROCESS_REF,
                "offsetStart": "0x400000",
                "offsetEnd": "0x401000",
                "dumpedAt": "2026-11-20T08:30:01.250Z",
            }
        )
        assert origin.process.pid == 1508 and origin.dumped_at == STARTED_AT
        assert {"pid", "process_name"}.isdisjoint(ArtifactWriter.model_fields)
        assert {"pid", "process_name", "timestamp"}.isdisjoint(ArtifactDumpOrigin.model_fields)

    def test_artifact_has_no_dump_region_fields(self) -> None:
        assert {"protection", "region_detail", "trigger", "reason", "pid_gen"}.isdisjoint(
            Artifact.model_fields
        )

    def test_fake_artifact_writer_is_a_process_ref(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        artifacts = sync_client.get_artifacts(fake_api.default_uuid).items
        writers = [artifact.writer for artifact in artifacts if artifact.writer is not None]
        assert writers and all(writer.process.pid == 1508 for writer in writers)


class TestBehaviourShapes:
    def test_event_and_process_count_read_the_process_ref(self) -> None:
        event = BehaviourEvent.model_validate(
            {
                "type": "file",
                "process": PROCESS_REF,
                "ppid": 1,
                "operation": "write",
                "eventId": 1,
                "eventCount": 1,
                "syscallLineNumber": None,
                "timestamp": 1700000000,
                "subject": None,
                "details": {},
            }
        )
        assert event.process.pid == 1508
        assert {"pid", "pid_gen", "process_name"}.isdisjoint(BehaviourEvent.model_fields)
        count = BehaviourProcessCount.model_validate(
            {"process": PROCESS_REF, "count": 3, "firstTimestamp": None, "lastTimestamp": None}
        )
        assert count.process.name == "payload.exe"
        assert {"process_id", "process_name"}.isdisjoint(BehaviourProcessCount.model_fields)

    def test_fake_behaviours_use_process_refs(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        events = sync_client.get_behaviours(uuid, pids=[2044]).items
        assert [event.process.name for event in events] == ["cmd.exe"]
        summary = sync_client.get_behaviour_summary(uuid)
        assert {row.process.pid for row in summary.by_process} == {1508, 2044}

    async def test_async_fake_behaviours_use_process_refs(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        events = (await async_client.get_behaviours(fake_api.default_uuid)).items
        assert {event.process.pid for event in events} == {1508, 2044}


class TestNetworkRows:
    def test_dns_and_http_rows_have_no_ip_version(self) -> None:
        assert "ip_version" not in DnsQuery.model_fields
        assert "ip_version" not in HttpRequest.model_fields
        assert "ip_version" in Connection.model_fields
        assert "ip_version" in NetworkThreat.model_fields
        assert "ip_version" not in NetworkFlowPackets.model_fields

    def test_rows_read_both_timeshift_units(self) -> None:
        for model in (DnsQuery, Connection, NetworkThreat, NetworkHttpPacket):
            assert {"timeshift_ms", "timeshift_seconds"} <= set(model.model_fields), model
        assert {"timeshift_ms", "timeshift_seconds"} <= set(NetworkHttpPacketResponse.model_fields)

    def test_http_request_reads_the_new_fields_and_a_null_id(self) -> None:
        row = HttpRequest.model_validate(
            {
                "attribution": "sample",
                "attributionReason": None,
                "process": None,
                "id": None,
                "host": "example.com",
                "ip": None,
                "port": None,
                "sourceScope": None,
                "answered": False,
                "method": "POST",
                "path": "/gate.php",
                "apis": ["telegram_bot"],
                "requestsSent": 3,
            }
        )
        assert row.id is None
        assert (row.method, row.path, row.apis, row.requests_sent) == (
            "POST",
            "/gate.php",
            ["telegram_bot"],
            3,
        )

    def test_threat_severity_can_be_null_and_app_proto_is_upper_case(self) -> None:
        row = NetworkThreat.model_validate(
            {
                "signature": "ET TEST",
                "description": "test",
                "severity": None,
                "priority": None,
                "protocol": "tcp",
                "ipVersion": 4,
                "appProto": "TLS",
                "destinationIp": "192.0.2.10",
                "destinationPort": 443,
                "timeshiftMs": None,
                "timeshiftSeconds": None,
                "details": {},
            }
        )
        assert row.severity is None and row.timeshift_ms is None
        assert row.app_proto == "TLS"

    def test_protocol_literals_follow_each_schema(self) -> None:
        assert _literal_values(ConnectionProtocol) == {"tcp", "udp"}
        assert _literal_values(ThreatProtocol) == {"tcp", "udp"}
        assert _literal_values(ThreatAppProto) == {"HTTP", "TLS", "DNS"}
        assert _literal_values(NetworkHostFlowProtocol) == {"tcp", "udp", "dns", "http"}
        assert _literal_values(NetworkProtocol) == {"tcp", "udp", "dns", "http", "tls", "other"}
        for model in (IoCNetworkRef, NetworkSubmissionOnlyAlertRow, ProcessNetworkItem):
            assert "other" in str(model.model_fields["protocol"].annotation), model

    def test_summary_network_reads_typed_credential_count(self) -> None:
        summary = SummaryNetwork.model_validate(
            {
                "dnsCount": 1,
                "httpCount": 0,
                "tcpCount": 0,
                "udpCount": 0,
                "threatCount": 0,
                "countsAvailable": True,
                "availability": None,
                "sourceScope": None,
                "exfilRequestCount": 0,
                "windowsBackgroundCount": 0,
                "hostAppBackgroundCount": 0,
                "typedCredentialCount": 2,
            }
        )
        assert summary.typed_credential_count == 2

    def test_dns_rcode_is_an_open_literal_of_the_schema_enum(self) -> None:
        assert _literal_values(DnsRcode) == {
            "NOERROR",
            "FORMERR",
            "SERVFAIL",
            "NXDOMAIN",
            "NOTIMP",
            "REFUSED",
            "YXDOMAIN",
            "YXRRSET",
            "NXRRSET",
            "NOTAUTH",
            "NOTZONE",
            "BADVERS",
            "BADKEY",
            "BADTIME",
            "BADMODE",
            "BADNAME",
            "BADALG",
            "BADTRUNC",
            "TIMEOUT",
            "UNKNOWN",
        }
        assert "NXDOMAIN" in str(DnsQuery.model_fields["rcode"].annotation)

    def test_endpoint_protocols_are_plain_label_lists(self) -> None:
        assert NetworkEndpoint.model_fields["protocols"].annotation == list[str]
        assert NetworkHostSummary.model_fields["protocols"].annotation == list[str]

    def test_fake_endpoint_protocols_are_upper_case_labels(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_network_endpoints(fake_api.default_uuid)
        labels = [p for e in page.items for p in e.protocols]
        assert labels and all(p == p.upper() for p in labels)
        assert page.summary is not None
        assert all(p == p.upper() for p in page.summary.protocols)

    def test_typed_credential_channel_and_fields_are_open_literals(self) -> None:
        assert _literal_values(TypedCredentialChannel) == {
            "https",
            "http",
            "smtp",
            "ftp",
            "tcp",
            "udp",
            "dns",
        }
        assert _literal_values(TypedCredentialField) == {"email", "password"}
        row = TypedCredential.model_validate({"channel": "quic", "fields": ["phone"]})
        assert (row.channel, row.fields) == ("quic", ["phone"])

    def test_fake_overview_summary_sends_typed_credential_count(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        summary = sync_client.get_overview_summary(fake_api.default_uuid)
        assert summary.network is not None
        assert summary.network.typed_credential_count == 2

    def test_fake_rows_send_both_timeshift_units(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        [dns, *_] = sync_client.get_dns_queries(uuid).items
        assert dns.timeshift_ms is not None and dns.timeshift_seconds is not None
        [threat, *_] = sync_client.get_network_threats(uuid).items
        assert threat.app_proto in {"HTTP", "TLS", "DNS"}


class TestHostFlowEnvelope:
    def test_host_flows_page_is_a_cursor_envelope(self) -> None:
        page = NetworkHostFlows.model_validate(
            {
                "totals": {"dnsQueries": 0, "httpRequests": 0, "tcpFlows": 0, "udpFlows": 0},
                "alerts": [],
                "truncated": False,
                "items": [],
                "total": None,
                "page": 1,
                "pageSize": 50,
                "next": None,
            }
        )
        assert (page.items, page.total, page.page, page.page_size) == ([], None, 1, 50)
        assert "flows" not in NetworkHostFlows.model_fields

    def test_fake_host_flows_send_the_envelope(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        page = sync_client.get_network_host_flows(
            fake_api.default_uuid, "malware-c2.example.com", page_size=1
        )
        assert len(page.items) == 1 and page.total is None
        assert (page.page, page.page_size) == (1, 1)
        assert page.next is not None

    def test_iter_host_flows_reads_every_page(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        flows = list(
            sync_client.iter_network_host_flows(
                fake_api.default_uuid, "malware-c2.example.com", page_size=1
            )
        )
        assert [flow.protocol for flow in flows] == ["tcp", "http", "dns"]
        assert all(isinstance(flow, NetworkHostFlow) for flow in flows)

    async def test_async_iter_host_flows_reads_every_page(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        flows = [
            flow
            async for flow in async_client.iter_network_host_flows(
                fake_api.default_uuid, "malware-c2.example.com", page_size=1
            )
        ]
        assert len(flows) == 3


class TestSyscallSearchEnvelope:
    def test_search_result_is_a_cursor_envelope(self) -> None:
        result = SyscallSearchResult.model_validate(
            {
                "scannedTo": 0,
                "totalCount": 0,
                "done": True,
                "truncated": False,
                "busy": False,
                "retryAfterSeconds": None,
                "items": [],
                "total": None,
                "page": 1,
                "pageSize": 200,
                "next": None,
            }
        )
        assert (result.items, result.total, result.page_size, result.next) == ([], None, 200, None)
        assert {"lines", "next_from_line"}.isdisjoint(SyscallSearchResult.model_fields)

    def test_fake_search_next_carries_after_line_page_and_page_size(
        self, fake_api: FakeThreatZoneAPI, sync_client: ThreatZone
    ) -> None:
        uuid = fake_api.default_uuid
        first = sync_client.search_syscalls(uuid, search="ntcreatefile", page_size=2)
        assert [hit.line for hit in first.items] == [2, 4]
        assert first.total is None and (first.page, first.page_size) == (1, 2)
        assert first.next is not None
        query = next_params(first.next)
        assert (query["afterLine"], query["page"], query["pageSize"]) == (["4"], ["2"], ["2"])
        rest = sync_client.search_syscalls(
            uuid, search="ntcreatefile", after_line=first.scanned_to, page_size=100
        )
        assert rest.done is True and rest.next is None

    async def test_async_search_reads_the_envelope(
        self, fake_api: FakeThreatZoneAPI, async_client: AsyncThreatZone
    ) -> None:
        result = await async_client.search_syscalls(fake_api.default_uuid, search="NtReadFile")
        assert len(result.items) == 6 and result.next is None


@pytest.mark.parametrize(
    ("model", "alias", "payload"),
    [
        (HttpRequest, "id", {"id": None, "answered": False}),
        (
            NetworkThreat,
            "severity",
            {
                "signature": "s",
                "description": "d",
                "severity": None,
                "protocol": "tcp",
                "appProto": "DNS",
                "destinationIp": "192.0.2.1",
                "destinationPort": 53,
                "details": {},
            },
        ),
        (ProcessNetworkItem, "protocol", {"ip": "192.0.2.1", "port": 1, "protocol": None}),
    ],
)
def test_nullable_values_parse(model: Any, alias: str, payload: dict[str, Any]) -> None:
    row = model.model_validate(payload)
    assert row.model_dump(by_alias=True)[alias] is None

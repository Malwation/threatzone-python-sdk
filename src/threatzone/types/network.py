"""Network surface type definitions.

Mirrors the `network.response.dto.ts` DTO in the Threat.Zone Public API.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, PlainSerializer

from .common import CursorEnvelopeFields, ListEnvelopeFields, NetworkProtocol, ThreatLevel
from .ioc_rows import IoCGrade, IoCInfraCategory, IoCLabel, IoCReason
from .processes import ProcessRef

DnsRecordType = (
    Literal[
        "A",
        "AAAA",
        "CNAME",
        "MX",
        "NS",
        "PTR",
        "SOA",
        "TXT",
        "SRV",
        "DNSKEY",
        "RRSIG",
        "NSEC",
        "NSEC3",
        "DS",
        "NAPTR",
        "CAA",
    ]
    | str
)
"""DNS record type of a query. A newer server can send another value."""

DnsRcode = (
    Literal[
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
    ]
    | str
)
"""DNS response code of a query. ``TIMEOUT`` means that the query got no answer. A newer
server can send another value."""

ConnectOutcome = Literal["established", "no_response", "refused", "not_captured"] | str
"""Outcome of a TCP or UDP connection attempt.

``established``: the remote side answered. ``no_response``: nothing came back. ``refused``: the
remote side reset the connection. ``not_captured``: the process monitor saw the connect, but the
capture holds no flow for it, for example in a run without internet access."""

ConnectionProtocol = Literal["tcp", "udp"] | str
"""Transport protocol of a TCP or UDP connection, in lower case. A newer server can send
another value."""
ThreatProtocol = ConnectionProtocol
"""Transport protocol of a network alert, in lower case."""
ThreatAppProto = Literal["HTTP", "TLS", "DNS"] | str
"""Application protocol of a network alert, in upper case."""
ThreatSeverity = Literal["high", "medium", "low", "info"] | str
"""Label of the Suricata priority of a rule: ``1`` high, ``2`` medium, ``3`` low, ``4`` info."""
NetworkThreatCapture = Literal["decrypted_https", "offline_scan"] | str
NetworkExfilRequestApi = (
    Literal["telegram_bot", "discord_webhook", "slack_webhook", "stealer_panel"] | str
)
NetworkExfilRequestKind = Literal["poll", "send_message", "send_file", "register"] | str
NetworkExfilRequestCapture = Literal["decrypted_https"] | str

NetworkAvailabilityState = Literal["disabled", "unavailable", "verified_zero", "observed"] | str
NetworkCoverage = Literal["none", "partial", "complete"] | str
NetworkHostGroupFilter = Literal["sample", "shared", "background"]
"""Hosts group for the ``group`` filter of ``get_network_endpoints()``."""
NetworkHostGroup = NetworkHostGroupFilter | str
"""Group of the Hosts section of the report."""
NetworkHostPattern = Literal["beacon", "restart_loop", "refused_mail"] | str
NetworkHostDetectionLevel = Literal["malicious", "suspicious", "benign"] | str
NetworkEndpointSort = Literal["priority", "default", "first_contact", "last_contact"]
"""Order of ``get_network_endpoints()``. The server default is ``priority``."""

NetworkAttribution = (
    Literal[
        "sample",
        "sample_child",
        "sensor_only",
        "windows_background",
        "host_app_background",
    ]
    | str
)

NetworkAttributionFilter = Literal[
    "sample",
    "sample_child",
    "sensor_only",
    "windows_background",
    "host_app_background",
]
"""Closed ``attribution`` filter of the network routes."""

NetworkSourceScope = (
    Literal[
        "sample_attributed",
        "submission_ip_scoped",
        "submission_unattributed",
        "none",
    ]
    | str
)

NetworkPacketDirection = Literal["send", "receive"] | str
"""Direction of a TCP or UDP packet. ``send``: from the analysis machine. ``receive``: from the
remote endpoint."""

NetworkHostFlowProtocol = Literal["tcp", "udp", "dns", "http"] | str
"""Protocol of a host flow, in lower case. A newer server can send another value."""

TypedCredentialChannel = Literal["https", "http", "smtp", "ftp", "tcp", "udp", "dns"] | str
"""How a typed credential left the analysis machine. A newer server can send another value."""
TypedCredentialField = Literal["email", "password"] | str
"""An identity value found in a typed credential send. A newer server can send another
value."""


def _decode_base64(value: object) -> object:
    if not isinstance(value, str):
        return value
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error as exc:
        raise ValueError("data must be base64 (RFC 4648, with padding)") from exc


def _encode_base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


Base64Payload = Annotated[
    bytes,
    BeforeValidator(_decode_base64),
    PlainSerializer(_encode_base64, return_type=str, when_used="json"),
]
"""Bytes that the API sends as a base64 string. JSON serialization encodes them again."""


class NetworkAvailability(BaseModel):
    """Network evidence state of a Windows V2 report."""

    model_config = ConfigDict(populate_by_name=True)

    state: NetworkAvailabilityState
    reason: str | None = None
    coverage: NetworkCoverage


class NetworkSourceCounts(BaseModel):
    """Rows of one network list by source."""

    model_config = ConfigDict(populate_by_name=True)

    sample: int
    sample_child: int = Field(alias="sampleChild")
    sensor_only: int = Field(alias="sensorOnly")
    windows_background: int = Field(alias="windowsBackground")
    host_app_background: int | None = Field(default=None, alias="hostAppBackground")
    """Rows of the application that opened the sample (Office, Acrobat, Chrome or WebView2)
    to its own known services. ``None`` on older servers."""


class NetworkAttributionCounts(BaseModel):
    """Rows of each network list by source.

    Rows without a stored source count as ``sample``. When a list of an older report has no
    stored sources, ``sensor_only`` also counts the records of ``unattributed_counts``.
    """

    model_config = ConfigDict(populate_by_name=True)

    dns: NetworkSourceCounts
    http: NetworkSourceCounts
    tcp: NetworkSourceCounts
    udp: NetworkSourceCounts
    threats: NetworkSourceCounts


class NetworkUnattributedCounts(BaseModel):
    """Records of the network sensor summary of an older report without a sample process."""

    model_config = ConfigDict(populate_by_name=True)

    dns: int
    http: int
    tcp: int
    udp: int
    threats: int


class NetworkSubmissionOnlyAlertRow(BaseModel):
    """One Suricata alert that the scan of the recorded traffic found."""

    model_config = ConfigDict(populate_by_name=True)

    line_number: int = Field(alias="lineNumber")
    sid: int | None = None
    signature: str | None = None
    severity: int | None = None
    """Suricata priority, ``1`` (highest) to ``4``."""
    protocol: NetworkProtocol | None = None
    ip_version: int | None = Field(default=None, alias="ipVersion")
    """IP version of the addresses: ``4`` or ``6``. ``None`` when unknown."""
    source_ip: str | None = Field(default=None, alias="sourceIp")
    destination_ip: str | None = Field(default=None, alias="destinationIp")


class NetworkSubmissionOnlyAlerts(BaseModel):
    """Suricata alerts outside the remote IP addresses of the sample.

    No sample process is linked to them. ``rows`` holds at most 100 alerts; ``omitted`` gives
    the alerts that the report did not keep.
    """

    model_config = ConfigDict(populate_by_name=True)

    scope: str | None = None
    """One analyst sentence on which traffic the alerts cover, or ``None``. Not a code."""
    source: str | None = None
    """One analyst sentence on where the alerts come from, or ``None``. Not a code."""
    total: int
    omitted: int
    rows: list[NetworkSubmissionOnlyAlertRow]


class NetworkSummary(BaseModel):
    """Summary of network activity captured during dynamic analysis."""

    model_config = ConfigDict(populate_by_name=True)

    dns_count: int = Field(alias="dnsCount")
    http_count: int = Field(alias="httpCount")
    tcp_count: int = Field(alias="tcpCount")
    udp_count: int = Field(alias="udpCount")
    threat_count: int = Field(alias="threatCount")
    pcap_available: bool = Field(alias="pcapAvailable")
    exfil_request_count: int | None = Field(default=None, alias="exfilRequestCount")
    windows_background_count: int | None = Field(default=None, alias="windowsBackgroundCount")
    host_app_background_count: int | None = Field(default=None, alias="hostAppBackgroundCount")
    """Rows of the application that opened the sample (Office, Acrobat, Chrome or WebView2)
    to its own known services. The counts and the list routes leave them out unless
    ``attribution`` asks for them. ``None`` on older servers."""
    counts_available: bool | None = Field(default=None, alias="countsAvailable")
    expired_categories: list[str] | None = Field(default=None, alias="expiredCategories")
    """Network data that the retention policy removed, for example ``network_dns_queries``.
    A count of 0 for a category in this list is not a result. ``None`` on older servers."""
    availability: NetworkAvailability | None = None
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")
    https_pcap_available: bool | None = Field(default=None, alias="httpsPcapAvailable")
    """``True`` when the report stored the decrypted capture of the relayed HTTPS
    connections. Download it with ``download_https_pcap()``."""
    has_https_inspection: bool | None = Field(default=None, alias="hasHttpsInspection")
    """``True`` when the analysis ran with HTTPS inspection."""
    unattributed_pcap_available: bool | None = Field(
        default=None, alias="unattributedPcapAvailable"
    )
    """``True`` when ``source_scope`` is ``submission_unattributed`` and ``download_pcap()``
    returns the full capture of the analysis. Its traffic is not linked to a sample process."""
    attribution_counts: NetworkAttributionCounts | None = Field(
        default=None, alias="attributionCounts"
    )
    """Rows of each list by source, also the ``windows_background`` rows."""
    unattributed_counts: NetworkUnattributedCounts | None = Field(
        default=None, alias="unattributedCounts"
    )
    """Records of the sensor summary of an older report that no sample process is linked to.
    The lists do not return them. ``None`` when the report has no sensor summary."""
    submission_only_alerts: NetworkSubmissionOnlyAlerts | None = Field(
        default=None, alias="submissionOnlyAlerts"
    )
    """Suricata alerts outside the remote addresses of the sample. ``get_network_threats()``
    does not return them. ``None`` when the report has none."""
    typed_credential_count: int | None = Field(default=None, alias="typedCredentialCount")
    """The number of rows of ``get_typed_credentials()``."""


class NetworkRowSource(BaseModel):
    """Source fields of a network row."""

    model_config = ConfigDict(populate_by_name=True)

    attribution: NetworkAttribution | None = None
    attribution_reason: str | None = Field(default=None, alias="attributionReason")
    process: ProcessRef | None = None
    """The process that the row is linked to. ``None`` when unknown."""


class DnsQuery(NetworkRowSource):
    """A DNS query captured during dynamic analysis."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    host: str
    type: DnsRecordType | None = None
    """Record type of the query. ``None`` when the sensor did not record it, for example on a
    query that got no answer."""
    rcode: DnsRcode | None = None
    """DNS response code, for example ``NOERROR`` or ``NXDOMAIN``. ``TIMEOUT`` means that the
    query got no answer."""
    records: list[str]
    answered: bool | None = None
    """``False`` when the query got no answer. ``None`` when the report does not record it."""
    timeshift_ms: float | None = Field(default=None, alias="timeshiftMs")
    """Milliseconds from the start of the capture. ``None`` when unknown."""
    timeshift_seconds: float | None = Field(default=None, alias="timeshiftSeconds")
    """Seconds from the start of the capture. ``None`` when unknown."""
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")


class HttpRequest(NetworkRowSource):
    """An HTTP request observed during dynamic analysis (slim shape)."""

    model_config = ConfigDict(populate_by_name=True)

    id: str | None = None
    """Row ID. Send it to ``get_http_request_packets()``. ``None`` for a connection attempt
    (``answered`` is ``False``), which has no packets."""
    host: str | None = None
    """``None`` when the run did not record the host, for example on a request that got no
    answer."""
    ip: str | None = None
    """``None`` when the run did not record the address, for example on a request that got
    no answer."""
    port: int | None = None
    """``None`` when the run did not record the port."""
    country: str | None = None
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")
    answered: bool | None = None
    """``False`` for a request that the sample tried in a run without internet access. No
    packet was captured for it. ``None`` when the report does not record it."""
    method: str | None = None
    """HTTP method that the connection attempt asked for. ``None`` when the attempt did not
    state one, and on captured rows."""
    path: str | None = None
    """Request path that the connection attempt asked for. ``None`` when the attempt did not
    state one, and on captured rows."""
    apis: list[str] = Field(default_factory=list)
    """Names of the web APIs that the connection attempt called. Empty on captured rows."""
    requests_sent: int | None = Field(default=None, alias="requestsSent")
    """Number of requests that the connection attempt sent on its connection. ``None`` on
    captured rows."""


class ConnectionPackets(BaseModel):
    """Packet count summary for a network connection."""

    model_config = ConfigDict(populate_by_name=True)

    sent: int
    received: int
    empty: bool


class Connection(NetworkRowSource):
    """A TCP or UDP connection captured during dynamic analysis."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    protocol: ConnectionProtocol
    ip_version: int | None = Field(default=None, alias="ipVersion")
    """IP version of the remote address: ``4`` or ``6``. ``None`` when unknown."""
    source_ip: str | None = Field(default=None, alias="sourceIp")
    """Local address of the connection, usually the analysis machine."""
    source_port: int | None = Field(default=None, alias="sourcePort")
    destination_ip: str = Field(alias="destinationIp")
    destination_port: int = Field(alias="destinationPort")
    domain: str | None = None
    """Best host name of ``destination_ip``: the DNS answer, the TLS SNI, the HTTP ``Host``
    header, the reverse DNS name, then the sensor host name. It is not always reverse DNS."""
    ptr_domain: str | None = Field(default=None, alias="ptrDomain")
    """Reverse DNS (PTR) name of ``destination_ip``. It can differ from ``domain``."""
    asn: str | None = None
    country: str | None = None
    packets: ConnectionPackets
    app_proto: str | None = Field(default=None, alias="appProto")
    """Application protocol that the live network sensor linked to the flow."""
    hostname: str | None = None
    """Host name that the live network sensor linked to the flow."""
    pkts_to_server: int | None = Field(default=None, alias="pktsToServer")
    pkts_to_client: int | None = Field(default=None, alias="pktsToClient")
    bytes_to_server: int | None = Field(default=None, alias="bytesToServer")
    bytes_to_client: int | None = Field(default=None, alias="bytesToClient")
    packets_total: int | None = Field(default=None, alias="packetsTotal")
    """Capture packets of the flow."""
    packets_omitted: int | None = Field(default=None, alias="packetsOmitted")
    """Capture packets that the report packet limit left out. Download the PCAP to read them."""
    connect_outcome: ConnectOutcome | None = Field(default=None, alias="connectOutcome")
    """Outcome of the connection attempt. ``None`` when the report does not record it."""
    timeshift_ms: float | None = Field(default=None, alias="timeshiftMs")
    """Milliseconds from the start of the capture. ``None`` when unknown."""
    timeshift_seconds: float | None = Field(default=None, alias="timeshiftSeconds")
    """Seconds from the start of the capture. ``None`` when unknown."""
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")


class NetworkThreatTls(BaseModel):
    """TLS fingerprint block attached to TLS-bound network threats."""

    model_config = ConfigDict(populate_by_name=True)

    version: str
    sni: str
    ja3_hash: str = Field(alias="ja3Hash")
    ja3s_hash: str | None = Field(default=None, alias="ja3sHash")
    """JA3S hash of the server hello. ``None`` when the capture has no server hello."""
    ja3_string: str = Field(alias="ja3String")
    ja3s_string: str | None = Field(default=None, alias="ja3sString")
    """JA3S string of the server hello. ``None`` when the capture has no server hello."""


class NetworkThreat(NetworkRowSource):
    """A Suricata-style network alert captured during dynamic analysis."""

    model_config = ConfigDict(populate_by_name=True)

    signature: str
    description: str
    severity: ThreatSeverity | None = None
    """Label of ``priority``: ``1`` high, ``2`` medium, ``3`` low, ``4`` info. ``None`` when
    the alert has no priority."""
    priority: int | None = None
    """Suricata priority of the rule, ``1`` (highest) to ``4``."""
    protocol: ThreatProtocol
    ip_version: int | None = Field(default=None, alias="ipVersion")
    """IP version of the addresses: ``4`` or ``6``. ``None`` when unknown."""
    app_proto: ThreatAppProto = Field(alias="appProto")
    source_ip: str | None = Field(default=None, alias="sourceIp")
    source_port: int | None = Field(default=None, alias="sourcePort")
    destination_ip: str = Field(alias="destinationIp")
    destination_port: int = Field(alias="destinationPort")
    timeshift_ms: float | None = Field(default=None, alias="timeshiftMs")
    """Milliseconds from the run start to the alert. ``None`` when unknown."""
    timeshift_seconds: float | None = Field(default=None, alias="timeshiftSeconds")
    """Seconds from the run start to the alert. ``None`` when unknown."""
    details: dict[str, str | int]
    """Rule details of the alert. The TLS fields are in ``tls``, not here."""
    tls: NetworkThreatTls | None = None
    capture: NetworkThreatCapture | None = None
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")


class NetworkExfilRequest(BaseModel):
    """Chat bot or webhook requests read from the decrypted HTTPS capture.

    One entry groups the requests of one API, bot or webhook, and kind.
    ``target`` is the request target as sent, with the full bot token or webhook secret.
    """

    model_config = ConfigDict(populate_by_name=True)

    api: NetworkExfilRequestApi | None = None
    kind: NetworkExfilRequestKind | None = None
    host: str | None = None
    method: str | None = None
    api_method: str | None = Field(default=None, alias="apiMethod")
    target_id: str | None = Field(default=None, alias="targetId")
    target: str | None = None
    request_bytes: int | None = Field(default=None, alias="requestBytes")
    reply_status: int | None = Field(default=None, alias="replyStatus")
    request_count: int | None = Field(default=None, alias="requestCount")
    capture: NetworkExfilRequestCapture | None = None
    first_seen_at: datetime | None = Field(default=None, alias="firstSeenAt")
    """Time of the first request."""
    score: float | None = None
    """``80`` for a chat bot or webhook entry, ``45`` for a stealer registration (``api``
    ``stealer_panel``, ``kind`` ``register``)."""
    level: ThreatLevel | str | None = None
    """``malicious`` for a chat bot or webhook entry, ``suspicious`` for a stealer
    registration."""
    process: ProcessRef | None = None
    """The process that sent the requests. ``None`` when unknown."""
    text: str | None = None


class NetworkPacketData(BaseModel):
    """Stored payload of one packet: an HTTP body or a TCP or UDP payload.

    ``data`` holds the stored bytes, decoded from base64. The payload is not masked. The hashes
    cover the stored bytes and are ``None`` when the sandbox did not compute them.
    """

    model_config = ConfigDict(populate_by_name=True)

    trimmed: bool
    """``True`` when the sandbox stored only the first part of the payload."""
    sha256: str | None = None
    md5: str | None = None
    sha1: str | None = None
    ssdeep: str | None = None
    data: Base64Payload


class NetworkHttpPacketResponse(BaseModel):
    """The response to one HTTP request."""

    model_config = ConfigDict(populate_by_name=True)

    timeshift_ms: float | None = Field(default=None, alias="timeshiftMs")
    """Milliseconds from the capture start to the response. ``None`` when unknown."""
    timeshift_seconds: float | None = Field(default=None, alias="timeshiftSeconds")
    """Seconds from the capture start to the response. ``None`` when unknown."""
    destination_ip: str = Field(alias="destinationIp")
    destination_port: int = Field(alias="destinationPort")
    headers: dict[str, str] | None = None
    status_code: int = Field(alias="statusCode")
    body: NetworkPacketData | None = None


class NetworkHttpPacket(BaseModel):
    """One request and response pair of an HTTP request entry."""

    model_config = ConfigDict(populate_by_name=True)

    timeshift_ms: float | None = Field(default=None, alias="timeshiftMs")
    """Milliseconds from the capture start to the request. ``None`` when unknown."""
    timeshift_seconds: float | None = Field(default=None, alias="timeshiftSeconds")
    """Seconds from the capture start to the request. ``None`` when unknown."""
    url: str
    method: str
    """HTTP method as sent. A non-standard method is returned as sent."""
    destination_ip: str = Field(alias="destinationIp")
    destination_port: int = Field(alias="destinationPort")
    """Remote port. It is ``0`` when ``port_known`` is ``False``."""
    port_known: bool = Field(alias="portKnown")
    """``False`` for a sensor summary record of an older report. Then the ports are ``0`` and
    the headers and bodies are ``None``."""
    headers: dict[str, str] | None = None
    body: NetworkPacketData | None = None
    response: NetworkHttpPacketResponse | None = None


class NetworkHttpPackets(ListEnvelopeFields):
    """The stored request and response pairs of one HTTP request entry, in the list
    envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[NetworkHttpPacket]
    """At most 200 pairs, in stored order."""
    truncated: bool
    """``True`` when the entry has more stored pairs than ``items``. Download the PCAP."""
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")


class NetworkFlowPacket(BaseModel):
    """One stored packet of a TCP or UDP connection."""

    model_config = ConfigDict(populate_by_name=True)

    type: NetworkPacketDirection
    data: NetworkPacketData | None = None
    """``None`` when the sandbox stored no payload for the packet."""


class NetworkFlowPackets(ListEnvelopeFields):
    """The stored packets of one TCP or UDP connection, in the list envelope."""

    model_config = ConfigDict(populate_by_name=True)

    protocol: ConnectionProtocol
    source_ip: str | None = Field(default=None, alias="sourceIp")
    source_port: int | None = Field(default=None, alias="sourcePort")
    destination_ip: str = Field(alias="destinationIp")
    destination_port: int = Field(alias="destinationPort")
    items: list[NetworkFlowPacket]
    """At most 200 packets, in stored order."""
    truncated: bool
    """``True`` when the connection has more stored packets than ``items``. Download the
    PCAP."""
    source_scope: NetworkSourceScope | None = Field(default=None, alias="sourceScope")


class NetworkEndpoint(BaseModel):
    """One remote endpoint of the network map: the rows of one host joined."""

    model_config = ConfigDict(populate_by_name=True)

    key: str
    """Host name in lower case, else the IP address. Send it as ``host`` to
    ``get_network_host_flows()``."""
    host: str | None = None
    """``None`` when no host name is known, or when several names resolved to the address."""
    ips: list[str]
    ports: list[int]
    """Remote ports. Port ``0`` is left out."""
    protocols: list[str]
    """The sensor's protocol labels of the rows and alerts of the endpoint, in upper case, for
    example ``DNS``, ``TLS`` or ``QUIC``."""
    source: NetworkAttribution
    """The strongest row source: ``sample``, ``sample_child``, ``sensor_only``, then
    ``windows_background``."""
    first_timeshift_ms: float | None = Field(default=None, alias="firstTimeshiftMs")
    """Milliseconds from the capture start to the first row. ``None`` when no row has a time."""
    last_timeshift_ms: float | None = Field(default=None, alias="lastTimeshiftMs")
    """Milliseconds from the capture start to the last row. ``None`` when no row has a time."""
    request_count: int = Field(alias="requestCount")
    """DNS queries, HTTP requests and TCP and UDP flows of the endpoint."""
    alert_count: int = Field(alias="alertCount")
    max_alert_severity_level: int | None = Field(default=None, alias="maxAlertSeverityLevel")
    """Highest alert severity, ``1`` (high) to ``4`` (info), on the scale of
    ``NetworkThreat.priority``. ``None`` without alerts."""
    process_ids: list[int] = Field(alias="processIds")
    attribution_note: str | None = Field(default=None, alias="attributionNote")
    group: NetworkHostGroup | None = None
    """The group of the Hosts section of the report: ``sample``, ``shared`` (a shared service
    or infrastructure host, not graded) or ``background``. ``None`` on older servers."""
    grade: IoCGrade | None = None
    """The priority of the host, the grade of its IoC row. ``None`` for ``shared`` and
    ``background`` hosts and on older servers."""
    reasons: list[IoCReason] = Field(default_factory=list)
    """Why the host has its priority. Empty for a ``background`` host."""
    label: IoCLabel | None = None
    """The label of the IoC row of the host, such as ``shared_infrastructure``."""
    label_detail: IoCInfraCategory | None = Field(default=None, alias="labelDetail")
    """The kind of shared infrastructure of a ``shared_infrastructure`` host."""
    detection_level: NetworkHostDetectionLevel | None = Field(default=None, alias="detectionLevel")
    """The highest level of the detections that name the host or its addresses."""
    patterns: list[NetworkHostPattern] = Field(default_factory=list)
    """Traffic patterns of the host: ``beacon``, ``restart_loop``, ``refused_mail``."""
    ioc_id: str | None = Field(default=None, alias="iocId")
    """``IoC.id`` of the IoC row the priority comes from."""
    rank: int | None = None
    """The position of the host in the Hosts section, 0 first. ``None`` on older servers."""


class NetworkHostSummary(BaseModel):
    """The counts of the Hosts section of the report, over every endpoint of the run."""

    model_config = ConfigDict(populate_by_name=True)

    host_count: int = Field(alias="hostCount")
    """Hosts of the ``sample`` group."""
    rated_count: int = Field(alias="ratedCount")
    """Hosts of the ``sample`` group that a Malicious or Suspicious detection names."""
    protocols: list[str] = Field(default_factory=list)
    """The sensor's protocol labels of the most ``sample`` hosts, at most four, in upper case,
    for example ``DNS`` or ``TLS``."""
    shared_count: int = Field(alias="sharedCount")
    background_count: int = Field(alias="backgroundCount")
    background_with_alerts: int = Field(alias="backgroundWithAlerts")
    truncated: bool = False
    """``True`` when the server read only part of the network rows of the run, so the counts
    are a lower limit."""


class NetworkEndpoints(ListEnvelopeFields):
    """The endpoints of a submission, in the order of the ``sort`` parameter. The server
    default is the Hosts order of the report (``sort="priority"``, by ``rank``). ``total``
    counts the endpoints before ``page_size``; it is a lower limit when ``truncated`` is
    ``True``."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[NetworkEndpoint]
    truncated: bool
    summary: NetworkHostSummary | None = None
    """The counts of the Hosts section, whatever ``attribution``, ``group`` and ``page_size`` say.
    ``None`` when the server cannot read the IoC rows of the run and on older servers."""


class NetworkHostFlowMethod(BaseModel):
    """One HTTP method of a flow, with its request count."""

    model_config = ConfigDict(populate_by_name=True)

    method: str
    count: int


class NetworkHostFlow(BaseModel):
    """The rows of one host with the same protocol, remote address and ports."""

    model_config = ConfigDict(populate_by_name=True)

    protocol: NetworkHostFlowProtocol
    ip_version: int | None = Field(default=None, alias="ipVersion")
    """IP version of ``remote_ip``: ``4`` or ``6``. ``None`` for a DNS query."""
    remote_ip: str | None = Field(default=None, alias="remoteIp")
    """``None`` for a DNS query."""
    remote_port: int | None = Field(default=None, alias="remotePort")
    local_port: int | None = Field(default=None, alias="localPort")
    """Set only for a TCP or UDP flow."""
    count: int
    bytes_sent: int | None = Field(default=None, alias="bytesSent")
    bytes_received: int | None = Field(default=None, alias="bytesReceived")
    first_timeshift_ms: float | None = Field(default=None, alias="firstTimeshiftMs")
    """Milliseconds from the capture start to the first row of the flow."""
    last_timeshift_ms: float | None = Field(default=None, alias="lastTimeshiftMs")
    """Milliseconds from the capture start to the last row of the flow."""
    process_ids: list[int] = Field(alias="processIds")
    """Up to 5 process IDs."""
    methods: list[NetworkHostFlowMethod]
    """HTTP only: up to 5 methods, the most frequent first."""
    sample_paths: list[str] = Field(alias="samplePaths")
    """HTTP only: up to 5 request URLs as the sensor recorded them. The URLs are not masked."""


class NetworkHostFlowTotals(BaseModel):
    """Rows of the host for each protocol."""

    model_config = ConfigDict(populate_by_name=True)

    dns_queries: int = Field(alias="dnsQueries")
    http_requests: int = Field(alias="httpRequests")
    tcp_flows: int = Field(alias="tcpFlows")
    udp_flows: int = Field(alias="udpFlows")


class NetworkHostAlert(BaseModel):
    """The network alerts of a host with the same signature and severity."""

    model_config = ConfigDict(populate_by_name=True)

    signature: str
    severity: int | None = None
    """``1`` (high) to ``4`` (info). ``None`` when the alert does not record it."""
    count: int
    first_timeshift_ms: float | None = Field(default=None, alias="firstTimeshiftMs")
    """Milliseconds from the capture start to the first alert of the group."""


class NetworkHostFlows(CursorEnvelopeFields):
    """One page of the flows of one endpoint, in the cursor list envelope. ``total`` is
    always ``None``; ``iter_network_host_flows()`` follows ``next``."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[NetworkHostFlow]
    """The flows of this page."""
    totals: NetworkHostFlowTotals
    """The same on every page."""
    alerts: list[NetworkHostAlert] = Field(default_factory=list)
    """Up to 20 alert groups of the host, the most severe first. The same on every page.
    Empty when the server sends no alert groups."""
    truncated: bool
    """``True`` when the server read only the first 5000 rows of a source. Then the flows,
    totals and alert counts are a lower limit."""


class TypedCredential(BaseModel):
    """A send of the fake identity that Human Simulation typed, to another site.

    Every value is the value that the run recorded. The API does not mask them.
    """

    model_config = ConfigDict(populate_by_name=True)

    page_origin: str | None = Field(default=None, alias="pageOrigin")
    """The page that the identity was typed into, or ``window:<image>`` for a login window."""
    sent_to: str | None = Field(default=None, alias="sentTo")
    """The receiver: the host of the request, or the name or address of the server."""
    channel: TypedCredentialChannel | None = None
    """How the values left the analysis machine: ``https``, ``http``, ``smtp``, ``ftp``,
    ``tcp``, ``udp`` or ``dns``."""
    method: str | None = None
    """The HTTP method, or the SMTP or FTP command. ``None`` on other channels."""
    target: str | None = None
    """The HTTP request target, or the DNS name. ``None`` on other channels."""
    fields: list[TypedCredentialField] = Field(default_factory=list)
    """The identity values found in the send: ``email``, ``password`` or both."""
    password_sent: bool | None = Field(default=None, alias="passwordSent")
    """``True`` when the typed password was in the send."""
    server_ip: str | None = Field(default=None, alias="serverIp")
    server_port: int | None = Field(default=None, alias="serverPort")
    first_seen_at: datetime | None = Field(default=None, alias="firstSeenAt")
    """Capture time of the first send. ``None`` when unknown."""
    score: int | None = None
    level: ThreatLevel | str | None = None
    """Level of the finding. Every send is ``malicious``."""
    text: str | None = None
    """The finding text of the report. Show it, do not parse it."""

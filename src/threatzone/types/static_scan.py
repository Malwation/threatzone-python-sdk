"""Static scan type definitions.

Mirrors the `static-scan.response.dto.ts` DTO in the Threat.Zone Public API.

The `/static-scan` response is a per-format discriminated singleton (not an
items envelope). Common fields are always present; format-specific keys are
inlined at the top level and selected by ``format``. The response model keeps
them (``extra="allow"``). ``StaticScanResponse.pe``, ``elf``, ``office``,
``pdf`` and ``apk`` read them into typed models; the keys of other formats stay
in ``.model_extra``.

Keys inside a format section are engine keys as the engine writes them
(snake_case). The model field has the same name and no alias.
"""

from __future__ import annotations

from typing import Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from .common import ListEnvelopeFields, ThreatLevel

StringObservableKind = (
    Literal[
        "url",
        "domain",
        "ip",
        "email",
        "wallet",
        "bot-token",
        "webhook",
        "command",
        "registry",
        "path",
    ]
    | str
)


_FormatModel = TypeVar("_FormatModel", bound=BaseModel)


class StaticScanFileInfo(BaseModel):
    """File identity and hash information for a static scan report."""

    model_config = ConfigDict(populate_by_name=True)

    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    ssdeep: str | None = None
    mime_type: str | None = Field(default=None, alias="mimeType")
    file_type: str | None = Field(default=None, alias="fileType")
    entropy: float | None = None
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """File size in bytes."""
    real_filename: str | None = Field(default=None, alias="realFilename")
    real_sha256: str | None = Field(default=None, alias="realSha256")


class StaticScanOneNoteEmbeddedFile(BaseModel):
    """A file embedded inside a OneNote document (``oneNoteEmbeddedFiles[]``)."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Size of the embedded file in bytes."""
    type: str | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    artifact_id: str | None = Field(default=None, alias="artifactId")
    download_link: str | None = Field(default=None, alias="downloadLink")
    display_name: str | None = Field(default=None, alias="displayName")
    mime_type: str | None = Field(default=None, alias="mimeType")
    extension: str | None = None
    identity: str | None = None
    entropy: float | None = None
    last_modified_time: str | None = Field(default=None, alias="lastModifiedTime")
    embedded_file_name: str | None = Field(default=None, alias="embeddedFileName")
    source_filepath: str | None = Field(default=None, alias="sourceFilepath")


class StaticScanExport(BaseModel):
    """One export table entry of a PE or Office binary."""

    model_config = ConfigDict(populate_by_name=True)

    address: str | None = None
    name: str | None = None


class StaticScanSection(BaseModel):
    """One PE section table entry."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    virtual_address: str | None = None
    virtual_size: str | None = None
    raw_size: str | None = None
    entropy: float | None = None
    md5: str | None = None
    characteristics: str | None = None
    readable_characteristics: list[str] = Field(default_factory=list)


class StaticScanResource(BaseModel):
    """One PE resource entry."""

    model_config = ConfigDict(populate_by_name=True)

    rtype: str | None = None
    name: str | None = None
    id: str | None = None
    size: str | None = None
    """Resource size as the engine writes it (a hex string)."""
    offset: str | None = None
    resource_magic: str | None = None
    lang: str | None = None
    sublang: str | None = None
    sha256: str | None = None
    entropy: float | None = None


class StaticScanDebugInfo(BaseModel):
    """One debug directory entry."""

    model_config = ConfigDict(populate_by_name=True)

    time_date_stamp: str | None = None
    major_version: int | None = None
    minor_version: int | None = None
    size: int | None = None
    """Size of the debug data in bytes."""
    address_of_rawdata: int | None = None
    pointer_to_rawdata: int | None = None
    type: str | None = None
    pdb_file_name: str | None = None


class StaticScanEmbeddedFile(BaseModel):
    """A file embedded inside an Office or PDF document."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    """Size of the embedded file in bytes."""
    type: str | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    artifact_id: str | None = Field(default=None, alias="artifactId")
    """Artifact ID of the embedded file. ``None`` when no artifact was stored."""
    download_link: str | None = Field(default=None, alias="downloadLink")
    """Relative download URL of the embedded file. ``None`` when no artifact was stored."""
    display_name: str | None = Field(default=None, alias="displayName")
    mime_type: str | None = Field(default=None, alias="mimeType")


class StaticScanMacroItem(BaseModel):
    """One keyword match of a macro analysis."""

    model_config = ConfigDict(populate_by_name=True)

    keyword: str | None = None
    description: str | None = None


class StaticScanMacroAnalysis(BaseModel):
    """Macro analysis result: auto-run keywords, suspicious patterns and IOCs."""

    model_config = ConfigDict(populate_by_name=True)

    auto_exec: list[StaticScanMacroItem] = Field(default_factory=list)
    suspicious: list[StaticScanMacroItem] = Field(default_factory=list)
    ioc: list[StaticScanMacroItem] = Field(default_factory=list)


class StaticScanPeInfo(BaseModel):
    """PE or .NET binary metadata (``peExeInfo``)."""

    model_config = ConfigDict(populate_by_name=True)

    checksum: bool | None = None
    has_overlay: bool | None = None
    overlay_entropy: float | None = None
    imphash: str | None = None
    packed: bool | None = None
    packer: str | None = None


class StaticScanPeRichHeaderEntry(BaseModel):
    """One compiler entry of the PE rich header."""

    model_config = ConfigDict(populate_by_name=True)

    comp_id: int | None = None
    resource_count: int | None = None
    linker: str | None = None


class StaticScanPeRichHeader(BaseModel):
    """PE rich header: hash, checksum, compiler entries and key."""

    model_config = ConfigDict(populate_by_name=True)

    rich_header_hash: str | None = None
    checksum: str | None = None
    comp_information: list[StaticScanPeRichHeaderEntry] = Field(default_factory=list)
    key: str | None = None
    raw_data: str | None = None
    clear_data: str | None = None


class StaticScanPeCompilerFlags(BaseModel):
    """Security flags set by the compiler and linker."""

    model_config = ConfigDict(populate_by_name=True)

    is_aslr: bool | None = None
    is_nxcompat: bool | None = None
    is_seh: bool | None = None
    is_cfg: bool | None = None
    is_gs: bool | None = None


class StaticScanPeFileHeader(BaseModel):
    """PE file and optional header values."""

    model_config = ConfigDict(populate_by_name=True)

    machine: str | None = None
    image_base: str | None = None
    entrypoint_name: str | None = None
    number_of_sections: int | None = None
    time_date_stamp: str | None = None
    pointer_to_symbol_table: int | None = None
    number_of_symbols: int | None = None
    size_of_optional_header: str | None = None
    compiler_flags: StaticScanPeCompilerFlags | None = None


class StaticScanPeHeaders(BaseModel):
    """PE rich header and file header (``peExeHeaders``)."""

    model_config = ConfigDict(populate_by_name=True)

    rich: StaticScanPeRichHeader | None = None
    """``None`` when the binary has no rich header."""
    file: StaticScanPeFileHeader | None = None


class StaticScanCharacteristicFlags(BaseModel):
    """A characteristics value and its flag names."""

    model_config = ConfigDict(populate_by_name=True)

    characteristics: str | None = None
    readable_characteristics: list[str] = Field(default_factory=list)


class StaticScanPeCharacteristics(BaseModel):
    """File and DLL characteristics flags of a PE binary."""

    model_config = ConfigDict(populate_by_name=True)

    file: StaticScanCharacteristicFlags | None = None
    dll: StaticScanCharacteristicFlags | None = None


class StaticScanPeAssemblyInfo(BaseModel):
    """.NET assembly information."""

    model_config = ConfigDict(populate_by_name=True)

    entrypoint: str | None = None
    machine: str | None = None
    runtime: str | None = None
    characteristics: str | None = None
    has_resource: bool | None = None
    has_exported_types: bool | None = None
    function_count: int | None = None
    is_visual_basic: bool | None = None


class StaticScanPeDeobfuscationResult(BaseModel):
    """.NET deobfuscation counters."""

    model_config = ConfigDict(populate_by_name=True)

    decrypted_sizeof: int | None = None
    decrypted_constant: int | None = None
    decrypted_calli: int | None = None
    decrypted_proxy: int | None = None
    decrypted_math: int | None = None


class StaticScanPeImportEntry(BaseModel):
    """One import address table entry."""

    model_config = ConfigDict(populate_by_name=True)

    address: str | None = None
    name: str | None = None
    blacklist: bool | None = None
    filename: str | None = None


class StaticScanPeImports(BaseModel):
    """Imported files and import address table entries."""

    model_config = ConfigDict(populate_by_name=True)

    files: list[str] = Field(default_factory=list)
    entries: list[StaticScanPeImportEntry] = Field(default_factory=list)


class StaticScanPeAntiMethods(BaseModel):
    """Anti-analysis technique flags."""

    model_config = ConfigDict(populate_by_name=True)

    anti_tamper: bool | None = None
    anti_dump: bool | None = None
    anti_debug: bool | None = None


class StaticScanPeEmulationResult(BaseModel):
    """One function call seen during emulation."""

    model_config = ConfigDict(populate_by_name=True)

    func_name: str | None = None
    args: list[str] = Field(default_factory=list)
    location: str | None = None
    position: int | None = None
    description: str | None = None


class StaticScanPe(BaseModel):
    """Format keys of an ``exe`` or ``dotnet`` static scan report.

    Read it with ``StaticScanResponse.pe``. A section the report does not
    contain is ``None``.
    """

    model_config = ConfigDict(populate_by_name=True)

    pe_exe_info: StaticScanPeInfo | None = Field(default=None, alias="peExeInfo")
    pe_exe_headers: StaticScanPeHeaders | None = Field(default=None, alias="peExeHeaders")
    characteristics: StaticScanPeCharacteristics | None = None
    assembly_info: StaticScanPeAssemblyInfo | None = Field(default=None, alias="assemblyInfo")
    """.NET assembly information. ``None`` for a native binary."""
    deobfuscation_result: StaticScanPeDeobfuscationResult | None = Field(
        default=None, alias="deobfuscationResult"
    )
    imports: StaticScanPeImports | None = None
    pe_exe_exports: list[StaticScanExport] | None = Field(default=None, alias="peExeExports")
    anti_methods: StaticScanPeAntiMethods | None = Field(default=None, alias="antiMethods")
    emulation_results: list[StaticScanPeEmulationResult] | None = Field(
        default=None, alias="emulationResults"
    )
    pe_exe_sections: list[StaticScanSection] | None = Field(default=None, alias="peExeSections")
    pe_exe_resources: list[StaticScanResource] | None = Field(default=None, alias="peExeResources")
    pe_exe_debug_info: list[StaticScanDebugInfo] | None = Field(
        default=None, alias="peExeDebugInfo"
    )


class StaticScanElfHeader(BaseModel):
    """ELF header values."""

    model_config = ConfigDict(populate_by_name=True)

    magic: str | None = None
    iden_class: str | None = None
    endianness: str | None = None
    version: str | None = None
    os_abi: str | None = None
    abi_version: int | None = None
    file_type: str | None = None
    """ELF object type, for example ``EXEC`` or ``DYN``."""
    machine_type: str | None = None
    object_file_version: str | None = None
    entry_point: str | None = None
    program_header_offset: str | None = None
    section_header_offset: str | None = None
    processor_flags: str | None = None
    arch_flags: list[str] = Field(default_factory=list)
    header_size: int | None = None
    program_header_size: int | None = None
    section_header_size: int | None = None
    number_of_sections: int | None = None
    string_index: int | None = None


class StaticScanElfSection(BaseModel):
    """One ELF section table entry."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    type: str | None = None
    virtual_address: str | None = None
    offset: int | None = None
    size: int | None = None
    """Section size in bytes."""
    flags: list[str] = Field(default_factory=list)
    entropy: float | None = None
    segments: list[str] = Field(default_factory=list)


class StaticScanElfSegment(BaseModel):
    """One ELF program segment."""

    model_config = ConfigDict(populate_by_name=True)

    type: str | None = None
    flags: list[str] = Field(default_factory=list)
    file_offset: str | None = None
    virtual_address: str | None = None
    virtual_size: int | None = None
    physical_size: int | None = None
    alignment: int | None = None
    sections: list[str] = Field(default_factory=list)


class StaticScanElfDynamicEntry(BaseModel):
    """One dynamic linker entry."""

    model_config = ConfigDict(populate_by_name=True)

    tag: str | None = None
    value: str | None = None
    info: str | None = None


class StaticScanElfSymbol(BaseModel):
    """One ELF symbol table entry."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    type: str | None = None
    value: str | None = None
    visibility: str | None = None
    binding: str | None = None
    i_e: str | None = None
    version: str | None = None


class StaticScanElfSymbols(BaseModel):
    """Static and dynamic ELF symbol tables."""

    model_config = ConfigDict(populate_by_name=True)

    static: list[StaticScanElfSymbol] = Field(default_factory=list)
    dynamic: list[StaticScanElfSymbol] = Field(default_factory=list)


class StaticScanElf(BaseModel):
    """Format keys of an ``elf`` static scan report.

    Read it with ``StaticScanResponse.elf``. A section the report does not
    contain is ``None``.
    """

    model_config = ConfigDict(populate_by_name=True)

    elf_header: StaticScanElfHeader | None = Field(default=None, alias="elfHeader")
    elf_sections: list[StaticScanElfSection] | None = Field(default=None, alias="elfSections")
    dynamic_entries: list[StaticScanElfDynamicEntry] | None = Field(
        default=None, alias="dynamicEntries"
    )
    symbols: StaticScanElfSymbols | None = None
    segments: list[StaticScanElfSegment] | None = None


class StaticScanOfficeExternalRelationship(BaseModel):
    """One external relationship of an Office document."""

    model_config = ConfigDict(populate_by_name=True)

    relationship: str | None = None
    target: str | None = None


class StaticScanOfficeInfo(BaseModel):
    """Office document metadata: VBA stomping, VBA project hash, relationships, DDE links."""

    model_config = ConfigDict(populate_by_name=True)

    vba_stomping: bool | None = None
    vba_project_bin_hash: str | None = None
    external_relationships: list[StaticScanOfficeExternalRelationship] = Field(default_factory=list)
    dde_links: list[str] = Field(default_factory=list)


class StaticScanOfficeOleStream(BaseModel):
    """One OLE stream with its VBA file name and source code."""

    model_config = ConfigDict(populate_by_name=True)

    stream: str | None = None
    vba_filename: str | None = None
    vba_code: str | None = None


class StaticScanOffice(BaseModel):
    """Format keys of an ``office`` static scan report.

    Read it with ``StaticScanResponse.office``. A section the report does not
    contain is ``None``.
    """

    model_config = ConfigDict(populate_by_name=True)

    xlm_macro: str | None = Field(default=None, alias="xlmMacro")
    office_info: StaticScanOfficeInfo | None = Field(default=None, alias="officeInfo")
    office_exports: list[StaticScanExport] | None = Field(default=None, alias="officeExports")
    office_sections: list[StaticScanSection] | None = Field(default=None, alias="officeSections")
    office_resources: list[StaticScanResource] | None = Field(default=None, alias="officeResources")
    office_debug_info: list[StaticScanDebugInfo] | None = Field(
        default=None, alias="officeDebugInfo"
    )
    ole_streams: list[StaticScanOfficeOleStream] | None = Field(default=None, alias="oleStreams")
    office_embedded_files: list[StaticScanEmbeddedFile] | None = Field(
        default=None, alias="officeEmbeddedFiles"
    )
    office_macro_analysis: StaticScanMacroAnalysis | None = Field(
        default=None, alias="officeMacroAnalysis"
    )


class StaticScanPdfInfo(BaseModel):
    """PDF structure values: version, page count, EOF markers, stream entropy."""

    model_config = ConfigDict(populate_by_name=True)

    pdf_version: str | None = None
    page_count: int | None = None
    count_of_eof: int | None = None
    data_after_eof: int | None = None
    entropy_in_streams: float | None = None
    entropy_out_of_streams: float | None = None


class StaticScanPdfDocumentMetadata(BaseModel):
    """PDF document metadata. Dates are the PDF date strings as written in the file."""

    model_config = ConfigDict(populate_by_name=True)

    title: str | None = None
    author: str | None = None
    subject: str | None = None
    creator: str | None = None
    producer: str | None = None
    creation_date: str | None = None
    modification_date: str | None = None
    trapped: bool | None = None


class StaticScanPdfKeyword(BaseModel):
    """One PDF keyword with its count and risk flag."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    count: int | None = None
    risky: bool | None = None


class StaticScanPdfAction(BaseModel):
    """A PDF action. One group of fields is set: launch, JavaScript or URI."""

    model_config = ConfigDict(populate_by_name=True)

    launched_file: str | None = None
    parameter: str | None = None
    javascript: str | None = None
    uri: str | None = None


class StaticScanPdfPageAction(BaseModel):
    """The open and close actions of one page."""

    model_config = ConfigDict(populate_by_name=True)

    type: Literal["page_action"] | str | None = None
    page_index: int | None = None
    open: StaticScanPdfAction | None = None
    close: StaticScanPdfAction | None = None


class StaticScanPdfActions(BaseModel):
    """Page actions and document open actions of a PDF."""

    model_config = ConfigDict(populate_by_name=True)

    page: list[StaticScanPdfPageAction] = Field(default_factory=list)
    open_action: list[dict[str, object]] = Field(default_factory=list, alias="openAction")
    """Document open actions. The engine writes the keys, and they change with the action type."""


class StaticScanPdfReportInfo(BaseModel):
    """PDF overlay data flag and XFA resource."""

    model_config = ConfigDict(populate_by_name=True)

    overlay_data: bool | None = None
    xfa_resource: str | None = None


class StaticScanPdf(BaseModel):
    """Format keys of a ``pdf`` static scan report.

    Read it with ``StaticScanResponse.pdf``. A section the report does not
    contain is ``None``.
    """

    model_config = ConfigDict(populate_by_name=True)

    pdf_info: StaticScanPdfInfo | None = Field(default=None, alias="pdfInfo")
    document_metadata: StaticScanPdfDocumentMetadata | None = Field(
        default=None, alias="documentMetadata"
    )
    keywords: list[StaticScanPdfKeyword] | None = None
    javascript_codes: list[str] | None = Field(default=None, alias="javascriptCodes")
    pdf_embedded_files: list[StaticScanEmbeddedFile] | None = Field(
        default=None, alias="pdfEmbeddedFiles"
    )
    pdf_report_info: StaticScanPdfReportInfo | None = Field(default=None, alias="pdfReportInfo")
    actions: StaticScanPdfActions | None = None


class StaticScanApkInfo(BaseModel):
    """APK application metadata."""

    model_config = ConfigDict(populate_by_name=True)

    application_name: str | None = None
    package_name: str | None = None
    version_code: str | None = None
    version_name: str | None = None
    target_sdk_version: str | None = None
    max_sdk_version: str | None = None
    min_sdk_version: str | None = None
    main_activity: str | None = None


class StaticScanApkFirebaseDb(BaseModel):
    """One Firebase database URL found in the APK."""

    model_config = ConfigDict(populate_by_name=True)

    url: str | None = None
    online: bool | None = None


class StaticScanApkReportInfo(BaseModel):
    """Firebase database entries and the detected unpacker."""

    model_config = ConfigDict(populate_by_name=True)

    firebase_db: list[StaticScanApkFirebaseDb] = Field(default_factory=list)
    unpacker: str | None = None


class StaticScanApkCertificate(BaseModel):
    """One APK signing certificate."""

    model_config = ConfigDict(populate_by_name=True)

    subject: str | None = None
    signature_algorithm: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    hash_algorithm: str | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    sha512: str | None = None
    public_key_algorithm: str | None = None
    bit_size: int | None = None


class StaticScanApkSignerCertificate(BaseModel):
    """APK signature scheme flags and certificate chain."""

    model_config = ConfigDict(populate_by_name=True)

    signed: bool | None = None
    v1_signature: bool | None = None
    v2_signature: bool | None = None
    v3_signature: bool | None = None
    unique_certificates: int | None = None
    certificates: list[StaticScanApkCertificate] = Field(default_factory=list)


class StaticScanApkPermission(BaseModel):
    """One declared Android permission."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    protection_level: str | None = None
    label: str | None = None
    description: str | None = None


class StaticScanApkComponent(BaseModel):
    """One Android component with its intent filters."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    intents: list[str] = Field(default_factory=list)


class StaticScanApkEntrypoints(BaseModel):
    """APK activities, receivers, services, providers and libraries."""

    model_config = ConfigDict(populate_by_name=True)

    activities: list[StaticScanApkComponent] = Field(default_factory=list)
    receivers: list[StaticScanApkComponent] = Field(default_factory=list)
    services: list[StaticScanApkComponent] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    libraries: list[str] = Field(default_factory=list)


class StaticScanApkTracker(BaseModel):
    """One detected tracker."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    categories: list[str] = Field(default_factory=list)
    url: str | None = None


class StaticScanApkTrackers(BaseModel):
    """Tracker detection summary."""

    model_config = ConfigDict(populate_by_name=True)

    detected_trackers: int | None = None
    total_trackers: int | None = None
    trackers: list[StaticScanApkTracker] = Field(default_factory=list)


class StaticScanApkApiCall(BaseModel):
    """One Android API call found in the DEX bytecode."""

    model_config = ConfigDict(populate_by_name=True)

    class_name: str | None = None
    method: str | None = None
    descriptor: str | None = None


class StaticScanApkIdMatch(BaseModel):
    """Rules of one category that matched a file."""

    model_config = ConfigDict(populate_by_name=True)

    category: str | None = None
    rules: list[str] = Field(default_factory=list)


class StaticScanApkIdItem(BaseModel):
    """String-pattern ID matches of one file in the APK."""

    model_config = ConfigDict(populate_by_name=True)

    filename: str | None = None
    matches: list[StaticScanApkIdMatch] = Field(default_factory=list)


class StaticScanApk(BaseModel):
    """Format keys of an ``apk`` static scan report.

    Read it with ``StaticScanResponse.apk``. A section the report does not
    contain is ``None``.
    """

    model_config = ConfigDict(populate_by_name=True)

    apk_info: StaticScanApkInfo | None = Field(default=None, alias="apkInfo")
    apk_report_info: StaticScanApkReportInfo | None = Field(default=None, alias="apkReportInfo")
    manifest_file_content: str | None = Field(default=None, alias="manifestFileContent")
    """Raw ``AndroidManifest.xml`` content."""
    signer_certificate: StaticScanApkSignerCertificate | None = Field(
        default=None, alias="signerCertificate"
    )
    permissions: list[StaticScanApkPermission] | None = None
    entrypoints: StaticScanApkEntrypoints | None = None
    files: list[str] | None = None
    """File paths inside the APK archive."""
    trackers: StaticScanApkTrackers | None = None
    api_calls: list[StaticScanApkApiCall] | None = Field(default=None, alias="apiCalls")
    ids: list[StaticScanApkIdItem] | None = None


class StaticScanStrings(BaseModel):
    """Extracted strings summary for a static scan report."""

    model_config = ConfigDict(populate_by_name=True)

    total_count: int = Field(alias="totalCount")


class StaticScanDieResult(BaseModel):
    """A single DetectItEasy detection entry."""

    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    string: str | None = None
    type: str | None = None
    version: str | None = None


class StaticScanResponse(BaseModel):
    """Per-submission static analysis report, discriminated by ``format``.

    ``extra="allow"`` keeps the inlined per-format keys (``peExeSections``,
    ``apkInfo``, ``elfHeader``, ...) in ``.model_extra``. The properties
    ``pe``, ``elf``, ``office``, ``pdf`` and ``apk`` return them as typed
    models. Each property is ``None`` when ``format`` is another format.
    """

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    submission: str
    status: str
    format: str
    """Report format, for example ``exe``, ``apk`` or ``elf``."""
    level: ThreatLevel | str
    score: float
    file_info: StaticScanFileInfo | None = Field(default=None, alias="fileInfo")
    strings: StaticScanStrings | None = None
    die_results: list[StaticScanDieResult] = Field(default_factory=list, alias="dieResults")
    analysis_time_seconds: float | None = Field(default=None, alias="analysisTimeSeconds")
    """Static analysis run time in seconds. ``None`` when the engine did not report it."""

    @property
    def one_note_embedded_files(self) -> list[StaticScanOneNoteEmbeddedFile] | None:
        """The typed ``oneNoteEmbeddedFiles`` entries of an ``onenote`` report.

        The raw list stays in ``.model_extra``. The value is None when the
        report has no ``oneNoteEmbeddedFiles`` key.
        """
        raw = (self.model_extra or {}).get("oneNoteEmbeddedFiles")
        if not isinstance(raw, list):
            return None
        return [StaticScanOneNoteEmbeddedFile.model_validate(item) for item in raw]

    @property
    def pe(self) -> StaticScanPe | None:
        """The typed format keys of an ``exe`` or ``dotnet`` report, else None."""
        return self._format_keys(StaticScanPe, "exe", "dotnet")

    @property
    def elf(self) -> StaticScanElf | None:
        """The typed format keys of an ``elf`` report, else None."""
        return self._format_keys(StaticScanElf, "elf")

    @property
    def office(self) -> StaticScanOffice | None:
        """The typed format keys of an ``office`` report, else None."""
        return self._format_keys(StaticScanOffice, "office")

    @property
    def pdf(self) -> StaticScanPdf | None:
        """The typed format keys of a ``pdf`` report, else None."""
        return self._format_keys(StaticScanPdf, "pdf")

    @property
    def apk(self) -> StaticScanApk | None:
        """The typed format keys of an ``apk`` report, else None."""
        return self._format_keys(StaticScanApk, "apk")

    def _format_keys(self, model: type[_FormatModel], *formats: str) -> _FormatModel | None:
        if self.format not in formats:
            return None
        return model.model_validate(self.model_extra or {})


class StringObservable(BaseModel):
    """An observable found in the extracted strings.

    ``value`` and ``source`` always contain the full text. The
    ``secret`` flag is a label for filters only; the SDK does not mask values.
    """

    model_config = ConfigDict(populate_by_name=True)

    kind: StringObservableKind
    value: str
    count: int
    host: str | None = None
    detail: str | None = None
    source: str
    secret: bool
    artifact_id: str | None = Field(default=None, alias="artifactId")
    """``Artifact.id`` of the file that holds the string. ``None`` when unknown."""
    offset: int | None = None
    """Byte offset of the string in that file. ``None`` when unknown."""


class StringFact(BaseModel):
    """A fact that groups extracted strings by purpose. The ``value`` label text can change."""

    model_config = ConfigDict(populate_by_name=True)

    code: str
    value: str
    capability: str | None = None
    matches: list[str] = Field(default_factory=list)
    count: int
    names: list[str] = Field(default_factory=list)


class StringFacts(BaseModel):
    """Response of ``GET /submissions/{uuid}/static-scan/string-facts``."""

    model_config = ConfigDict(populate_by_name=True)

    observables: list[StringObservable] = Field(default_factory=list)
    facts: list[StringFact] = Field(default_factory=list)
    total: int
    truncated: bool


class StringItem(BaseModel):
    """One extracted string of a strings window."""

    model_config = ConfigDict(populate_by_name=True)

    value: str
    from_source: str | None = Field(default=None, alias="fromSource")
    """Where the engine found the string, for example ``ascii`` or ``utf16``. ``None`` when the
    engine recorded none."""
    blacklist: bool
    hint: str | None = None


class StringsPage(ListEnvelopeFields):
    """Response of ``GET /submissions/{uuid}/static-scan/strings/items``, in the list
    envelope."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[StringItem] = Field(default_factory=list)
    total: int
    """Number of strings that match ``search``. Without ``search``, all strings."""
    start: int
    end: int
    download_link: str = Field(alias="downloadLink")

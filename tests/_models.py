"""Shared walk over the response models of ``threatzone.types``."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

import threatzone.types as T

REQUEST_ONLY: frozenset[str] = frozenset()

# The API passes these static-scan sections through with the engine keys as written (snake_case).
STATIC_SCAN_ENGINE_KEY_MODELS: frozenset[str] = frozenset(
    {
        "StaticScanApkApiCall",
        "StaticScanApkCertificate",
        "StaticScanApkComponent",
        "StaticScanApkEntrypoints",
        "StaticScanApkFirebaseDb",
        "StaticScanApkIdItem",
        "StaticScanApkIdMatch",
        "StaticScanApkInfo",
        "StaticScanApkPermission",
        "StaticScanApkReportInfo",
        "StaticScanApkSignerCertificate",
        "StaticScanApkTracker",
        "StaticScanApkTrackers",
        "StaticScanCharacteristicFlags",
        "StaticScanDebugInfo",
        "StaticScanElfDynamicEntry",
        "StaticScanElfHeader",
        "StaticScanElfSection",
        "StaticScanElfSegment",
        "StaticScanElfSymbol",
        "StaticScanExport",
        "StaticScanMacroAnalysis",
        "StaticScanMacroItem",
        "StaticScanOfficeExternalRelationship",
        "StaticScanOfficeInfo",
        "StaticScanOfficeOleStream",
        "StaticScanPdfAction",
        "StaticScanPdfDocumentMetadata",
        "StaticScanPdfInfo",
        "StaticScanPdfKeyword",
        "StaticScanPdfPageAction",
        "StaticScanPdfReportInfo",
        "StaticScanPeAntiMethods",
        "StaticScanPeAssemblyInfo",
        "StaticScanPeCompilerFlags",
        "StaticScanPeDeobfuscationResult",
        "StaticScanPeEmulationResult",
        "StaticScanPeFileHeader",
        "StaticScanPeImportEntry",
        "StaticScanPeImports",
        "StaticScanPeInfo",
        "StaticScanPeRichHeader",
        "StaticScanPeRichHeaderEntry",
        "StaticScanResource",
        "StaticScanSection",
    }
)


def _all_models() -> list[type[BaseModel]]:
    return [
        obj
        for name in T.__all__
        if isinstance(obj := getattr(T, name), type)
        and issubclass(obj, BaseModel)
        and name not in REQUEST_ONLY
    ]


def _dropped_keys(sent: Any, kept: Any, path: str = "$") -> list[str]:
    if isinstance(sent, dict):
        if not isinstance(kept, dict):
            return [path]
        dropped: list[str] = []
        for key, value in sent.items():
            if key not in kept:
                dropped.append(f"{path}.{key}")
            else:
                dropped.extend(_dropped_keys(value, kept[key], f"{path}.{key}"))
        return dropped
    if isinstance(sent, list):
        if not isinstance(kept, list) or len(kept) != len(sent):
            return [path]
        return [
            key
            for index, (item, dumped) in enumerate(zip(sent, kept, strict=True))
            for key in _dropped_keys(item, dumped, f"{path}[{index}]")
        ]
    return []

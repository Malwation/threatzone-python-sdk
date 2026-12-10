"""Configuration type definitions."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MetafieldScanType = Literal["sandbox", "static", "cdr", "url_analysis", "open_in_browser"]
"""Scan type of ``get_metafields()``."""
EnvironmentArchitecture = Literal["x64", "arm64", "x86"] | str
"""CPU architecture of an environment. A newer server can send another value."""
EnvironmentFormat = Literal["dynamic", "open_in_browser"] | str
"""Report format that an environment runs. A newer server can send another value."""


class MetafieldOptionValue(BaseModel):
    """A metafield option value (for select-type metafields)."""

    model_config = ConfigDict(populate_by_name=True)

    value: bool | int | float | str
    label: str
    accessible: bool


class MetafieldOption(BaseModel):
    """A metafield configuration option."""

    model_config = ConfigDict(populate_by_name=True)

    key: str
    label: str
    description: str
    """``long_description`` when the metafield has one, otherwise ``short_description``."""
    short_description: str | None = Field(default=None, alias="shortDescription")
    """A one-line explanation. ``None`` on older servers."""
    long_description: str | None = Field(default=None, alias="longDescription")
    """A longer explanation. ``None`` when the metafield has none and on older servers."""
    type: Literal["boolean", "number", "string", "select"] | str
    default: bool | int | float | str
    active: bool
    accessible: bool
    options: list[MetafieldOptionValue] | None = None
    defaults: dict[str, bool | int | float | str] | None = None
    """Default value of the option for each environment, keyed by the environment key.
    ``None`` when the default does not depend on the environment."""


class Metafields(BaseModel):
    """Metafields grouped by scan type."""

    model_config = ConfigDict(populate_by_name=True)

    sandbox: list[MetafieldOption]
    static: list[MetafieldOption]
    cdr: list[MetafieldOption]
    url_analysis: list[MetafieldOption] = Field(alias="url_analysis")
    open_in_browser: list[MetafieldOption]


class EnvironmentOption(BaseModel):
    """An available operating system environment."""

    model_config = ConfigDict(populate_by_name=True)

    key: str
    name: str
    platform: Literal["windows", "linux", "macos", "android"] | str
    default: bool
    active: bool
    accessible: bool
    formats: list[EnvironmentFormat] = Field(default_factory=list)
    """Report formats that run in this environment, for example ``dynamic``."""
    architecture: EnvironmentArchitecture | None = None
    """CPU architecture of the environment, for example ``x64``."""
    default_for: list[EnvironmentFormat] = Field(default_factory=list, alias="defaultFor")
    """Report formats for which this environment is the default."""


class DevicePresetOption(BaseModel):
    """A browser device preset selectable for the interactive session."""

    model_config = ConfigDict(populate_by_name=True)

    value: str
    """Option slug of the preset, for example ``iphone_15_pro``. Send it as the
    ``device_preset`` metafield of ``create_url_submission()``."""
    name: str
    category: Literal["desktop", "mobile", "tablet"] | str
    base_key: str = Field(alias="baseKey")
    default: bool = False
    accessible: bool | None = None
    """``True`` when the plan of the caller can select the preset. A create request with a
    preset that is not accessible gets 403."""


class ApiVersion(BaseModel):
    """The versions that ``GET /version`` returns."""

    model_config = ConfigDict(populate_by_name=True)

    version: str
    """The build of the Public API service."""
    api_version: str | None = Field(default=None, alias="apiVersion")
    """The SemVer version of the API contract, for example ``3.9.5``. From Threat.Zone v3.9.5
    on, it equals the platform release. ``None`` on servers before Threat.Zone v3.7.1, which
    do not report it."""

"""Network configuration type definitions.

Mirrors the `network-configs.response.dto.ts` DTO in the Threat.Zone Public API.
Secrets (passwords, VPN config file contents) are never part of this contract —
only `has_config_file` indicates whether a file has been uploaded.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .common import ListEnvelopeFields

NetworkConfigType = Literal["proxy", "openvpn", "wireguard"]
NetworkConfigProxyProtocol = Literal["socks5", "http", "https"]


class NetworkConfigListItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: str
    name: str
    type: NetworkConfigType | str
    protocol: NetworkConfigProxyProtocol | str | None = None
    host: str | None = None
    port: int | None = None
    username: str | None = None
    has_config_file: bool = Field(alias="hasConfigFile")
    created_at: datetime | None = Field(default=None, alias="createdAt")
    updated_at: datetime | None = Field(default=None, alias="updatedAt")


class NetworkConfigListResponse(ListEnvelopeFields):
    model_config = ConfigDict(populate_by_name=True)
    items: list[NetworkConfigListItem]

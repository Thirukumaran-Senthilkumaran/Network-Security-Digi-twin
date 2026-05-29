"""Registered connector kinds for API discovery (no secrets)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class ConnectorKindMeta:
    id: str
    display_name: str
    status: str  # "preview" | "planned"
    description: str


_KINDS: tuple[ConnectorKindMeta, ...] = (
    ConnectorKindMeta(
        id="meraki",
        display_name="Cisco Meraki Dashboard",
        status="preview",
        description="Dashboard API v1 — organizations, networks, per-network devices (extend to MX L3/L7).",
    ),
    ConnectorKindMeta(
        id="unifi",
        display_name="Ubiquiti UniFi / Site Manager",
        status="planned",
        description="UniFi Network API / cloud — device and firewall inventory.",
    ),
    ConnectorKindMeta(
        id="omada",
        display_name="TP-Link Omada Cloud",
        status="planned",
        description="Omada SDN cloud API — sites and gateway policies.",
    ),
    ConnectorKindMeta(
        id="sophos_central",
        display_name="Sophos Central",
        status="planned",
        description="Sophos Central partner API — XG / Firewall policies via cloud.",
    ),
)


def list_connector_kinds() -> List[Dict[str, Any]]:
    return [asdict(k) for k in _KINDS]

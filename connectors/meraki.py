"""Cisco Meraki Dashboard API client (read-only inventory).

Uses Dashboard API v1: https://developer.cisco.com/meraki/api-v1/
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

import httpx

from connectors.base import ConnectorAuthError, ConnectorError, ConnectorHTTPError

MERAKI_API_V1 = "https://api.meraki.com/api/v1"


@dataclass
class MerakiSnapshot:
    """Normalized inventory slice suitable for twin ingest (extend as needed)."""

    vendor: str = "meraki"
    fetched_at: str = ""
    organizations: List[Dict[str, Any]] = field(default_factory=list)
    networks_by_org: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    devices_by_network: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.fetched_at:
            self.fetched_at = datetime.now(timezone.utc).isoformat()


class MerakiConnector:
    """Thin read-only wrapper around Dashboard API v1 (orgs, networks, devices).

    Pass ``transport=`` in tests to inject ``httpx.MockTransport``.
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = MERAKI_API_V1,
        timeout: float = 30.0,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        kwargs: Dict[str, Any] = {
            "base_url": base_url.rstrip("/"),
            "headers": headers,
            "timeout": timeout,
        }
        if transport is not None:
            kwargs["transport"] = transport
        self._client = httpx.Client(**kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "MerakiConnector":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _request(self, method: str, path: str, *, params: Optional[Mapping[str, str]] = None) -> Any:
        try:
            r = self._client.request(method, path, params=params)
        except httpx.RequestError as e:
            raise ConnectorError(str(e)) from e

        if r.status_code == 401:
            raise ConnectorAuthError("Meraki API returned 401 — check API key and permissions.")

        if r.status_code >= 400:
            body = (r.text or "")[:500]
            raise ConnectorHTTPError(
                f"Meraki API HTTP {r.status_code}: {body}",
                status_code=r.status_code,
            )

        if r.status_code == 204 or not r.content:
            return None
        return r.json()

    def list_organizations(self) -> List[Dict[str, Any]]:
        data = self._request("GET", "/organizations")
        if not isinstance(data, list):
            return []
        return data

    def list_networks(self, organization_id: str) -> List[Dict[str, Any]]:
        data = self._request("GET", f"/organizations/{organization_id}/networks")
        if not isinstance(data, list):
            return []
        return data

    def list_network_devices(self, network_id: str) -> List[Dict[str, Any]]:
        data = self._request("GET", f"/networks/{network_id}/devices")
        if not isinstance(data, list):
            return []
        return data

    def fetch_snapshot(
        self,
        organization_ids: Optional[List[str]] = None,
        *,
        include_devices: bool = True,
    ) -> MerakiSnapshot:
        orgs = self.list_organizations()
        if organization_ids is not None:
            allow = {oid.strip() for oid in organization_ids if oid.strip()}
            orgs = [o for o in orgs if str(o.get("id", "")) in allow]

        nets: Dict[str, List[Dict[str, Any]]] = {}
        for org in orgs:
            oid = str(org.get("id", ""))
            if not oid:
                continue
            nets[oid] = self.list_networks(oid)

        devices_by_network: Dict[str, List[Dict[str, Any]]] = {}
        if include_devices:
            for _oid, net_list in nets.items():
                for net in net_list:
                    nid = str(net.get("id", ""))
                    if nid:
                        devices_by_network[nid] = self.list_network_devices(nid)

        return MerakiSnapshot(
            organizations=orgs,
            networks_by_org=nets,
            devices_by_network=devices_by_network,
        )

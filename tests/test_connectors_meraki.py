"""Tests for Meraki Dashboard connector (mocked HTTP)."""

import httpx
import pytest

from connectors.base import ConnectorAuthError, ConnectorHTTPError
from connectors.meraki import MerakiConnector, MerakiSnapshot


def _mock_meraki_dispatch(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if request.method == "GET" and path.endswith("/organizations"):
        return httpx.Response(
            200,
            json=[
                {"id": "o_1", "name": "Acme MSP"},
                {"id": "o_2", "name": "Other Org"},
            ],
        )
    if request.method == "GET" and "/organizations/o_1/networks" in path:
        return httpx.Response(
            200,
            json=[
                {"id": "n_1", "name": "Site-A", "organizationId": "o_1", "productTypes": ["appliance"]},
            ],
        )
    if request.method == "GET" and "/networks/n_1/devices" in path:
        return httpx.Response(
            200,
            json=[
                {
                    "serial": "Qxxx-YYYY-ZZZZ",
                    "model": "MX67",
                    "name": "Branch-MX",
                    "networkId": "n_1",
                },
            ],
        )
    if request.method == "GET" and "/organizations/o_2/networks" in path:
        return httpx.Response(200, json=[])
    if request.method == "GET" and "/organizations" in path and "/networks" in path:
        return httpx.Response(200, json=[])
    return httpx.Response(404, text="unexpected path in test mock")


def test_meraki_fetch_snapshot_all_orgs():
    transport = httpx.MockTransport(_mock_meraki_dispatch)
    with MerakiConnector("dummy-key", transport=transport) as c:
        snap = c.fetch_snapshot()
    assert isinstance(snap, MerakiSnapshot)
    assert len(snap.organizations) == 2
    assert set(snap.networks_by_org.keys()) == {"o_1", "o_2"}
    assert len(snap.networks_by_org["o_1"]) == 1
    assert snap.networks_by_org["o_1"][0]["name"] == "Site-A"
    assert "n_1" in snap.devices_by_network
    assert snap.devices_by_network["n_1"][0]["model"] == "MX67"


def test_meraki_fetch_snapshot_skips_devices_when_disabled():
    transport = httpx.MockTransport(_mock_meraki_dispatch)
    with MerakiConnector("dummy-key", transport=transport) as c:
        snap = c.fetch_snapshot(include_devices=False)
    assert snap.devices_by_network == {}


def test_meraki_fetch_snapshot_filtered_orgs():
    transport = httpx.MockTransport(_mock_meraki_dispatch)
    with MerakiConnector("dummy-key", transport=transport) as c:
        snap = c.fetch_snapshot(["o_1"])
    assert len(snap.organizations) == 1
    assert snap.organizations[0]["id"] == "o_1"
    assert list(snap.networks_by_org.keys()) == ["o_1"]


def test_meraki_401_raises_auth_error():
    def h(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Invalid API key")

    transport = httpx.MockTransport(h)
    with MerakiConnector("bad", transport=transport) as c:
        with pytest.raises(ConnectorAuthError):
            c.list_organizations()


def test_meraki_500_raises_http_error():
    def h(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    transport = httpx.MockTransport(h)
    with MerakiConnector("k", transport=transport) as c:
        with pytest.raises(ConnectorHTTPError) as ei:
            c.list_organizations()
        assert ei.value.status_code == 500

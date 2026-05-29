"""API routes for connector framework."""

from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from api.main import app
from connectors.base import ConnectorAuthError
from connectors.meraki import MerakiSnapshot


def test_connectors_kinds_lists_meraki_preview():
    client = TestClient(app)
    r = client.get("/connectors/kinds")
    assert r.status_code == 200
    body = r.json()
    assert "connectors" in body
    kinds = {c["id"]: c for c in body["connectors"]}
    assert kinds["meraki"]["status"] == "preview"
    assert kinds["unifi"]["status"] == "planned"


def test_meraki_inventory_requires_visinet_auth():
    client = TestClient(app)
    r = client.post(
        "/connectors/meraki/inventory",
        headers={"X-Meraki-API-Key": "k"},
        json={},
    )
    assert r.status_code == 401


def test_meraki_inventory_requires_meraki_header():
    client = TestClient(app)
    r = client.post(
        "/connectors/meraki/inventory",
        headers={"Authorization": "Bearer mock-token-demo"},
        json={},
    )
    assert r.status_code == 422


@patch("api.routes.connectors.MerakiConnector")
def test_meraki_inventory_returns_snapshot(mock_conn_cls):
    snap = MerakiSnapshot(
        organizations=[{"id": "o1", "name": "Demo"}],
        networks_by_org={"o1": [{"id": "n1", "name": "Main"}]},
        devices_by_network={},
    )
    instance = MagicMock()
    instance.__enter__.return_value = instance
    instance.__exit__.return_value = False
    instance.fetch_snapshot.return_value = snap
    mock_conn_cls.return_value = instance

    client = TestClient(app)
    r = client.post(
        "/connectors/meraki/inventory",
        headers={
            "Authorization": "Bearer mock-token-demo",
            "X-Meraki-API-Key": "meraki-api-secret",
        },
        json={"include_devices": False},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["vendor"] == "meraki"
    assert body["organizations"][0]["id"] == "o1"
    mock_conn_cls.assert_called_once_with("meraki-api-secret")
    instance.fetch_snapshot.assert_called_once_with(None, include_devices=False)


@patch("api.routes.connectors.MerakiConnector")
def test_meraki_inventory_maps_meraki_401(mock_conn_cls):
    instance = MagicMock()
    instance.__enter__.return_value = instance
    instance.fetch_snapshot.side_effect = ConnectorAuthError("nope")
    mock_conn_cls.return_value = instance

    client = TestClient(app)
    r = client.post(
        "/connectors/meraki/inventory",
        headers={
            "Authorization": "Bearer mock-token-demo",
            "X-Meraki-API-Key": "bad",
        },
        json={},
    )
    assert r.status_code == 401

"""Cloud / controller API connectors (v0.4.0).

Normalizes inventory from vendor dashboards into structured snapshots for the
digital twin and future diff workflows. Text backup parsers live under
``parsers/``; connectors target REST APIs (Meraki, UniFi, …).
"""

from connectors.base import ConnectorAuthError, ConnectorError, ConnectorHTTPError
from connectors.meraki import MERAKI_API_V1, MerakiConnector, MerakiSnapshot
from connectors.registry import ConnectorKindMeta, list_connector_kinds

__all__ = [
    "MERAKI_API_V1",
    "ConnectorAuthError",
    "ConnectorError",
    "ConnectorHTTPError",
    "ConnectorKindMeta",
    "MerakiConnector",
    "MerakiSnapshot",
    "list_connector_kinds",
]

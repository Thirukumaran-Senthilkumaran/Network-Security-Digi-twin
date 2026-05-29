"""Connector discovery and authenticated inventory pulls (API v0.4.x)."""

from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field

from api.deps import require_user
from connectors.base import ConnectorAuthError, ConnectorError, ConnectorHTTPError
from connectors.meraki import MerakiConnector, MerakiSnapshot
from connectors.registry import list_connector_kinds

router = APIRouter()


@router.get("/kinds")
def get_connector_kinds():
    """List supported / planned cloud connector integrations (no credentials)."""
    return {"connectors": list_connector_kinds()}


class MerakiInventoryRequest(BaseModel):
    organization_ids: Optional[List[str]] = Field(None, description="If omitted, all accessible orgs are scanned.")
    include_devices: bool = Field(True, description="If true, GET /networks/{id}/devices per network (extra API calls).")


@router.post("/meraki/inventory")
def meraki_inventory(
    body: MerakiInventoryRequest,
    _user: Dict[str, Any] = Depends(require_user),
    x_meraki_api_key: str = Header(..., alias="X-Meraki-API-Key"),
) -> Dict[str, Any]:
    """Return organizations, networks, and optionally devices using a Meraki Dashboard API key.

    Requires VisiNet bearer auth. Pass the Dashboard API key in ``X-Meraki-API-Key``
    (not logged by Meraki as a body field). The key is held in memory only for this request.
    """
    try:
        with MerakiConnector(x_meraki_api_key.strip()) as client:
            snap: MerakiSnapshot = client.fetch_snapshot(
                body.organization_ids,
                include_devices=body.include_devices,
            )
    except ConnectorAuthError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e)) from e
    except ConnectorHTTPError as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(e),
        ) from e
    except ConnectorError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e)) from e

    return asdict(snap)

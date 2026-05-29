"""Tenant (client environment) management endpoints.

In the pilot SaaS model:
- Each MSP signs up as an Organization.
- Each Organization owns multiple Tenants (their downstream clients).
- Tenants are network environments to be discovered and tracked.
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from api.deps import require_user

router = APIRouter()


class TenantCreate(BaseModel):
    tenant_name: str = Field(..., min_length=1, max_length=120)
    network_range: Optional[str] = ""
    notes: Optional[str] = ""


class TenantOut(BaseModel):
    tenant_id: str
    tenant_name: str
    network_range: str
    notes: str


@router.get("/", response_model=List[TenantOut])
def list_tenants(_user: dict = Depends(require_user)):
    # v0.2.0 placeholder: real DB lookup added in v0.2.1.
    return []


@router.post("/", response_model=TenantOut, status_code=status.HTTP_201_CREATED)
def create_tenant(
    payload: TenantCreate,
    _user: dict = Depends(require_user),
):
    # v0.2.0 placeholder: real DB insert added in v0.2.1.
    return TenantOut(
        tenant_id=payload.tenant_name.lower().replace(" ", "-"),
        tenant_name=payload.tenant_name,
        network_range=payload.network_range or "",
        notes=payload.notes or "",
    )

"""Tenant administration (Wave 4): create tenants, mint keys, revoke keys.

Every route here requires the adjudicator credential — the same one Wave 3C gave the
dismissal verdict, because both are "change what the product believes" actions.

A key is returned ONCE, in the creation response. It is stored as a SHA-256 hash, so
there is no endpoint that can show it again; a lost key is rotated, not recovered. That
is not an inconvenience to fix later — it is the property that makes a database dump
harmless.
"""

from __future__ import annotations


from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api_security import require_adjudicator
from app import store
from app.tenants import (
    TENANT_ROLES,
    create_api_key,
    create_tenant,
    list_tenants,
    revoke_api_key,
)

router = APIRouter(prefix="/api/admin", tags=["tenants"])


class TenantCreate(BaseModel):
    slug: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=200)
    scan_quota_per_day: int = Field(default=100, ge=0)


class KeyCreate(BaseModel):
    label: str = Field(default="", max_length=120)
    role: str = Field(default="member")


@router.post("/tenants", status_code=201)
async def create_tenant_route(
    body: TenantCreate, _: str = Depends(require_adjudicator)
) -> dict:
    async with store.async_session() as session:
        try:
            return await create_tenant(
                session, body.slug, body.name,
                scan_quota_per_day=body.scan_quota_per_day,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/tenants")
async def list_tenants_route(_: str = Depends(require_adjudicator)) -> dict:
    async with store.async_session() as session:
        return {"tenants": await list_tenants(session)}


@router.post("/tenants/{tenant_id}/keys", status_code=201)
async def create_key_route(
    tenant_id: int, body: KeyCreate, _: str = Depends(require_adjudicator)
) -> dict:
    from app.db.models import Tenant

    if body.role not in TENANT_ROLES:
        raise HTTPException(
            status_code=422,
            detail=f"role must be one of {sorted(TENANT_ROLES)}",
        )
    async with store.async_session() as session:
        tenant = await session.get(Tenant, tenant_id)
        if tenant is None:
            raise HTTPException(status_code=404, detail=f"tenant {tenant_id} not found")
        raw, row = await create_api_key(
            session, tenant_id, label=body.label, role=body.role
        )
    return {
        "api_key": raw,
        "key": row,
        # Said in the response body, not only in the docs: this is the only time the
        # raw value is ever returned.
        "note": "store this now — only its hash is kept and it cannot be shown again",
    }


@router.delete("/keys/{key_id}")
async def revoke_key_route(
    key_id: int, _: str = Depends(require_adjudicator)
) -> dict:
    async with store.async_session() as session:
        revoked = await revoke_api_key(session, key_id)
    if not revoked:
        raise HTTPException(
            status_code=404, detail=f"key {key_id} not found or already revoked"
        )
    return {"revoked": key_id}

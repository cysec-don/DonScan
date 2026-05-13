"""
DonScan — Asset API Endpoints

Asset inventory management: list, get, update, delete, search.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.core.database import get_db
from app.core.security import get_current_active_user, require_role
from app.models.user import User
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.schemas.asset import AssetResponse, AssetUpdate
from app.schemas.common import APIResponse, PaginatedResponse, CreatorInfo

router = APIRouter()


@router.get("", response_model=APIResponse)
async def list_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: Optional[str] = Query(None),
    is_active: Optional[bool] = Query(None),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """List all discovered assets with pagination and filtering."""
    query = select(Asset)
    count_query = select(func.count(Asset.id))

    if search:
        search_filter = Asset.ip_address.ilike(f"%{search}%") | Asset.hostname.ilike(f"%{search}%")
        query = query.where(search_filter)
        count_query = count_query.where(search_filter)

    if is_active is not None:
        query = query.where(Asset.is_active == is_active)
        count_query = count_query.where(Asset.is_active == is_active)

    total = await db.scalar(count_query)
    result = await db.execute(
        query.order_by(Asset.last_seen.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    assets = result.scalars().all()

    return APIResponse(
        success=True,
        data=PaginatedResponse[dict].create(
            items=[AssetResponse.model_validate(a).model_dump() for a in assets],
            total=total or 0,
            page=page,
            page_size=page_size,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{asset_id}", response_model=APIResponse)
async def get_asset(
    asset_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get detailed information about a specific asset."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")

    return APIResponse(
        success=True,
        data=AssetResponse.model_validate(asset).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{asset_id}/vulnerabilities", response_model=APIResponse)
async def get_asset_vulnerabilities(
    asset_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get all vulnerabilities associated with a specific asset."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")

    query = select(Vulnerability).where(Vulnerability.asset_id == asset_id)
    total = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.asset_id == asset_id)
    )
    result = await db.execute(
        query.order_by(Vulnerability.cvss_score.desc().nulls_last())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    vulns = result.scalars().all()

    from app.schemas.vulnerability import VulnerabilityResponse
    return APIResponse(
        success=True,
        data=PaginatedResponse[dict].create(
            items=[VulnerabilityResponse.model_validate(v).model_dump() for v in vulns],
            total=total or 0,
            page=page,
            page_size=page_size,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.put("/{asset_id}", response_model=APIResponse)
async def update_asset(
    asset_id: uuid.UUID,
    update: AssetUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Update asset metadata (tags, notes, etc.)."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")

    if update.hostname is not None:
        asset.hostname = update.hostname
    if update.os_name is not None:
        asset.os_name = update.os_name
    if update.notes is not None:
        asset.notes = update.notes
    if update.tags is not None:
        asset.tags = update.tags
    if update.is_active is not None:
        asset.is_active = update.is_active

    await db.commit()
    await db.refresh(asset)

    return APIResponse(
        success=True,
        message="Asset updated",
        data=AssetResponse.model_validate(asset).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.delete("/{asset_id}", response_model=APIResponse)
async def delete_asset(
    asset_id: uuid.UUID,
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """Delete an asset. Requires admin role."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")

    await db.delete(asset)
    await db.commit()

    return APIResponse(
        success=True,
        message=f"Asset {asset_id} deleted",
        meta=CreatorInfo().model_dump(),
    )

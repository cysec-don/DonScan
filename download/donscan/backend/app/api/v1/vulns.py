"""
DonScan — Vulnerability API Endpoints

Vulnerability search, stats, and triage management.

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
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import VulnerabilityResponse, VulnerabilitySummary, VulnerabilityUpdate
from app.schemas.common import APIResponse, PaginatedResponse, CreatorInfo

router = APIRouter()


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters in user input."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("", response_model=APIResponse)
async def list_vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = Query(None),
    cve_id: Optional[str] = Query(None),
    asset_id: Optional[uuid.UUID] = Query(None),
    exploit_available: Optional[bool] = Query(None),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """List vulnerabilities with filtering and pagination."""
    query = select(Vulnerability)
    count_query = select(func.count(Vulnerability.id))

    if severity:
        query = query.where(Vulnerability.severity == severity)
        count_query = count_query.where(Vulnerability.severity == severity)
    if cve_id:
        query = query.where(Vulnerability.cve_id.ilike(f"%{_escape_like(cve_id)}%", escape="\\"))
        count_query = count_query.where(Vulnerability.cve_id.ilike(f"%{_escape_like(cve_id)}%", escape="\\"))
    if asset_id:
        query = query.where(Vulnerability.asset_id == asset_id)
        count_query = count_query.where(Vulnerability.asset_id == asset_id)
    if exploit_available is not None:
        query = query.where(Vulnerability.exploit_available == exploit_available)
        count_query = count_query.where(Vulnerability.exploit_available == exploit_available)

    total = await db.scalar(count_query)
    result = await db.execute(
        query.order_by(Vulnerability.cvss_score.desc().nulls_last())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    vulns = result.scalars().all()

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


@router.get("/stats", response_model=APIResponse)
async def get_vulnerability_stats(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get vulnerability statistics summary across all assets."""
    total = await db.scalar(select(func.count(Vulnerability.id))) or 0
    critical = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "critical")
    ) or 0
    high = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "high")
    ) or 0
    medium = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "medium")
    ) or 0
    low = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "low")
    ) or 0
    info = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "info")
    ) or 0
    with_exploit = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.exploit_available.is_(True))
    ) or 0
    with_patch = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.patch_available.is_(True))
    ) or 0
    false_positives = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.is_false_positive.is_(True))
    ) or 0
    accepted_risks = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.is_accepted_risk.is_(True))
    ) or 0

    return APIResponse(
        success=True,
        data=VulnerabilitySummary(
            total=total,
            critical=critical,
            high=high,
            medium=medium,
            low=low,
            info=info,
            with_exploit=with_exploit,
            with_patch=with_patch,
            false_positives=false_positives,
            accepted_risks=accepted_risks,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/search", response_model=APIResponse)
async def search_vulnerabilities(
    q: str = Query(..., min_length=2, max_length=500),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Full-text search across vulnerability titles, descriptions, and CVE IDs."""
    escaped_q = _escape_like(q)
    search_filter = (
        Vulnerability.title.ilike(f"%{escaped_q}%", escape="\\")
        | Vulnerability.description.ilike(f"%{escaped_q}%", escape="\\")
        | Vulnerability.cve_id.ilike(f"%{escaped_q}%", escape="\\")
        | Vulnerability.affected_product.ilike(f"%{escaped_q}%", escape="\\")
    )

    total = await db.scalar(select(func.count(Vulnerability.id)).where(search_filter))
    result = await db.execute(
        select(Vulnerability)
        .where(search_filter)
        .order_by(Vulnerability.cvss_score.desc().nulls_last())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    vulns = result.scalars().all()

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


@router.get("/{vuln_id}", response_model=APIResponse)
async def get_vulnerability(
    vuln_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get full details of a specific vulnerability."""
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if vuln is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability not found: {vuln_id}")

    return APIResponse(
        success=True,
        data=VulnerabilityResponse.model_validate(vuln).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.put("/{vuln_id}", response_model=APIResponse)
async def update_vulnerability(
    vuln_id: uuid.UUID,
    update: VulnerabilityUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Update vulnerability triage data (false positive, accepted risk, remediation)."""
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if vuln is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability not found: {vuln_id}")

    if update.is_false_positive is not None:
        vuln.is_false_positive = update.is_false_positive
    if update.is_accepted_risk is not None:
        vuln.is_accepted_risk = update.is_accepted_risk
    if update.remediation is not None:
        vuln.remediation = update.remediation

    await db.commit()
    await db.refresh(vuln)

    return APIResponse(
        success=True,
        message="Vulnerability updated",
        data=VulnerabilityResponse.model_validate(vuln).model_dump(),
        meta=CreatorInfo().model_dump(),
    )

"""
DonScan — Scan API Endpoints

Full CRUD for vulnerability scans with start/stop/monitor capabilities.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_

from app.config import settings
from app.core.database import get_db
from app.core.security import get_current_active_user, require_role
from app.core.exceptions import ScanNotFoundException, ConcurrentScanLimitException, InvalidTargetException
from app.models.user import User
from app.models.scan import Scan
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.schemas.scan import (
    ScanCreate,
    ScanResponse,
    ScanStatusResponse,
    ScanResultResponse,
    ScanResultSummary,
)
from app.schemas.common import APIResponse, PaginatedResponse, CreatorInfo

logger = logging.getLogger(__name__)
router = APIRouter()


def validate_target(target: str) -> str:
    """
    Validate a scan target (IP, domain, CIDR, URL).
    Returns the cleaned target string or raises InvalidTargetException.
    """
    import re
    target = target.strip()

    if not target:
        raise InvalidTargetException(target, "Target cannot be empty")

    # URL pattern
    url_pattern = r'^https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=]+$'
    if re.match(url_pattern, target):
        return target

    # CIDR pattern
    cidr_pattern = r'^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$'
    if re.match(cidr_pattern, target):
        import ipaddress
        try:
            ipaddress.ip_network(target, strict=False)
            return target
        except ValueError as e:
            raise InvalidTargetException(target, str(e))

    # IP range pattern (e.g., 192.168.1.1-100)
    range_pattern = r'^(\d{1,3}\.){3}\d{1,3}-\d{1,3}$'
    if re.match(range_pattern, target):
        return target

    # Single IP pattern
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, target):
        import ipaddress
        try:
            ipaddress.ip_address(target)
            return target
        except ValueError:
            raise InvalidTargetException(target, "Invalid IP address")

    # Domain/hostname pattern
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$'
    if re.match(domain_pattern, target):
        return target

    raise InvalidTargetException(target, "Unrecognized target format")


async def execute_scan(scan_id: uuid.UUID) -> None:
    """
    Background task that executes a vulnerability scan.
    This runs the full scan pipeline: discovery → fingerprinting → CVE mapping.
    """
    from app.core.database import get_session_factory
    from app.engine.network import AsyncNetworkEngine
    from app.core.redis import set_scan_progress

    session_factory = get_session_factory()
    async with session_factory() as db:
        try:
            result = await db.execute(select(Scan).where(Scan.id == scan_id))
            scan = result.scalar_one_or_none()
            if scan is None:
                logger.error(f"Scan {scan_id} not found for execution")
                return

            scan.start()
            await db.commit()

            # Execute the network scan
            engine = AsyncNetworkEngine(
                target=scan.target,
                scan_type=scan.scan_type,
                ports=scan.ports_scanned,
                options=scan.options or {},
            )

            # Run scan with progress tracking
            scan_results = await engine.run(
                progress_callback=lambda p: asyncio.create_task(
                    set_scan_progress(str(scan_id), p)
                )
            )

            # Store discovered assets
            assets = []
            for host_data in scan_results.get("hosts", []):
                asset = Asset(
                    ip_address=host_data.get("ip", ""),
                    hostname=host_data.get("hostname"),
                    os_name=host_data.get("os"),
                    open_ports=host_data.get("ports"),
                    services=host_data.get("services"),
                    scan_id=scan.id,
                )
                db.add(asset)
                assets.append(asset)

            # Flush assets to get their IDs for vulnerability linking
            if assets:
                await db.flush()

            # Store vulnerabilities from CVE engine
            for vuln_data in scan_results.get("vulnerabilities", []):
                # Skip vulns without an asset_id (NOT NULL constraint)
                asset_id = vuln_data.get("asset_id")
                if asset_id is None and assets:
                    # Try to match by IP from the vuln data
                    vuln_ip = vuln_data.get("asset_ip")
                    for a in assets:
                        if vuln_ip and a.ip_address == vuln_ip:
                            asset_id = a.id
                            break
                    # Fall back to first asset if still None
                    if asset_id is None and assets:
                        asset_id = assets[0].id
                if asset_id is None:
                    logger.warning(f"Skipping vuln {vuln_data.get('cve_id')}: no asset_id")
                    continue

                vuln = Vulnerability(
                    cve_id=vuln_data.get("cve_id"),
                    title=vuln_data.get("title", "Unknown"),
                    description=vuln_data.get("description"),
                    severity=vuln_data.get("severity", "info"),
                    cvss_score=vuln_data.get("cvss_score"),
                    cwe_id=vuln_data.get("cwe_id"),
                    exploit_available=vuln_data.get("exploit_available", False),
                    patch_available=vuln_data.get("patch_available", False),
                    references=vuln_data.get("references"),
                    scan_id=scan.id,
                    asset_id=asset_id,
                )
                db.add(vuln)

            scan.complete(results=scan_results)
            await db.commit()
            logger.info(f"Scan {scan_id} completed successfully")

        except Exception as e:
            logger.error(f"Scan {scan_id} failed: {e}")
            try:
                result = await db.execute(select(Scan).where(Scan.id == scan_id))
                scan = result.scalar_one_or_none()
                if scan:
                    scan.fail(str(e))
                    await db.commit()
            except Exception:
                logger.error(f"Failed to update scan {scan_id} failure status")


@router.post("", response_model=APIResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    request: ScanCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Create a new vulnerability scan.
    The scan starts automatically in the background.
    """
    # Validate target
    try:
        validated_target = validate_target(request.target)
    except InvalidTargetException as e:
        raise HTTPException(status_code=400, detail=e.message)

    # Check concurrent scan limit
    running_count = await db.scalar(
        select(func.count(Scan.id)).where(Scan.status == "running")
    )
    if running_count and running_count >= settings.MAX_CONCURRENT_SCANS:
        raise HTTPException(
            status_code=429,
            detail=f"Maximum concurrent scans ({settings.MAX_CONCURRENT_SCANS}) reached",
        )

    scan = Scan(
        name=request.name or f"Scan - {validated_target}",
        target=validated_target,
        scan_type=request.scan_type,
        ports_scanned=request.ports,
        options=request.options,
        created_by=current_user.id,
    )
    db.add(scan)
    await db.flush()
    await db.refresh(scan)

    # Start scan in background
    background_tasks.add_task(execute_scan, scan.id)

    return APIResponse(
        success=True,
        message="Scan created and started",
        data=ScanResponse.model_validate(scan).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("", response_model=APIResponse)
async def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """List all scans with pagination and optional status filter."""
    query = select(Scan)
    count_query = select(func.count(Scan.id))

    if status_filter:
        query = query.where(Scan.status == status_filter)
        count_query = count_query.where(Scan.status == status_filter)

    total = await db.scalar(count_query)
    result = await db.execute(
        query.order_by(Scan.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    scans = result.scalars().all()

    return APIResponse(
        success=True,
        data=PaginatedResponse[dict].create(
            items=[ScanResponse.model_validate(s).model_dump() for s in scans],
            total=total or 0,
            page=page,
            page_size=page_size,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{scan_id}", response_model=APIResponse)
async def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get detailed information about a specific scan."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    return APIResponse(
        success=True,
        data=ScanResponse.model_validate(scan).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{scan_id}/status", response_model=APIResponse)
async def get_scan_status(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get lightweight scan status for polling (efficient for real-time updates)."""
    from app.core.redis import get_scan_progress

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    # Get real-time progress from Redis if available
    redis_progress = await get_scan_progress(str(scan_id))
    progress = redis_progress if redis_progress is not None else scan.progress

    return APIResponse(
        success=True,
        data=ScanStatusResponse(
            id=scan.id,
            status=scan.status,
            progress=progress,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            error_message=scan.error_message,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{scan_id}/results", response_model=APIResponse)
async def get_scan_results(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Get the full results of a completed scan."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    if scan.status != "completed":
        raise HTTPException(status_code=400, detail="Scan results not available yet")

    # Get assets for this scan
    asset_result = await db.execute(select(Asset).where(Asset.scan_id == scan_id))
    assets = asset_result.scalars().all()

    # Get vulnerabilities for this scan
    vuln_result = await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))
    vulns = vuln_result.scalars().all()

    # Build summary
    summary = ScanResultSummary(
        total_assets=len(assets),
        total_vulnerabilities=len(vulns),
        critical_count=sum(1 for v in vulns if v.severity == "critical"),
        high_count=sum(1 for v in vulns if v.severity == "high"),
        medium_count=sum(1 for v in vulns if v.severity == "medium"),
        low_count=sum(1 for v in vulns if v.severity == "low"),
        info_count=sum(1 for v in vulns if v.severity == "info"),
        top_vulnerabilities=[
            {"cve_id": v.cve_id, "title": v.title, "severity": v.severity, "cvss": v.cvss_score}
            for v in sorted(vulns, key=lambda x: x.cvss_score or 0, reverse=True)[:10]
        ],
    )

    return APIResponse(
        success=True,
        data=ScanResultResponse(
            scan=ScanResponse.model_validate(scan),
            summary=summary,
            assets=[{"ip": a.ip_address, "hostname": a.hostname, "open_ports": a.open_ports} for a in assets],
            vulnerabilities=[
                {"cve_id": v.cve_id, "title": v.title, "severity": v.severity, "cvss": v.cvss_score}
                for v in vulns
            ],
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.delete("/{scan_id}", response_model=APIResponse)
async def delete_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """Delete a scan and all associated results. Requires admin role."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    if scan.status == "running":
        raise HTTPException(status_code=400, detail="Cannot delete a running scan. Stop it first.")

    await db.delete(scan)
    await db.commit()

    return APIResponse(
        success=True,
        message=f"Scan {scan_id} deleted",
        meta=CreatorInfo().model_dump(),
    )


@router.post("/{scan_id}/stop", response_model=APIResponse)
async def stop_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Stop a running scan."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    if scan.status != "running":
        raise HTTPException(status_code=400, detail="Scan is not running")

    scan.cancel()
    await db.commit()

    return APIResponse(
        success=True,
        message=f"Scan {scan_id} cancelled",
        data=ScanResponse.model_validate(scan).model_dump(),
        meta=CreatorInfo().model_dump(),
    )

"""
DonScan — System API Endpoints

Health check, banner, version, and system statistics.

Built by Cysec Don | cysecdon@gmail.com
"""

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.config import settings
from app.core.database import get_db
from app.core.security import require_role
from app.models.user import User
from app.schemas.common import APIResponse, CreatorInfo

router = APIRouter()

# Track application start time for uptime calculation
APP_START_TIME = time.monotonic()


@router.get("/health", response_model=APIResponse)
async def health_check():
    """
    System health check endpoint.
    Returns application status, version, and creator attribution.
    """
    return APIResponse(
        success=True,
        message="DonScan is operational",
        data={
            "status": "ok",
            "version": settings.APP_VERSION,
            "uptime_seconds": round(time.monotonic() - APP_START_TIME, 1),
        },
        meta=CreatorInfo().model_dump(),
    )


@router.get("/banner", response_model=APIResponse)
async def get_banner():
    """
    Returns the DonScan ASCII banner with creator credit.
    """
    banner = f"""
  ____                        ____
 |  _ \\  ___  _ __  ___ _ __ / ___|___  _ __ ___
 | | | |/ _ \\| '_ \\/ __| '_ \\ |   / _ \\| '__/ _ \\
 | |_| | (_) | | | \\__ \\ |_) | |__| (_) | | |  __/
 |____/ \\___/|_| |_|___/ .__/ \\____\\___/|_|  \\___|
                        |_|
  Intelligent Vulnerability Discovery Platform
  Built by {settings.APP_CREATOR} | {settings.APP_CONTACT}
  Version {settings.APP_VERSION}
"""
    return APIResponse(
        success=True,
        message="DonScan banner",
        data={"banner": banner.strip()},
        meta=CreatorInfo().model_dump(),
    )


@router.get("/version", response_model=APIResponse)
async def get_version():
    """Returns detailed version information."""
    return APIResponse(
        success=True,
        data={
            "application": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "description": settings.APP_DESCRIPTION,
            "api_version": "v1",
        },
        meta=CreatorInfo().model_dump(),
    )


@router.get("/stats", response_model=APIResponse)
async def get_system_stats(
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    """
    Returns system-wide statistics: total scans, assets, vulns, users.
    Requires admin role.
    """
    from app.models.scan import Scan
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability
    from app.models.user import User

    total_scans = await db.scalar(select(func.count(Scan.id)))
    total_assets = await db.scalar(select(func.count(Asset.id)))
    total_vulns = await db.scalar(select(func.count(Vulnerability.id)))
    total_users = await db.scalar(select(func.count(User.id)))

    # Vulnerability severity breakdown
    critical = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "critical")
    )
    high = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "high")
    )
    medium = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "medium")
    )
    low = await db.scalar(
        select(func.count(Vulnerability.id)).where(Vulnerability.severity == "low")
    )

    return APIResponse(
        success=True,
        data={
            "scans": {"total": total_scans or 0},
            "assets": {"total": total_assets or 0},
            "vulnerabilities": {
                "total": total_vulns or 0,
                "critical": critical or 0,
                "high": high or 0,
                "medium": medium or 0,
                "low": low or 0,
            },
            "users": {"total": total_users or 0},
        },
        meta=CreatorInfo().model_dump(),
    )

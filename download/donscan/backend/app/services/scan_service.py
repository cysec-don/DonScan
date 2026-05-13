"""
DonScan — Scan Service

Business logic for scan lifecycle management.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
import logging
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.models.scan import Scan
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)


class ScanService:
    """Service class for scan operations."""

    @staticmethod
    async def get_scan_with_results(scan_id: uuid.UUID, db: AsyncSession) -> Optional[dict]:
        """Get a scan with all associated assets and vulnerabilities."""
        scan_result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_result.scalar_one_or_none()
        if scan is None:
            return None

        asset_result = await db.execute(select(Asset).where(Asset.scan_id == scan_id))
        assets = asset_result.scalars().all()

        vuln_result = await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))
        vulns = vuln_result.scalars().all()

        return {
            "scan": scan,
            "assets": assets,
            "vulnerabilities": vulns,
        }

    @staticmethod
    async def count_running_scans(db: AsyncSession) -> int:
        """Count currently running scans."""
        result = await db.scalar(
            select(func.count(Scan.id)).where(Scan.status == "running")
        )
        return result or 0

    @staticmethod
    async def get_recent_scans(limit: int, db: AsyncSession) -> list[Scan]:
        """Get the most recent scans."""
        result = await db.execute(
            select(Scan).order_by(Scan.created_at.desc()).limit(limit)
        )
        return list(result.scalars().all())

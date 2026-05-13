"""Vuln Service — DonScan"""
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.models.vulnerability import Vulnerability
import uuid


class VulnerabilityService:
    """Business logic for vulnerability operations."""

    @staticmethod
    async def get_severity_breakdown(db: AsyncSession) -> dict:
        """Get vulnerability counts by severity."""
        result = {}
        for severity in ["critical", "high", "medium", "low", "info"]:
            count = await db.scalar(
                select(func.count(Vulnerability.id)).where(Vulnerability.severity == severity)
            )
            result[severity] = count or 0
        result["total"] = sum(result.values())
        return result

    @staticmethod
    async def get_top_vulnerabilities(limit: int, db: AsyncSession) -> list[Vulnerability]:
        """Get top vulnerabilities by CVSS score."""
        result = await db.execute(
            select(Vulnerability)
            .order_by(Vulnerability.cvss_score.desc().nulls_last())
            .limit(limit)
        )
        return list(result.scalars().all())

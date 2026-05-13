"""
DonScan — JSON Report Generator

Generates JSON-format vulnerability scan reports.

Built by Cysec Don | cysecdon@gmail.com
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from app.config import settings

logger = logging.getLogger(__name__)


class JSONReportGenerator:
    """Generate vulnerability reports in JSON format."""

    async def generate(self, scan_id: uuid.UUID, report_id: uuid.UUID, db: Any) -> str:
        """
        Generate a JSON report for a completed scan.
        Returns the file path of the generated report.
        """
        from app.models.scan import Scan
        from app.models.asset import Asset
        from app.models.vulnerability import Vulnerability
        from sqlalchemy import select

        # Fetch scan data
        scan_result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_result.scalar_one_or_none()
        if scan is None:
            raise ValueError(f"Scan {scan_id} not found")

        # Fetch assets
        asset_result = await db.execute(select(Asset).where(Asset.scan_id == scan_id))
        assets = asset_result.scalars().all()

        # Fetch vulnerabilities
        vuln_result = await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))
        vulns = vuln_result.scalars().all()

        # Build report structure
        report_data = {
            "report": {
                "id": str(report_id),
                "type": "technical",
                "format": "json",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "generator": "DonScan",
                "creator": settings.APP_CREATOR,
                "contact": settings.APP_CONTACT,
                "version": settings.APP_VERSION,
            },
            "scan": {
                "id": str(scan.id),
                "target": scan.target,
                "type": scan.scan_type,
                "status": scan.status,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "duration_seconds": scan.duration_seconds,
            },
            "summary": {
                "total_assets": len(assets),
                "total_vulnerabilities": len(vulns),
                "critical": sum(1 for v in vulns if v.severity == "critical"),
                "high": sum(1 for v in vulns if v.severity == "high"),
                "medium": sum(1 for v in vulns if v.severity == "medium"),
                "low": sum(1 for v in vulns if v.severity == "low"),
                "info": sum(1 for v in vulns if v.severity == "info"),
            },
            "assets": [
                {
                    "ip_address": a.ip_address,
                    "hostname": a.hostname,
                    "os_name": a.os_name,
                    "open_ports": a.open_ports,
                    "services": a.services,
                }
                for a in assets
            ],
            "vulnerabilities": [
                {
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "description": v.description,
                    "exploit_available": v.exploit_available,
                    "patch_available": v.patch_available,
                    "remediation": v.remediation,
                }
                for v in vulns
            ],
        }

        # Write report file
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        file_path = os.path.join(settings.REPORTS_DIR, f"report_{report_id}.json")

        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, default=str)

        logger.info(f"JSON report generated: {file_path}")
        return file_path

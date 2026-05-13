"""
DonScan — CSV Report Generator

Generates CSV-format vulnerability scan reports.

Built by Cysec Don | cysecdon@gmail.com
"""

import csv
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from app.config import settings

logger = logging.getLogger(__name__)


class CSVReportGenerator:
    """Generate vulnerability reports in CSV format."""

    async def generate(self, scan_id: uuid.UUID, report_id: uuid.UUID, db: Any) -> str:
        """
        Generate a CSV report for a completed scan.
        Returns the file path of the generated report.
        """
        from app.models.scan import Scan
        from app.models.vulnerability import Vulnerability
        from sqlalchemy import select

        # Fetch scan
        scan_result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_result.scalar_one_or_none()
        if scan is None:
            raise ValueError(f"Scan {scan_id} not found")

        # Fetch vulnerabilities
        vuln_result = await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))
        vulns = vuln_result.scalars().all()

        # Write CSV report
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        file_path = os.path.join(settings.REPORTS_DIR, f"report_{report_id}.csv")

        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # Column headers
            writer.writerow([
                "CVE ID", "Title", "Severity", "CVSS Score", "CWE ID",
                "Exploit Available", "Patch Available", "Description",
                "Remediation", "Affected Product", "Affected Version",
                "Published Date", "Modified Date",
            ])

            # Data rows
            for v in sorted(vulns, key=lambda x: x.cvss_score or 0, reverse=True):
                writer.writerow([
                    v.cve_id or "",
                    v.title,
                    v.severity,
                    v.cvss_score or "",
                    v.cwe_id or "",
                    "Yes" if v.exploit_available else "No",
                    "Yes" if v.patch_available else "No",
                    v.description or "",
                    v.remediation or "",
                    v.affected_product or "",
                    v.affected_version or "",
                    v.published_date.isoformat() if v.published_date else "",
                    v.modified_date.isoformat() if v.modified_date else "",
                ])

        logger.info(f"CSV report generated: {file_path}")
        return file_path

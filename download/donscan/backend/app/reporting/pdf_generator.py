"""
DonScan — PDF Report Generator

Generates professional PDF vulnerability scan reports using ReportLab.

Built by Cysec Don | cysecdon@gmail.com
"""

import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from app.config import settings

logger = logging.getLogger(__name__)


class PDFReportGenerator:
    """Generate vulnerability reports in PDF format using ReportLab."""

    async def generate(self, scan_id: uuid.UUID, report_id: uuid.UUID, db: Any) -> str:
        """
        Generate a PDF report for a completed scan.
        Returns the file path of the generated report.
        """
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.colors import HexColor, white, black
            from reportlab.lib.units import mm, inch
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                PageBreak, HRFlowable,
            )
        except ImportError:
            logger.error("ReportLab not installed. Install with: pip install reportlab")
            raise

        from app.models.scan import Scan
        from app.models.vulnerability import Vulnerability
        from sqlalchemy import select

        # Fetch data
        scan_result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_result.scalar_one_or_none()
        if scan is None:
            raise ValueError(f"Scan {scan_id} not found")

        vuln_result = await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))
        vulns = vuln_result.scalars().all()

        # Create PDF
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        file_path = os.path.join(settings.REPORTS_DIR, f"report_{report_id}.pdf")

        doc = SimpleDocTemplate(
            file_path,
            pagesize=A4,
            rightMargin=20*mm,
            leftMargin=20*mm,
            topMargin=20*mm,
            bottomMargin=20*mm,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CustomTitle",
            parent=styles["Title"],
            fontSize=24,
            textColor=HexColor("#1a1a2e"),
            spaceAfter=6,
        )
        subtitle_style = ParagraphStyle(
            "CustomSubtitle",
            parent=styles["Normal"],
            fontSize=12,
            textColor=HexColor("#666666"),
            spaceAfter=4,
        )
        credit_style = ParagraphStyle(
            "Credit",
            parent=styles["Normal"],
            fontSize=9,
            textColor=HexColor("#999999"),
            spaceAfter=12,
        )

        elements = []

        # Title page
        elements.append(Spacer(1, 40*mm))
        elements.append(Paragraph("DonScan", title_style))
        elements.append(Paragraph("Vulnerability Assessment Report", subtitle_style))
        elements.append(Spacer(1, 8*mm))
        elements.append(HRFlowable(width="80%", thickness=2, color=HexColor("#e94560")))
        elements.append(Spacer(1, 8*mm))
        elements.append(Paragraph(f"Target: {scan.target}", styles["Normal"]))
        elements.append(Paragraph(f"Scan Type: {scan.scan_type}", styles["Normal"]))
        elements.append(Paragraph(f"Date: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
        elements.append(Spacer(1, 20*mm))
        elements.append(Paragraph(f"Built by {settings.APP_CREATOR} | {settings.APP_CONTACT}", credit_style))

        elements.append(PageBreak())

        # Executive Summary
        elements.append(Paragraph("Executive Summary", styles["Heading1"]))
        elements.append(Spacer(1, 4*mm))

        severity_counts = {
            "critical": sum(1 for v in vulns if v.severity == "critical"),
            "high": sum(1 for v in vulns if v.severity == "high"),
            "medium": sum(1 for v in vulns if v.severity == "medium"),
            "low": sum(1 for v in vulns if v.severity == "low"),
            "info": sum(1 for v in vulns if v.severity == "info"),
        }

        summary_text = (
            f"A vulnerability assessment was performed against <b>{scan.target}</b> "
            f"on {datetime.now(timezone.utc).strftime('%Y-%m-%d')}. "
            f"The scan identified <b>{len(vulns)}</b> vulnerabilities: "
            f"{severity_counts['critical']} Critical, {severity_counts['high']} High, "
            f"{severity_counts['medium']} Medium, {severity_counts['low']} Low, "
            f"{severity_counts['info']} Informational."
        )
        elements.append(Paragraph(summary_text, styles["Normal"]))
        elements.append(Spacer(1, 8*mm))

        # Severity Summary Table
        severity_data = [
            ["Severity", "Count"],
            ["Critical", str(severity_counts["critical"])],
            ["High", str(severity_counts["high"])],
            ["Medium", str(severity_counts["medium"])],
            ["Low", str(severity_counts["low"])],
            ["Info", str(severity_counts["info"])],
        ]
        severity_table = Table(severity_data, colWidths=[60*mm, 40*mm])
        severity_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#1a1a2e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#cccccc")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, HexColor("#f8f9fa")]),
        ]))
        elements.append(severity_table)
        elements.append(Spacer(1, 8*mm))

        # Vulnerability Details Table
        elements.append(Paragraph("Vulnerability Details", styles["Heading1"]))
        elements.append(Spacer(1, 4*mm))

        if vulns:
            vuln_data = [["CVE ID", "Title", "Severity", "CVSS", "Exploit", "Patch"]]
            for v in sorted(vulns, key=lambda x: x.cvss_score or 0, reverse=True):
                vuln_data.append([
                    v.cve_id or "N/A",
                    v.title[:60] + ("..." if len(v.title) > 60 else ""),
                    v.severity.upper(),
                    str(v.cvss_score) if v.cvss_score else "N/A",
                    "YES" if v.exploit_available else "No",
                    "YES" if v.patch_available else "No",
                ])

            vuln_table = Table(vuln_data, colWidths=[25*mm, 65*mm, 20*mm, 15*mm, 18*mm, 18*mm])
            vuln_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), HexColor("#1a1a2e")),
                ("TEXTCOLOR", (0, 0), (-1, 0), white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#cccccc")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, HexColor("#f8f9fa")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            elements.append(vuln_table)
        else:
            elements.append(Paragraph("No vulnerabilities were discovered.", styles["Normal"]))

        # Footer
        elements.append(Spacer(1, 20*mm))
        elements.append(HRFlowable(width="100%", thickness=1, color=HexColor("#cccccc")))
        elements.append(Paragraph(
            f"Generated by DonScan | Built by {settings.APP_CREATOR} | {settings.APP_CONTACT} | "
            f"Report ID: {report_id}",
            ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7, textColor=HexColor("#999999")),
        ))

        doc.build(elements)
        logger.info(f"PDF report generated: {file_path}")
        return file_path

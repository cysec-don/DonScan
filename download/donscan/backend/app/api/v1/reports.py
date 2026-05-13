"""
DonScan — Report API Endpoints

Generate, list, and download vulnerability reports.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.core.database import get_db
from app.core.security import get_current_active_user
from app.models.user import User
from app.models.scan import Scan
from app.models.report import Report
from app.schemas.report import ReportCreate, ReportResponse
from app.schemas.common import APIResponse, PaginatedResponse, CreatorInfo

router = APIRouter()


@router.post("", response_model=APIResponse, status_code=201)
async def create_report(
    request: ReportCreate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Generate a new vulnerability report for a completed scan.
    Supports PDF, HTML, JSON, CSV, and Markdown formats.
    """
    # Verify scan exists and is completed
    result = await db.execute(select(Scan).where(Scan.id == request.scan_id))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {request.scan_id}")
    if scan.status != "completed":
        raise HTTPException(status_code=400, detail="Can only generate reports for completed scans")

    # Generate report based on format
    report = Report(
        name=request.name,
        report_type=request.report_type,
        format=request.format,
        scan_id=request.scan_id,
        created_by=current_user.id,
    )
    db.add(report)
    await db.flush()
    await db.refresh(report)

    # Generate report file
    try:
        if request.format == "json":
            from app.reporting.json_generator import JSONReportGenerator
            generator = JSONReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)
        elif request.format == "csv":
            from app.reporting.csv_generator import CSVReportGenerator
            generator = CSVReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)
        elif request.format == "html":
            from app.reporting.html_generator import HTMLReportGenerator
            generator = HTMLReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)
        elif request.format == "pdf":
            from app.reporting.pdf_generator import PDFReportGenerator
            generator = PDFReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)
        elif request.format == "md":
            # Markdown format - generate as JSON with markdown extension
            from app.reporting.json_generator import JSONReportGenerator
            generator = JSONReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)
            # Rename to .md extension
            import os
            md_path = file_path.rsplit(".", 1)[0] + ".md"
            os.rename(file_path, md_path)
            file_path = md_path
        else:
            from app.reporting.json_generator import JSONReportGenerator
            generator = JSONReportGenerator()
            file_path = await generator.generate(scan_id=request.scan_id, report_id=report.id, db=db)

        import os
        report.file_path = file_path
        report.file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        from datetime import datetime, timezone
        report.generated_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(report)

    except Exception as e:
        report.file_path = None
        report.summary = f"Report generation failed: {str(e)}"
        await db.commit()
        raise HTTPException(status_code=500, detail=f"Report generation failed: {e}")

    return APIResponse(
        success=True,
        message="Report generated successfully",
        data=ReportResponse.model_validate(report).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("", response_model=APIResponse)
async def list_reports(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """List all generated reports with pagination."""
    total = await db.scalar(select(func.count(Report.id)))
    result = await db.execute(
        select(Report)
        .order_by(Report.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    reports = result.scalars().all()

    return APIResponse(
        success=True,
        data=PaginatedResponse[dict].create(
            items=[ReportResponse.model_validate(r).model_dump() for r in reports],
            total=total or 0,
            page=page,
            page_size=page_size,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/{report_id}/download")
async def download_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Download a generated report file."""
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    if report.file_path is None:
        raise HTTPException(status_code=404, detail="Report file not available")

    import os
    if not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="Report file not found on disk")

    media_types = {
        "pdf": "application/pdf",
        "html": "text/html",
        "json": "application/json",
        "csv": "text/csv",
        "md": "text/markdown",
    }

    return FileResponse(
        path=report.file_path,
        media_type=media_types.get(report.format, "application/octet-stream"),
        filename=f"donscan_report_{report.id}.{report.format}",
    )

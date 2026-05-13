"""
DonScan — Report Schemas

Pydantic schemas for report generation endpoints.

Built by Cysec Don | cysecdon@gmail.com
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import Field

from app.schemas.common import DonScanBaseModel, ReportType, ReportFormat


class ReportCreate(DonScanBaseModel):
    """Request to generate a new report."""
    name: str = Field(..., min_length=1, max_length=255)
    scan_id: UUID
    report_type: ReportType = ReportType.TECHNICAL
    format: ReportFormat = ReportFormat.PDF
    include_remediation: bool = True
    include_executive_summary: bool = True


class ReportResponse(DonScanBaseModel):
    """Report record response."""
    id: UUID
    name: str
    report_type: str
    format: str
    file_path: Optional[str] = None
    file_size: Optional[int] = None
    generated_at: Optional[datetime] = None
    summary: Optional[str] = None
    scan_id: Optional[UUID] = None
    created_by: UUID
    created_at: datetime

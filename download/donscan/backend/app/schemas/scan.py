"""
DonScan — Scan Schemas

Pydantic schemas for scan management endpoints.

Built by Cysec Don | cysecdon@gmail.com
"""

from datetime import datetime
from typing import Optional, Any
from uuid import UUID

from pydantic import Field, computed_field

from app.schemas.common import DonScanBaseModel, ScanStatus, ScanType


class ScanCreate(DonScanBaseModel):
    """Request to create a new scan."""
    target: str = Field(..., min_length=1, max_length=500, description="IP, domain, CIDR, or URL")
    name: Optional[str] = Field(None, max_length=255, description="Optional scan name")
    scan_type: ScanType = Field(ScanType.QUICK, description="Type of scan to perform")
    ports: Optional[str] = Field(None, max_length=1000, description="Custom port range (e.g., 1-1000,8080)")
    options: Optional[dict] = Field(None, description="Additional scan options")


class ScanResponse(DonScanBaseModel):
    """Complete scan record response."""
    id: UUID
    name: Optional[str] = None
    target: str
    scan_type: str
    status: str
    progress: float
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    ports_scanned: Optional[str] = None
    created_by: UUID
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def duration_seconds(self) -> Optional[float]:
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None


class ScanStatusResponse(DonScanBaseModel):
    """Lightweight scan status response for polling."""
    id: UUID
    status: str
    progress: float
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None


class ScanResultSummary(DonScanBaseModel):
    """Summary of scan results."""
    total_assets: int = 0
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    open_ports_count: int = 0
    top_vulnerabilities: list[dict] = []


class ScanResultResponse(DonScanBaseModel):
    """Full scan results response."""
    scan: ScanResponse
    summary: ScanResultSummary
    assets: list[dict] = []
    vulnerabilities: list[dict] = []


class PortResult(DonScanBaseModel):
    """Individual port scan result."""
    port: int
    protocol: str = "tcp"
    state: str
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None


class HostResult(DonScanBaseModel):
    """Host discovery result."""
    ip: str
    hostname: Optional[str] = None
    is_alive: bool = False
    os: Optional[str] = None
    ports: list[PortResult] = []

"""
DonScan — Asset Schemas

Pydantic schemas for asset management endpoints.

Built by Cysec Don | cysecdon@gmail.com
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import Field

from app.schemas.common import DonScanBaseModel


class AssetResponse(DonScanBaseModel):
    """Asset record response."""
    id: UUID
    ip_address: str
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    mac_address: Optional[str] = None
    open_ports: Optional[dict] = None
    services: Optional[dict] = None
    technologies: Optional[dict] = None
    tags: Optional[dict] = None
    notes: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    is_active: bool
    scan_id: Optional[UUID] = None
    created_at: datetime


class AssetCreate(DonScanBaseModel):
    """Manual asset creation."""
    ip_address: str = Field(..., min_length=7, max_length=45)
    hostname: Optional[str] = Field(None, max_length=500)
    os_name: Optional[str] = Field(None, max_length=200)
    notes: Optional[str] = None
    tags: Optional[dict] = None


class AssetUpdate(DonScanBaseModel):
    """Asset update data."""
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    notes: Optional[str] = None
    tags: Optional[dict] = None
    is_active: Optional[bool] = None

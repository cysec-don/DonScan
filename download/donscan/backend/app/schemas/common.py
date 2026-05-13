"""
DonScan — Common Schemas

Shared Pydantic schemas for pagination, enums, and common types.

Built by Cysec Don | cysecdon@gmail.com
"""

from datetime import datetime
from enum import Enum
from typing import Any, Generic, Optional, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class SeverityLevel(str, Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanStatus(str, Enum):
    """Scan lifecycle statuses."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, Enum):
    """Available scan types."""
    FULL = "full"
    QUICK = "quick"
    STEALTH = "stealth"
    CUSTOM = "custom"
    WEB = "web"
    CVE = "cve"


class ReportType(str, Enum):
    """Report types."""
    EXECUTIVE = "executive"
    TECHNICAL = "technical"
    COMPLIANCE = "compliance"
    ASSET = "asset"


class ReportFormat(str, Enum):
    """Report output formats."""
    PDF = "pdf"
    HTML = "html"
    JSON = "json"
    CSV = "csv"
    MD = "md"


class UserRole(str, Enum):
    """User roles for RBAC."""
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class DonScanBaseModel(BaseModel):
    """Base Pydantic model with common configuration."""
    model_config = ConfigDict(
        from_attributes=True,
        populate_by_name=True,
        use_enum_values=True,
    )


class PaginationParams(DonScanBaseModel):
    """Pagination parameters."""
    page: int = 1
    page_size: int = 20

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


DataT = TypeVar("DataT")


class PaginatedResponse(DonScanBaseModel, Generic[DataT]):
    """Paginated API response wrapper."""
    items: list[DataT]
    total: int
    page: int
    page_size: int
    total_pages: int

    @classmethod
    def create(cls, items: list[DataT], total: int, page: int, page_size: int) -> "PaginatedResponse[DataT]":
        import math
        return cls(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=math.ceil(total / page_size) if page_size > 0 else 0,
        )


class APIResponse(DonScanBaseModel):
    """Standard API response envelope."""
    success: bool = True
    message: str = "OK"
    data: Optional[Any] = None
    meta: Optional[dict] = None


class ErrorResponse(DonScanBaseModel):
    """Standard error response."""
    success: bool = False
    error: str
    message: str
    details: Optional[dict] = None


class CreatorInfo(DonScanBaseModel):
    """Creator attribution information."""
    creator: str = "Cysec Don"
    contact: str = "cysecdon@gmail.com"
    platform: str = "DonScan"
    version: str = "1.0.0"

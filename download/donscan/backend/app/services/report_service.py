"""Report Service — DonScan

Service layer for report generation and management operations.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from typing import Any, Optional


class ReportService:
    """Business logic for report generation, listing, and download."""

    def __init__(self, db: Any):
        self.db = db

    async def get_report(self, report_id: uuid.UUID) -> Optional[Any]:
        """Retrieve a single report by ID."""
        raise NotImplementedError

    async def list_reports(self, page: int = 1, page_size: int = 20) -> list:
        """List all generated reports with pagination."""
        raise NotImplementedError

    async def generate_report(self, scan_id: uuid.UUID, report_format: str = "json", name: Optional[str] = None) -> Any:
        """Generate a new report for a completed scan."""
        raise NotImplementedError

    async def delete_report(self, report_id: uuid.UUID) -> bool:
        """Delete a report by ID."""
        raise NotImplementedError

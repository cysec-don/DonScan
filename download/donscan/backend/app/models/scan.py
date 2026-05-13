"""
DonScan — Scan Model

SQLAlchemy model for vulnerability scan records.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, List, TYPE_CHECKING

from sqlalchemy import String, Integer, Float, DateTime, Text, JSON, Enum as SQLEnum, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, UUIDMixin, TimestampMixin

if TYPE_CHECKING:
    from app.models.user import User
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability
    from app.models.report import Report


class Scan(Base, UUIDMixin, TimestampMixin):
    """Vulnerability scan record."""

    __tablename__ = "scans"

    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    target: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(
        SQLEnum(
            "full", "quick", "stealth", "custom", "web", "cve",
            name="scan_type", create_constraint=True,
        ),
        default="quick",
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        SQLEnum(
            "pending", "running", "completed", "failed", "cancelled",
            name="scan_status", create_constraint=True,
        ),
        default="pending",
        nullable=False,
        index=True,
    )
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    results: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ports_scanned: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    options: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Foreign keys
    created_by: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False,
    )

    # Relationships
    owner: Mapped["User"] = relationship(
        "User", back_populates="scans", foreign_keys=[created_by],
    )
    assets: Mapped[List["Asset"]] = relationship(
        "Asset", back_populates="scan", foreign_keys="Asset.scan_id",
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="scan", foreign_keys="Vulnerability.scan_id",
    )
    reports: Mapped[List["Report"]] = relationship(
        "Report", back_populates="scan", foreign_keys="Report.scan_id",
    )

    def __repr__(self) -> str:
        return f"<Scan(id={self.id}, target='{self.target}', status='{self.status}')>"

    def start(self) -> None:
        """Mark the scan as running."""
        self.status = "running"
        self.started_at = datetime.now(timezone.utc)
        self.progress = 0.0

    def complete(self, results: Optional[dict] = None) -> None:
        """Mark the scan as completed."""
        self.status = "completed"
        self.completed_at = datetime.now(timezone.utc)
        self.progress = 100.0
        if results:
            self.results = results

    def fail(self, error: str) -> None:
        """Mark the scan as failed with an error message."""
        self.status = "failed"
        self.completed_at = datetime.now(timezone.utc)
        self.error_message = error

    def cancel(self) -> None:
        """Cancel the scan."""
        self.status = "cancelled"
        self.completed_at = datetime.now(timezone.utc)

    @property
    def duration_seconds(self) -> Optional[float]:
        """Calculate the scan duration in seconds."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

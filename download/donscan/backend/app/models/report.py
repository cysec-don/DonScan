"""
DonScan — Report Model

SQLAlchemy model for generated scan reports.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, TYPE_CHECKING

from sqlalchemy import String, DateTime, Text, Enum as SQLEnum, ForeignKey, Integer
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, UUIDMixin, TimestampMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.user import User


class Report(Base, UUIDMixin, TimestampMixin):
    """Generated vulnerability report."""

    __tablename__ = "reports"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    report_type: Mapped[str] = mapped_column(
        SQLEnum(
            "executive", "technical", "compliance", "asset",
            name="report_type", create_constraint=True,
        ),
        default="technical",
        nullable=False,
    )
    format: Mapped[str] = mapped_column(
        SQLEnum("pdf", "html", "json", "csv", "md", name="report_format", create_constraint=True),
        default="pdf",
        nullable=False,
    )
    file_path: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    file_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    generated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Foreign keys
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        ForeignKey("scans.id"), nullable=True,
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False,
    )

    # Relationships
    scan: Mapped[Optional["Scan"]] = relationship(
        "Scan", back_populates="reports", foreign_keys=[scan_id],
    )
    creator: Mapped["User"] = relationship(
        "User", back_populates="reports", foreign_keys=[created_by],
    )

    def __repr__(self) -> str:
        return f"<Report(id={self.id}, name='{self.name}', format='{self.format}')>"

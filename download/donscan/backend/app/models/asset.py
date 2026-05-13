"""
DonScan — Asset Model

SQLAlchemy model for discovered network assets (hosts, servers).

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, List, TYPE_CHECKING

from sqlalchemy import String, Integer, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, UUIDMixin, TimestampMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.vulnerability import Vulnerability


class Asset(Base, UUIDMixin, TimestampMixin):
    """Discovered network asset."""

    __tablename__ = "assets"

    ip_address: Mapped[str] = mapped_column(
        String(45), nullable=False, index=True,
    )
    hostname: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    os_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    open_ports: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    services: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    technologies: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    tags: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    is_active: Mapped[bool] = mapped_column(default=True)

    # Foreign keys
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        ForeignKey("scans.id"), nullable=True,
    )

    # Relationships
    scan: Mapped[Optional["Scan"]] = relationship(
        "Scan", back_populates="assets", foreign_keys=[scan_id],
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="asset", foreign_keys="Vulnerability.asset_id",
    )

    def __repr__(self) -> str:
        return f"<Asset(id={self.id}, ip='{self.ip_address}', hostname='{self.hostname}')>"

    def update_last_seen(self) -> None:
        """Update the last_seen timestamp."""
        self.last_seen = datetime.now(timezone.utc)

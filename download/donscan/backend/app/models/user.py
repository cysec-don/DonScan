"""
DonScan — User Model

SQLAlchemy model for user accounts with role-based access control.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import String, Boolean, DateTime, Enum as SQLEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, List, TYPE_CHECKING

from app.core.database import Base, UUIDMixin, TimestampMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.report import Report


class User(Base, UUIDMixin, TimestampMixin):
    """User account model with authentication and authorization data."""

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(
        String(255), unique=True, index=True, nullable=False,
    )
    username: Mapped[str] = mapped_column(
        String(100), unique=True, index=True, nullable=False,
    )
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    role: Mapped[str] = mapped_column(
        SQLEnum("admin", "analyst", "viewer", name="user_role", create_constraint=True),
        default="viewer",
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # Relationships
    scans: Mapped[List["Scan"]] = relationship(
        "Scan", back_populates="owner", foreign_keys="Scan.created_by",
    )
    reports: Mapped[List["Report"]] = relationship(
        "Report", back_populates="creator", foreign_keys="Report.created_by",
    )

    def __repr__(self) -> str:
        return f"<User(id={self.id}, username='{self.username}', role='{self.role}')>"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def update_last_login(self) -> None:
        self.last_login = datetime.now(timezone.utc)

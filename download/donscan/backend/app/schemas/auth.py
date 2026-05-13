"""
DonScan — Auth Schemas

Pydantic schemas for authentication endpoints.

Built by Cysec Don | cysecdon@gmail.com
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import EmailStr, Field

from app.schemas.common import DonScanBaseModel, UserRole


class LoginRequest(DonScanBaseModel):
    """Login credentials."""
    username: str = Field(..., min_length=3, max_length=100, description="Username or email")
    password: str = Field(..., min_length=8, max_length=128, description="Password")


class RegisterRequest(DonScanBaseModel):
    """New user registration data."""
    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    full_name: Optional[str] = Field(None, max_length=200)


class TokenResponse(DonScanBaseModel):
    """JWT token pair response."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshRequest(DonScanBaseModel):
    """Refresh token request."""
    refresh_token: str


class UserResponse(DonScanBaseModel):
    """User account response."""
    id: UUID
    username: str
    email: str
    full_name: Optional[str] = None
    role: UserRole
    is_active: bool
    last_login: Optional[datetime] = None
    created_at: datetime


class UserUpdate(DonScanBaseModel):
    """User update data."""
    email: Optional[EmailStr] = None
    full_name: Optional[str] = Field(None, max_length=200)
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None


class PasswordChange(DonScanBaseModel):
    """Password change request."""
    current_password: str = Field(..., min_length=8)
    new_password: str = Field(..., min_length=8, max_length=128)

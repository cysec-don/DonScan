"""
DonScan — Authentication API Endpoints

User registration, login, token refresh, and profile management.

Built by Cysec Don | cysecdon@gmail.com
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.config import settings
from app.core.database import get_db
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_current_active_user,
    require_role,
)
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    RefreshRequest,
    UserResponse,
    UserUpdate,
    PasswordChange,
)
from app.schemas.common import APIResponse, CreatorInfo

router = APIRouter()


@router.post("/login", response_model=APIResponse)
async def login(request: LoginRequest, db: AsyncSession = Depends(get_db)):
    """
    Authenticate a user and return JWT tokens.
    Accepts username or email in the username field.
    """
    # Find user by username or email
    result = await db.execute(
        select(User).where(
            (User.username == request.username) | (User.email == request.username)
        )
    )
    user = result.scalar_one_or_none()

    if user is None or not verify_password(request.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    # Update last login
    user.update_last_login()
    await db.commit()

    # Generate tokens
    access_token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": user.role, "username": user.username},
    )
    refresh_token = create_refresh_token(subject=str(user.id))

    return APIResponse(
        success=True,
        message="Login successful",
        data=TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.post("/register", response_model=APIResponse, status_code=status.HTTP_201_CREATED)
async def register(request: RegisterRequest, db: AsyncSession = Depends(get_db)):
    """
    Register a new user account.
    First registered user becomes admin automatically.
    """
    # Check if username or email already exists
    existing = await db.execute(
        select(User).where(
            (User.username == request.username) | (User.email == request.email)
        )
    )
    if existing.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered",
        )

    # First user becomes admin
    user_count = await db.scalar(select(func.count(User.id)))
    role = "admin" if user_count == 0 else "viewer"

    user = User(
        username=request.username,
        email=request.email,
        hashed_password=hash_password(request.password),
        full_name=request.full_name,
        role=role,
    )
    db.add(user)
    await db.flush()
    await db.refresh(user)

    return APIResponse(
        success=True,
        message="User registered successfully",
        data=UserResponse.model_validate(user).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.post("/refresh", response_model=APIResponse)
async def refresh_token(request: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """
    Refresh an access token using a valid refresh token.
    """
    try:
        payload = decode_token(request.refresh_token)
        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type",
            )
        user_id = payload.get("sub")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    # Verify user still exists and is active
    result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or disabled",
        )

    access_token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": user.role, "username": user.username},
    )
    refresh_token = create_refresh_token(subject=str(user.id))

    return APIResponse(
        success=True,
        data=TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        ).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.get("/me", response_model=APIResponse)
async def get_current_user_info(current_user: User = Depends(get_current_active_user)):
    """Get the current authenticated user's profile."""
    return APIResponse(
        success=True,
        data=UserResponse.model_validate(current_user).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.put("/me", response_model=APIResponse)
async def update_current_user(
    update: UserUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Update the current user's profile."""
    if update.email is not None:
        current_user.email = update.email
    if update.full_name is not None:
        current_user.full_name = update.full_name
    await db.commit()
    await db.refresh(current_user)

    return APIResponse(
        success=True,
        message="Profile updated",
        data=UserResponse.model_validate(current_user).model_dump(),
        meta=CreatorInfo().model_dump(),
    )


@router.put("/me/password", response_model=APIResponse)
async def change_password(
    request: PasswordChange,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Change the current user's password."""
    if not verify_password(request.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    current_user.hashed_password = hash_password(request.new_password)
    await db.commit()

    return APIResponse(
        success=True,
        message="Password changed successfully",
        meta=CreatorInfo().model_dump(),
    )

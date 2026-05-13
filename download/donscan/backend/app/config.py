"""
DonScan Configuration Module

Centralized settings management using pydantic-settings.
All configuration is loaded from environment variables with sensible defaults.

Built by Cysec Don | cysecdon@gmail.com
"""

from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ──────────────────────────────────────────────
    APP_NAME: str = "DonScan"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = "Intelligent Vulnerability Discovery Platform"
    APP_CREATOR: str = "Cysec Don"
    APP_CONTACT: str = "cysecdon@gmail.com"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # ── Server ───────────────────────────────────────────────────
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 4

    # ── Database ─────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://donscan:donscan@localhost:5432/donscan"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10
    DATABASE_POOL_RECYCLE: int = 3600

    # ── Redis ────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_CACHE_TTL: int = 3600
    REDIS_RATE_LIMIT_TTL: int = 60

    # ── Authentication ───────────────────────────────────────────
    SECRET_KEY: str = "donscan-super-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    PASSWORD_BCRYPT_ROUNDS: int = 12

    # ── CORS ─────────────────────────────────────────────────────
    CORS_ORIGINS: str = "http://localhost:3000,http://localhost:8000"

    # ── Scanning ─────────────────────────────────────────────────
    SCAN_TIMEOUT: int = 300
    SCAN_CONNECT_TIMEOUT: int = 10
    SCAN_READ_TIMEOUT: int = 15
    MAX_CONCURRENT_SCANS: int = 10
    SCAN_PORT_TIMEOUT: float = 2.0
    SCAN_MAX_RETRIES: int = 3
    SCAN_RATE_LIMIT_RPS: int = 1000

    # ── CVE Intelligence ─────────────────────────────────────────
    NVD_API_KEY: Optional[str] = None
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_CPE_URL: str = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    NVD_RATE_LIMIT_DELAY: float = 0.6
    CVE_CACHE_TTL: int = 86400

    # ── Reporting ────────────────────────────────────────────────
    REPORTS_DIR: str = "./reports"
    REPORT_MAX_SIZE_MB: int = 50

    # ── Rate Limiting ────────────────────────────────────────────
    API_RATE_LIMIT: int = 100
    API_RATE_LIMIT_WINDOW: int = 60

    @property
    def cors_origins_list(self) -> List[str]:
        """Parse CORS_ORIGINS string into a list."""
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


settings = Settings()

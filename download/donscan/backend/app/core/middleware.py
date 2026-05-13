"""
DonScan — Middleware

Custom middleware for audit logging, security headers, and rate limiting.

Built by Cysec Don | cysecdon@gmail.com
"""

import time
import logging
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings

logger = logging.getLogger("donscan.audit")


class AuditLoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware that logs all API requests for audit purposes.
    Records: timestamp, method, path, status_code, duration, client_ip.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.monotonic()
        client_ip = request.client.host if request.client else "unknown"
        method = request.method
        path = request.url.path

        # Skip health checks from audit logs (too noisy)
        skip_paths = {"/api/v1/system/health", "/api/docs", "/api/openapi.json"}
        should_log = path not in skip_paths

        response = await call_next(request)

        if should_log:
            duration_ms = (time.monotonic() - start_time) * 1000
            logger.info(
                f"AUDIT | {method} {path} | "
                f"status={response.status_code} | "
                f"duration={duration_ms:.1f}ms | "
                f"client={client_ip}"
            )

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Middleware that adds security-related HTTP response headers.
    These headers help protect against common web vulnerabilities.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'"
        )
        # DonScan creator credit in headers
        response.headers["X-Powered-By"] = "DonScan"
        response.headers["X-Creator"] = f"{settings.APP_CREATOR} | {settings.APP_CONTACT}"

        return response

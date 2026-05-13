"""
DonScan — Custom Exceptions

Application-specific exception classes with consistent error formatting.

Built by Cysec Don | cysecdon@gmail.com
"""

from typing import Any, Optional


class DonScanException(Exception):
    """Base exception for all DonScan errors."""

    def __init__(
        self,
        message: str = "An error occurred",
        code: str = "DONTSCAN_ERROR",
        status_code: int = 500,
        details: Optional[dict[str, Any]] = None,
    ):
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        """Convert exception to a dictionary for API responses."""
        result = {
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            result["details"] = self.details
        return result


class ScanNotFoundException(DonScanException):
    """Raised when a scan is not found."""

    def __init__(self, scan_id: str):
        super().__init__(
            message=f"Scan not found: {scan_id}",
            code="SCAN_NOT_FOUND",
            status_code=404,
            details={"scan_id": scan_id},
        )


class AssetNotFoundException(DonScanException):
    """Raised when an asset is not found."""

    def __init__(self, asset_id: str):
        super().__init__(
            message=f"Asset not found: {asset_id}",
            code="ASSET_NOT_FOUND",
            status_code=404,
            details={"asset_id": asset_id},
        )


class VulnerabilityNotFoundException(DonScanException):
    """Raised when a vulnerability is not found."""

    def __init__(self, vuln_id: str):
        super().__init__(
            message=f"Vulnerability not found: {vuln_id}",
            code="VULNERABILITY_NOT_FOUND",
            status_code=404,
            details={"vulnerability_id": vuln_id},
        )


class UnauthorizedException(DonScanException):
    """Raised when authentication or authorization fails."""

    def __init__(self, message: str = "Unauthorized access"):
        super().__init__(
            message=message,
            code="UNAUTHORIZED",
            status_code=401,
        )


class ForbiddenException(DonScanException):
    """Raised when user lacks required permissions."""

    def __init__(self, message: str = "Insufficient permissions", required_role: Optional[str] = None):
        details = {}
        if required_role:
            details["required_role"] = required_role
        super().__init__(
            message=message,
            code="FORBIDDEN",
            status_code=403,
            details=details,
        )


class RateLimitExceededException(DonScanException):
    """Raised when rate limit is exceeded."""

    def __init__(self, retry_after: int = 60):
        super().__init__(
            message="Rate limit exceeded. Please try again later.",
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            details={"retry_after_seconds": retry_after},
        )


class ScanEngineException(DonScanException):
    """Raised when the scan engine encounters an error."""

    def __init__(self, message: str = "Scan engine error", details: Optional[dict] = None):
        super().__init__(
            message=message,
            code="SCAN_ENGINE_ERROR",
            status_code=500,
            details=details,
        )


class InvalidTargetException(DonScanException):
    """Raised when an invalid scan target is provided."""

    def __init__(self, target: str, reason: str = ""):
        msg = f"Invalid target: {target}"
        if reason:
            msg += f" — {reason}"
        super().__init__(
            message=msg,
            code="INVALID_TARGET",
            status_code=400,
            details={"target": target, "reason": reason},
        )


class ConcurrentScanLimitException(DonScanException):
    """Raised when the maximum concurrent scan limit is reached."""

    def __init__(self, max_scans: int):
        super().__init__(
            message=f"Maximum concurrent scan limit reached ({max_scans})",
            code="CONCURRENT_SCAN_LIMIT",
            status_code=429,
            details={"max_concurrent_scans": max_scans},
        )


class ReportGenerationException(DonScanException):
    """Raised when report generation fails."""

    def __init__(self, message: str = "Report generation failed"):
        super().__init__(
            message=message,
            code="REPORT_GENERATION_ERROR",
            status_code=500,
        )


class CVEEngineException(DonScanException):
    """Raised when the CVE intelligence engine encounters an error."""

    def __init__(self, message: str = "CVE engine error"):
        super().__init__(
            message=message,
            code="CVE_ENGINE_ERROR",
            status_code=502,
        )

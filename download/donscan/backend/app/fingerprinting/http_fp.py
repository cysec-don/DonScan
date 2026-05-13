"""
DonScan — HTTP Fingerprinting

Detect web server and application details from HTTP responses.

Built by Cysec Don | cysecdon@gmail.com
"""

import re
import logging
from typing import Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class HTTPFingerprint:
    """Result of HTTP fingerprinting analysis."""
    server: Optional[str] = None
    server_version: Optional[str] = None
    x_powered_by: Optional[str] = None
    framework: Optional[str] = None
    programming_language: Optional[str] = None
    technologies: list[str] = field(default_factory=list)
    security_headers: dict = field(default_factory=dict)
    missing_security_headers: list[str] = field(default_factory=list)


class HTTPFingerprinter:
    """Analyze HTTP responses to fingerprint web technologies."""

    # Expected security headers
    SECURITY_HEADERS = {
        "strict-transport-security": "HSTS (HTTPS enforcement)",
        "x-content-type-options": "MIME type sniffing protection",
        "x-frame-options": "Clickjacking protection",
        "content-security-policy": "Content injection protection",
        "x-xss-protection": "XSS filtering",
        "referrer-policy": "Referrer policy",
        "permissions-policy": "Permissions policy",
    }

    def fingerprint(self, headers: dict, status_code: int, body: str = "") -> HTTPFingerprint:
        """
        Analyze HTTP response to generate a fingerprint.
        """
        fp = HTTPFingerprint()

        # Parse Server header
        server = headers.get("server", "")
        if server:
            fp.server = server
            version_match = re.search(r'[\d]+\.[\d]+[\.\d]*', server)
            if version_match:
                fp.server_version = version_match.group(0)

            # Identify server technology
            server_lower = server.lower()
            if "nginx" in server_lower:
                fp.technologies.append("Nginx")
            elif "apache" in server_lower:
                fp.technologies.append("Apache HTTPD")
            elif "iis" in server_lower:
                fp.technologies.append("Microsoft IIS")
            elif "cloudflare" in server_lower:
                fp.technologies.append("Cloudflare")
            elif "caddy" in server_lower:
                fp.technologies.append("Caddy")

        # Parse X-Powered-By header
        powered_by = headers.get("x-powered-by", "")
        if powered_by:
            fp.x_powered_by = powered_by
            powered_lower = powered_by.lower()
            if "php" in powered_lower:
                fp.programming_language = "PHP"
                fp.technologies.append("PHP")
            elif "asp.net" in powered_lower:
                fp.framework = "ASP.NET"
                fp.technologies.append("ASP.NET")
            elif "express" in powered_lower:
                fp.framework = "Express.js"
                fp.technologies.append("Express.js")

        # Analyze security headers
        headers_lower = {k.lower(): v for k, v in headers.items()}
        for header, description in self.SECURITY_HEADERS.items():
            if header in headers_lower:
                fp.security_headers[header] = headers_lower[header]
            else:
                fp.missing_security_headers.append(header)

        return fp

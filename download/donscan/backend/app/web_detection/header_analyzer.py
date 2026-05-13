"""Header Analyzer — DonScan — Security header analysis"""
import logging
from typing import Optional

logger = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HTTP Strict Transport Security (HSTS)",
        "description": "Forces HTTPS connections, preventing downgrade attacks",
        "severity_if_missing": "medium",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME type sniffing attacks",
        "severity_if_missing": "low",
        "recommendation": "Add: X-Content-Type-Options: nosniff",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "description": "Prevents clickjacking by controlling iframe embedding",
        "severity_if_missing": "medium",
        "recommendation": "Add: X-Frame-Options: DENY",
    },
    "content-security-policy": {
        "name": "Content Security Policy (CSP)",
        "description": "Prevents XSS and data injection attacks by controlling resource loading",
        "severity_if_missing": "medium",
        "recommendation": "Add: Content-Security-Policy: default-src 'self'",
    },
    "x-xss-protection": {
        "name": "X-XSS-Protection",
        "description": "Enables browser XSS filtering (deprecated but still useful)",
        "severity_if_missing": "low",
        "recommendation": "Add: X-XSS-Protection: 1; mode=block",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "description": "Controls referrer information leakage",
        "severity_if_missing": "low",
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "description": "Controls browser feature access (camera, microphone, etc.)",
        "severity_if_missing": "info",
        "recommendation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
}


def analyze_security_headers(headers: dict) -> list[dict]:
    """
    Analyze HTTP response headers for security issues.
    Returns a list of findings for missing or misconfigured headers.
    """
    headers_lower = {k.lower(): v for k, v in headers.items()}
    findings = []

    for header_name, info in SECURITY_HEADERS.items():
        if header_name not in headers_lower:
            findings.append({
                "type": "missing_header",
                "header": header_name,
                "name": info["name"],
                "description": info["description"],
                "severity": info["severity_if_missing"],
                "recommendation": info["recommendation"],
            })
        else:
            findings.append({
                "type": "present_header",
                "header": header_name,
                "name": info["name"],
                "value": headers_lower[header_name],
                "severity": "info",
            })

    # Check for information disclosure headers
    disclosure_headers = ["server", "x-powered-by", "x-aspnet-version"]
    for header in disclosure_headers:
        if header in headers_lower and headers_lower[header]:
            findings.append({
                "type": "information_disclosure",
                "header": header,
                "value": headers_lower[header],
                "description": f"The {header} header reveals server technology information",
                "severity": "low",
                "recommendation": f"Remove or obfuscate the {header} header",
            })

    return findings

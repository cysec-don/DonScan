"""Cookie Analyzer — DonScan — Cookie security analysis"""
import re
import logging

logger = logging.getLogger(__name__)


def analyze_cookies(set_cookie_headers: list[str]) -> list[dict]:
    """
    Analyze HTTP Set-Cookie headers for security issues.
    Checks for missing Secure, HttpOnly, SameSite flags.
    """
    findings = []

    for cookie_header in set_cookie_headers:
        parts = cookie_header.split(";")
        if not parts:
            continue

        # Extract cookie name
        name_value = parts[0].strip()
        if "=" in name_value:
            name = name_value.split("=")[0].strip()
        else:
            name = name_value

        flags_str = ";".join(parts[1:]).lower() if len(parts) > 1 else ""

        # Check Secure flag
        if "secure" not in flags_str:
            findings.append({
                "cookie": name,
                "issue": "Missing Secure flag",
                "severity": "medium",
                "description": f"Cookie '{name}' is transmitted over unencrypted connections",
                "recommendation": "Add the Secure flag to ensure cookie is only sent over HTTPS",
            })

        # Check HttpOnly flag
        if "httponly" not in flags_str:
            findings.append({
                "cookie": name,
                "issue": "Missing HttpOnly flag",
                "severity": "medium",
                "description": f"Cookie '{name}' is accessible via JavaScript (XSS risk)",
                "recommendation": "Add the HttpOnly flag to prevent JavaScript access",
            })

        # Check SameSite attribute
        if "samesite" not in flags_str:
            findings.append({
                "cookie": name,
                "issue": "Missing SameSite attribute",
                "severity": "low",
                "description": f"Cookie '{name}' may be sent in cross-site requests (CSRF risk)",
                "recommendation": "Add SameSite=Strict or SameSite=Lax",
            })

        # Check for sensitive cookie names
        sensitive_patterns = ["session", "sess", "token", "auth", "login", "pass"]
        if any(p in name.lower() for p in sensitive_patterns):
            if "secure" not in flags_str or "httponly" not in flags_str:
                findings.append({
                    "cookie": name,
                    "issue": "Sensitive cookie missing security flags",
                    "severity": "high",
                    "description": f"Sensitive cookie '{name}' is missing Secure or HttpOnly flags",
                    "recommendation": "Ensure all sensitive cookies have Secure and HttpOnly flags",
                })

    return findings

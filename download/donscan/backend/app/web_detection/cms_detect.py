"""CMS Detector — DonScan — CMS fingerprinting for WordPress, Joomla, Drupal, etc."""
import re
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class CMSDetector:
    """Detect CMS platforms from HTTP responses."""

    SIGNATURES = {
        "WordPress": {
            "html_patterns": [
                r'wp-content/',
                r'wp-includes/',
                r'<meta[^>]+wordpress',
                r'/wp-login\.php',
                r'/xmlrpc\.php',
            ],
            "header_patterns": [
                r'X-Pingback.*xmlrpc\.php',
            ],
            "cookie_patterns": [
                r'wordpress_',
                r'wp-settings-',
            ],
        },
        "Joomla": {
            "html_patterns": [
                r'/media/com_',
                r'/components/com_',
                r'<meta[^>]+joomla',
                r'/administrator/',
            ],
            "cookie_patterns": [
                r'[0-9a-f]{32}',  # Joomla session
            ],
        },
        "Drupal": {
            "html_patterns": [
                r'sites/default/files',
                r'Drupal\.settings',
                r'<meta[^>]+drupal',
                r'/misc/drupal\.js',
            ],
            "header_patterns": [
                r'X-Drupal-Cache',
                r'X-Generator: Drupal',
            ],
        },
        "Magento": {
            "html_patterns": [
                r'skin/frontend',
                r'Mage\.',
                r'magento',
            ],
        },
    }

    def detect(self, html: str, headers: dict, cookies: dict) -> list[dict]:
        """Detect CMS from HTML, headers, and cookies."""
        results = []

        for cms_name, sigs in self.SIGNATURES.items():
            confidence = 0.0
            evidence = []

            # Check HTML patterns
            html_lower = html.lower()
            for pattern in sigs.get("html_patterns", []):
                if re.search(pattern, html_lower, re.IGNORECASE):
                    confidence += 0.25
                    evidence.append(f"HTML pattern: {pattern}")

            # Check header patterns
            for pattern in sigs.get("header_patterns", []):
                for header_value in headers.values():
                    if re.search(pattern, str(header_value), re.IGNORECASE):
                        confidence += 0.3
                        evidence.append(f"Header pattern: {pattern}")
                        break

            # Check cookie patterns
            for pattern in sigs.get("cookie_patterns", []):
                for cookie_name in cookies:
                    if re.search(pattern, cookie_name, re.IGNORECASE):
                        confidence += 0.3
                        evidence.append(f"Cookie pattern: {pattern}")
                        break

            if confidence > 0.2:
                results.append({
                    "cms": cms_name,
                    "confidence": min(confidence, 1.0),
                    "evidence": evidence,
                })

        return sorted(results, key=lambda x: x["confidence"], reverse=True)

"""
DonScan — Web Technology Detector

Detects web technologies from HTTP headers, cookies, and HTML content.

Built by Cysec Don | cysecdon@gmail.com
"""

import re
import logging
from typing import Optional

from app.schemas.common import DonScanBaseModel

logger = logging.getLogger(__name__)


class TechnologyMatch(DonScanBaseModel):
    """Detected technology result."""
    name: str
    category: str
    version: Optional[str] = None
    confidence: float = 0.0


class WebTechDetector:
    """
    Detects web technologies by analyzing HTTP responses.
    Checks headers, cookies, HTML content, and JavaScript variables.
    """

    # Header-based technology signatures
    HEADER_SIGNATURES = {
        "server": {
            "nginx": {"name": "Nginx", "category": "Web Server", "version_regex": r"nginx/([\d.]+)"},
            "apache": {"name": "Apache", "category": "Web Server", "version_regex": r"Apache/([\d.]+)"},
            "iis": {"name": "Microsoft IIS", "category": "Web Server", "version_regex": r"IIS/([\d.]+)"},
            "caddy": {"name": "Caddy", "category": "Web Server"},
            "cloudflare": {"name": "Cloudflare", "category": "CDN"},
            "express": {"name": "Express.js", "category": "Web Framework"},
        },
        "x-powered-by": {
            "express": {"name": "Express.js", "category": "Web Framework"},
            "php": {"name": "PHP", "category": "Programming Language", "version_regex": r"PHP/([\d.]+)"},
            "asp.net": {"name": "ASP.NET", "category": "Web Framework"},
            "next.js": {"name": "Next.js", "category": "Web Framework"},
        },
        "x-aspnet-version": {
            "*": {"name": "ASP.NET", "category": "Web Framework"},
        },
    }

    # Cookie-based technology signatures
    COOKIE_SIGNATURES = {
        "phpsessid": {"name": "PHP", "category": "Programming Language"},
        "jsessionid": {"name": "Java", "category": "Programming Language"},
        "asp.net_sessionid": {"name": "ASP.NET", "category": "Web Framework"},
        "csrftoken": {"name": "Django", "category": "Web Framework"},
        "_session_id": {"name": "Ruby on Rails", "category": "Web Framework"},
        "laravel_session": {"name": "Laravel", "category": "Web Framework"},
        "wordpress_": {"name": "WordPress", "category": "CMS"},
    }

    # HTML content signatures
    HTML_SIGNATURES = {
        r'<meta[^>]+wordpress': {"name": "WordPress", "category": "CMS", "confidence": 0.9},
        r'<meta[^>]+joomla': {"name": "Joomla", "category": "CMS", "confidence": 0.9},
        r'<meta[^>]+drupal': {"name": "Drupal", "category": "CMS", "confidence": 0.9},
        r'wp-content/': {"name": "WordPress", "category": "CMS", "confidence": 0.95},
        r'wp-includes/': {"name": "WordPress", "category": "CMS", "confidence": 0.95},
        r'sites/default/files': {"name": "Drupal", "category": "CMS", "confidence": 0.85},
        r'/media/com_': {"name": "Joomla", "category": "CMS", "confidence": 0.85},
        r'next\.js': {"name": "Next.js", "category": "Web Framework", "confidence": 0.8},
        r'__next': {"name": "Next.js", "category": "Web Framework", "confidence": 0.85},
        r'nuxt': {"name": "Nuxt.js", "category": "Web Framework", "confidence": 0.8},
        r'react': {"name": "React", "category": "JavaScript Framework", "confidence": 0.7},
        r'vue\.js': {"name": "Vue.js", "category": "JavaScript Framework", "confidence": 0.8},
        r'angular': {"name": "Angular", "category": "JavaScript Framework", "confidence": 0.8},
        r'cpanel': {"name": "cPanel", "category": "Hosting Control Panel", "confidence": 0.95},
        r'whm': {"name": "WHM", "category": "Hosting Control Panel", "confidence": 0.9},
    }

    def detect_from_headers(self, headers: dict) -> list[TechnologyMatch]:
        """Detect technologies from HTTP response headers."""
        matches = []

        for header_name, header_value in headers.items():
            header_lower = header_name.lower()
            value_lower = (header_value or "").lower()

            if header_lower in self.HEADER_SIGNATURES:
                for pattern, tech_info in self.HEADER_SIGNATURES[header_lower].items():
                    if pattern in value_lower:
                        version = None
                        if "version_regex" in tech_info:
                            match = re.search(tech_info["version_regex"], header_value, re.IGNORECASE)
                            if match:
                                version = match.group(1)
                        matches.append(TechnologyMatch(
                            name=tech_info["name"],
                            category=tech_info["category"],
                            version=version,
                            confidence=0.9,
                        ))

        return matches

    def detect_from_cookies(self, cookies: dict) -> list[TechnologyMatch]:
        """Detect technologies from HTTP cookies."""
        matches = []

        for cookie_name in cookies:
            name_lower = cookie_name.lower()
            for pattern, tech_info in self.COOKIE_SIGNATURES.items():
                if name_lower.startswith(pattern.lower()):
                    matches.append(TechnologyMatch(
                        name=tech_info["name"],
                        category=tech_info["category"],
                        confidence=0.85,
                    ))

        return matches

    def detect_from_html(self, html: str) -> list[TechnologyMatch]:
        """Detect technologies from HTML page content."""
        matches = []
        html_lower = html.lower()

        for pattern, tech_info in self.HTML_SIGNATURES.items():
            if re.search(pattern, html_lower):
                matches.append(TechnologyMatch(
                    name=tech_info["name"],
                    category=tech_info["category"],
                    confidence=tech_info.get("confidence", 0.7),
                ))

        return matches

    def detect(self, headers: dict, cookies: dict, html: str) -> list[TechnologyMatch]:
        """
        Run all detection methods and return deduplicated results.
        Combines header, cookie, and HTML analysis.
        """
        all_matches = []
        all_matches.extend(self.detect_from_headers(headers))
        all_matches.extend(self.detect_from_cookies(cookies))
        all_matches.extend(self.detect_from_html(html))

        # Deduplicate by name, keeping highest confidence
        seen: dict[str, TechnologyMatch] = {}
        for match in all_matches:
            if match.name not in seen or match.confidence > seen[match.name].confidence:
                seen[match.name] = match

        return sorted(seen.values(), key=lambda m: m.confidence, reverse=True)

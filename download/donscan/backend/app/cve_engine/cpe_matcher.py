"""CPE Matcher — DonScan — CPE string matching for CVE lookup"""
import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)


def build_cpe(vendor: str, product: str, version: Optional[str] = None) -> str:
    """Build a CPE 2.3 URI string from components."""
    cpe = f"cpe:2.3:a:{vendor}:{product}"
    if version:
        cpe += f":{version}"
    else:
        cpe += ":*"
    cpe += ":*:*:*:*:*:*:*"
    return cpe


def parse_cpe(cpe_string: str) -> dict:
    """Parse a CPE 2.3 URI into its components."""
    parts = cpe_string.split(":")
    return {
        "part": parts[2] if len(parts) > 2 else "",
        "vendor": parts[3] if len(parts) > 3 else "",
        "product": parts[4] if len(parts) > 4 else "",
        "version": parts[5] if len(parts) > 5 else "",
    }


def match_cpe(service_cpe: str, vulnerability_cpe: str) -> bool:
    """
    Check if a service CPE matches a vulnerability CPE.
    Wildcards (*) in the vulnerability CPE match anything.
    """
    service_parts = service_cpe.split(":")
    vuln_parts = vulnerability_cpe.split(":")

    for i, vuln_val in enumerate(vuln_parts):
        if i >= len(service_parts):
            return True
        if vuln_val == "*":
            continue
        if vuln_val != service_parts[i]:
            return False

    return True


def extract_version_from_banner(banner: str) -> Optional[str]:
    """Extract a version number from a service banner string."""
    match = re.search(r'[\d]+\.[\d]+(?:\.[\d]+)?', banner)
    return match.group(0) if match else None

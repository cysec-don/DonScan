"""Protocol Analyzer — DonScan — TLS protocol version analysis"""
import logging

logger = logging.getLogger(__name__)

# Known TLS vulnerabilities mapped to protocol versions
TLS_VULNERABILITIES = {
    "SSLv2": [
        {"cve": "CVE-2016-0800", "name": "DROWN", "severity": "critical",
         "description": "SSLv2 allows decryption of TLS connections via DROWN attack"},
    ],
    "SSLv3": [
        {"cve": "CVE-2014-3566", "name": "POODLE", "severity": "high",
         "description": "SSLv3 allows plaintext recovery via POODLE attack"},
    ],
    "TLSv1.0": [
        {"cve": "CVE-2011-3389", "name": "BEAST", "severity": "medium",
         "description": "TLS 1.0 is vulnerable to BEAST attack in certain configurations"},
        {"cve": "CVE-2014-3566", "name": "POODLE TLS", "severity": "medium",
         "description": "TLS 1.0 fallback may be vulnerable to POODLE"},
    ],
    "TLSv1.1": [
        {"name": "RFC 8996 Deprecation", "severity": "medium",
         "description": "TLS 1.1 was formally deprecated by RFC 8996 in 2021"},
    ],
}


def analyze_tls_protocol(version: str) -> list[dict]:
    """Analyze a TLS protocol version for known vulnerabilities."""
    vulns = TLS_VULNERABILITIES.get(version, [])
    findings = []

    for vuln in vulns:
        findings.append({
            "type": "tls_vulnerability",
            "protocol": version,
            "name": vuln.get("name", ""),
            "cve": vuln.get("cve", ""),
            "severity": vuln["severity"],
            "description": vuln["description"],
            "recommendation": "Disable this protocol version and use TLS 1.2 or TLS 1.3",
        })

    return findings

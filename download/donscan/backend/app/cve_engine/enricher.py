"""
DonScan — CVE Intelligence Enricher

Enriches scan findings with CVE data from NVD and local cache.

Built by Cysec Don | cysecdon@gmail.com
"""

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)


class VulnerabilityEnricher:
    """
    Enriches discovered services with CVE vulnerability intelligence.

    Pipeline:
    1. Take discovered services from scan results
    2. Map services to CPE strings
    3. Query NVD/local cache for matching CVEs
    4. Score and rank vulnerabilities
    5. Return enriched vulnerability list
    """

    # Common service-to-CPE mapping for basic CVE lookup
    SERVICE_CPE_MAP = {
        "ssh": {"vendor": "openbsd", "product": "openssh"},
        "http": {"vendor": "apache", "product": "http_server"},
        "https": {"vendor": "apache", "product": "http_server"},
        "mysql": {"vendor": "oracle", "product": "mysql"},
        "postgresql": {"vendor": "postgresql", "product": "postgresql"},
        "redis": {"vendor": "redis", "product": "redis"},
        "ftp": {"vendor": "proftpd", "product": "proftpd"},
        "smtp": {"vendor": "postfix", "product": "postfix"},
        "dns": {"vendor": "isc", "product": "bind9"},
        "mssql": {"vendor": "microsoft", "product": "sql_server"},
        "rdp": {"vendor": "microsoft", "product": "remote_desktop"},
        "cpanel": {"vendor": "cpanel", "product": "cpanel"},
        "cpanel-ssl": {"vendor": "cpanel", "product": "cpanel"},
        "whm": {"vendor": "cpanel", "product": "cpanel"},
        "whm-ssl": {"vendor": "cpanel", "product": "cpanel"},
        "elasticsearch": {"vendor": "elastic", "product": "elasticsearch"},
        "mongodb": {"vendor": "mongodb", "product": "mongodb"},
    }

    # Known critical CVEs for quick matching
    KNOWN_CRITICAL_CVES = [
        {
            "cve_id": "CVE-2026-41940",
            "title": "cPanel & WHM Authentication Bypass via CRLF Injection",
            "severity": "critical",
            "cvss_score": 9.8,
            "cwe_id": "CWE-306",
            "services": ["cpanel", "cpanel-ssl", "whm", "whm-ssl"],
            "exploit_available": True,
            "patch_available": True,
            "description": "cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access.",
            "remediation": "Upgrade to patched versions: 11.110.0.97, 11.118.0.63, 11.126.0.54, 11.132.0.29, 11.134.0.20, 11.136.0.5 or later.",
        },
        {
            "cve_id": "CVE-2024-3094",
            "title": "XZ Utils Backdoor (liblzma)",
            "severity": "critical",
            "cvss_score": 10.0,
            "cwe_id": "CWE-506",
            "services": ["ssh"],
            "exploit_available": True,
            "patch_available": True,
            "description": "A supply chain backdoor was discovered in xz-utils 5.6.0 and 5.6.1 that allows unauthorized SSH access.",
            "remediation": "Downgrade xz-utils to version 5.4.x or apply patched version from your distribution.",
        },
        {
            "cve_id": "CVE-2024-27198",
            "title": "JetBrains TeamCity Auth Bypass",
            "severity": "critical",
            "cvss_score": 9.8,
            "cwe_id": "CWE-288",
            "services": ["http"],
            "exploit_available": True,
            "patch_available": True,
            "description": "Authentication bypass in JetBrains TeamCity allowing unauthenticated RCE.",
            "remediation": "Upgrade to TeamCity 2023.11.4 or later.",
        },
    ]

    async def enrich_hosts(self, hosts: list[dict]) -> list[dict]:
        """
        Enrich a list of discovered hosts with vulnerability data.
        Returns a list of vulnerability dictionaries.
        """
        vulnerabilities = []

        for host in hosts:
            host_ip = host.get("ip", "unknown")
            ports = host.get("ports", [])
            services = host.get("services", {})

            # Check each service against known CVEs
            for port_info in ports:
                service_name = port_info.get("service", "")
                port_num = port_info.get("port", 0)
                banner = port_info.get("banner", "")

                # Match against known critical CVEs
                for cve in self.KNOWN_CRITICAL_CVES:
                    if service_name in cve.get("services", []):
                        vulnerabilities.append({
                            "cve_id": cve["cve_id"],
                            "title": cve["title"],
                            "description": cve["description"],
                            "severity": cve["severity"],
                            "cvss_score": cve["cvss_score"],
                            "cwe_id": cve["cwe_id"],
                            "exploit_available": cve["exploit_available"],
                            "patch_available": cve["patch_available"],
                            "remediation": cve.get("remediation"),
                            "affected_product": service_name,
                            "affected_version": self._extract_version(banner),
                            "asset_ip": host_ip,
                            "port": port_num,
                        })

                # Banner-based version extraction for additional CVE lookup
                version_info = self._parse_banner_version(banner)
                if version_info:
                    service_vulns = await self._lookup_service_cves(
                        service=service_name,
                        product=version_info.get("product", ""),
                        version=version_info.get("version", ""),
                    )
                    for vuln in service_vulns:
                        vuln["asset_ip"] = host_ip
                        vuln["port"] = port_num
                        vulnerabilities.append(vuln)

        # Deduplicate by CVE + asset
        seen = set()
        unique_vulns = []
        for v in vulnerabilities:
            key = f"{v.get('cve_id', '')}:{v.get('asset_ip', '')}:{v.get('port', '')}"
            if key not in seen:
                seen.add(key)
                unique_vulns.append(v)

        logger.info(f"Enrichment complete: {len(unique_vulns)} unique vulnerabilities found")
        return unique_vulns

    def _extract_version(self, banner: str) -> str:
        """Extract version string from a service banner."""
        import re
        match = re.search(r'[\d]+\.[\d]+[\.\d]*', banner)
        return match.group(0) if match else ""

    def _parse_banner_version(self, banner: str) -> Optional[dict]:
        """Parse banner to extract product and version information."""
        if not banner:
            return None

        import re
        # Common patterns: "Product/1.2.3", "Product 1.2.3", "Product v1.2.3"
        match = re.match(r'^([A-Za-z][A-Za-z0-9_-]*)[/\s]+v?(\d+\.\d+[\.\d]*)', banner)
        if match:
            return {"product": match.group(1).lower(), "version": match.group(2)}
        return None

    async def _lookup_service_cves(
        self,
        service: str,
        product: str,
        version: str,
    ) -> list[dict]:
        """Look up CVEs for a specific service/product/version using NVD API."""
        try:
            from app.cve_engine.nvd_client import NVDClient
            client = NVDClient()
            try:
                cves = await client.search_by_keyword(f"{product} {version}" if product else service)
                return cves
            finally:
                await client.close()
        except Exception as e:
            logger.debug(f"NVD lookup failed for {product} {version}: {e}")
            return []

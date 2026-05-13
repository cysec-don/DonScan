"""
DonScan — NVD API Client

Async client for the NIST National Vulnerability Database (NVD) API v2.0.
Implements rate limiting, retry logic, and response caching.

Built by Cysec Don | cysecdon@gmail.com
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional

import aiohttp

from app.config import settings
from app.core import redis as cache

logger = logging.getLogger(__name__)


class NVDClient:
    """
    Async NVD API v2.0 client with rate limiting and caching.

    Rate limits:
    - With API key: 50 requests per 30 seconds
    - Without API key: 5 requests per 30 seconds

    The client automatically handles rate limiting and retries.
    """

    BASE_URL = settings.NVD_API_URL
    CPE_URL = settings.NVD_API_URL.replace("/cves/", "/cpes/")

    def __init__(self):
        self.api_key = settings.NVD_API_KEY
        self.rate_limit_delay = settings.NVD_RATE_LIMIT_DELAY
        self._session: Optional[aiohttp.ClientSession] = None
        self._last_request_time: float = 0.0

    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create an aiohttp session."""
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=30)
            self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def _rate_limit(self) -> None:
        """Enforce NVD API rate limits."""
        now = asyncio.get_event_loop().time()
        elapsed = now - self._last_request_time
        if elapsed < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - elapsed)
        self._last_request_time = asyncio.get_event_loop().time()

    async def _request(self, url: str, params: dict) -> Optional[dict]:
        """Make a rate-limited request to the NVD API with retry logic."""
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        for attempt in range(settings.SCAN_MAX_RETRIES):
            try:
                await self._rate_limit()
                session = await self._get_session()

                async with session.get(url, params=params, headers=headers) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status == 403:
                        logger.warning("NVD API rate limited (403). Waiting 30s...")
                        await asyncio.sleep(30)
                        continue
                    elif resp.status == 404:
                        return None
                    else:
                        logger.warning(f"NVD API returned status {resp.status}")
                        continue

            except asyncio.TimeoutError:
                logger.warning(f"NVD API timeout (attempt {attempt + 1})")
                await asyncio.sleep(2 ** attempt)
            except Exception as e:
                logger.error(f"NVD API request failed: {e}")
                await asyncio.sleep(2 ** attempt)

        return None

    async def search_by_keyword(self, keyword: str, results_per_page: int = 20) -> list[dict]:
        """
        Search NVD for CVEs matching a keyword.
        Returns a list of vulnerability dictionaries.
        """
        # Check cache first
        cache_key = f"nvd:keyword:{keyword}"
        cached = await cache.cache_get(cache_key)
        if cached is not None:
            return cached

        params = {
            "keywordSearch": keyword,
            "resultsPerPage": results_per_page,
        }

        data = await self._request(self.BASE_URL, params)
        if data is None:
            return []

        vulns = self._parse_nvd_response(data)

        # Cache the results
        await cache.cache_set(cache_key, vulns, ttl=settings.CVE_CACHE_TTL)

        return vulns

    async def get_cve(self, cve_id: str) -> Optional[dict]:
        """Get details for a specific CVE by ID."""
        cache_key = f"nvd:cve:{cve_id}"
        cached = await cache.cache_get(cache_key)
        if cached is not None:
            return cached

        params = {"cveId": cve_id}
        data = await self._request(self.BASE_URL, params)
        if data is None:
            return None

        vulns = self._parse_nvd_response(data)
        if vulns:
            result = vulns[0]
            await cache.cache_set(cache_key, result, ttl=settings.CVE_CACHE_TTL)
            return result
        return None

    async def search_by_cpe(self, cpe_name: str) -> list[dict]:
        """Search for CVEs matching a CPE name."""
        cache_key = f"nvd:cpe:{cpe_name}"
        cached = await cache.cache_get(cache_key)
        if cached is not None:
            return cached

        params = {"cpeName": cpe_name, "resultsPerPage": 40}
        data = await self._request(self.BASE_URL, params)
        if data is None:
            return []

        vulns = self._parse_nvd_response(data)
        await cache.cache_set(cache_key, vulns, ttl=settings.CVE_CACHE_TTL)
        return vulns

    def _parse_nvd_response(self, data: dict) -> list[dict]:
        """Parse NVD API response into standardized vulnerability dictionaries."""
        vulns = []
        vulnerabilities = data.get("vulnerabilities", [])

        for item in vulnerabilities:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "UNKNOWN")

            # Extract descriptions
            descriptions = cve.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break

            # Extract CVSS metrics
            cvss_score = None
            cvss_vector = None
            severity = "info"
            metrics = cve.get("metrics", {})

            for cvss_version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if cvss_version in metrics and metrics[cvss_version]:
                    primary = metrics[cvss_version][0]
                    cvss_data = primary.get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    severity = cvss_data.get("baseSeverity", "info").lower()
                    break

            # Extract CWE
            cwe_id = None
            weaknesses = cve.get("weaknesses", [])
            for weakness in weaknesses:
                for desc in weakness.get("description", []):
                    if desc.get("lang") == "en":
                        cwe_id = desc.get("value", "")
                        break
                if cwe_id:
                    break

            # Extract references
            references = []
            for ref in cve.get("references", []):
                references.append({
                    "url": ref.get("url", ""),
                    "source": ref.get("source", ""),
                    "tags": ref.get("tags", []),
                })

            # Extract dates
            published = cve.get("published", "")
            modified = cve.get("lastModified", "")

            vulns.append({
                "cve_id": cve_id,
                "title": f"{cve_id}: {description[:100]}..." if len(description) > 100 else f"{cve_id}",
                "description": description,
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "cwe_id": cwe_id,
                "exploit_available": any("exploit" in str(ref.get("tags", [])).lower() for ref in references),
                "patch_available": any("patch" in str(ref.get("tags", [])).lower() for ref in references),
                "references": {"urls": references[:10]},
                "published_date": published,
                "modified_date": modified,
            })

        return vulns

    async def close(self) -> None:
        """Close the aiohttp session."""
        if self._session and not self._session.closed:
            await self._session.close()

    def __del__(self):
        """Cleanup on deletion."""
        # Note: in production, always call close() explicitly
        pass

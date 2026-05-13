"""
DonScan — CIDR/Target Parser

Parses IP addresses, CIDR ranges, IP ranges, and hostnames into
scan target lists.

Built by Cysec Don | cysecdon@gmail.com
"""

import ipaddress
import logging
import re
from typing import Union

logger = logging.getLogger(__name__)


def parse_target(target: str) -> list[str]:
    """
    Parse a target specification into a list of IP addresses.

    Supports:
    - Single IP: "192.168.1.1"
    - CIDR: "192.168.1.0/24"
    - IP range: "192.168.1.1-100"
    - IP range with full octets: "192.168.1.1-192.168.1.100"
    - Comma-separated: "192.168.1.1,192.168.1.2"
    - Hostname: "example.com" (resolved at scan time)
    - URL: "https://example.com" (hostname extracted)

    Returns:
        List of IP address strings (hostnames passed through for DNS resolution).
    """
    target = target.strip()
    if not target:
        return []

    results: list[str] = []

    # Handle comma-separated targets
    if "," in target:
        for part in target.split(","):
            results.extend(parse_target(part.strip()))
        return results

    # Handle URLs — extract hostname
    url_match = re.match(r'^https?://([^/:]+)', target)
    if url_match:
        hostname = url_match.group(1)
        # Pass hostname through for DNS resolution during scan
        return [hostname]

    # Handle CIDR notation
    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
            hosts = [str(host) for host in network.hosts()]
            if not hosts:
                # For /32, include the single address
                hosts = [str(network.network_address)]
            logger.info(f"CIDR {target}: {len(hosts)} host(s)")
            return hosts
        except ValueError as e:
            logger.warning(f"Invalid CIDR notation '{target}': {e}")
            return []

    # Handle IP range: 192.168.1.1-100 or 192.168.1.1-192.168.1.100
    range_match = re.match(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$', target)
    if range_match:
        prefix = range_match.group(1)
        start = int(range_match.group(2))
        end = int(range_match.group(3))

        if start > end:
            start, end = end, start

        # Validate the range
        if start < 1 or end > 255:
            logger.warning(f"IP range out of bounds: {target}")
            return []

        results = [f"{prefix}{i}" for i in range(start, end + 1)]
        logger.info(f"IP range {target}: {len(results)} host(s)")
        return results

    # Full IP range: 192.168.1.1-192.168.1.100
    full_range_match = re.match(
        r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$',
        target,
    )
    if full_range_match:
        try:
            start_ip = ipaddress.ip_address(full_range_match.group(1))
            end_ip = ipaddress.ip_address(full_range_match.group(2))

            if isinstance(start_ip, ipaddress.IPv4Address) and isinstance(end_ip, ipaddress.IPv4Address):
                current = int(start_ip)
                end_int = int(end_ip)
                results = [str(ipaddress.ip_address(i)) for i in range(current, end_int + 1)]
                logger.info(f"Full IP range {target}: {len(results)} host(s)")
                return results
        except ValueError:
            pass

    # Single IP address
    try:
        ipaddress.ip_address(target)
        return [target]
    except ValueError:
        pass

    # Assume it's a hostname — pass through for DNS resolution
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$', target):
        logger.info(f"Target '{target}' treated as hostname")
        return [target]

    logger.warning(f"Unrecognized target format: {target}")
    return []

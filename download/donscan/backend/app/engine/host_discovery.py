"""Host Discovery — DonScan — ICMP/ARP host discovery stubs"""
import asyncio
import logging
from typing import Callable, Optional

logger = logging.getLogger(__name__)


async def icmp_ping(host: str, timeout: float = 2.0) -> bool:
    """
    Check if a host responds to TCP connect (fallback for ICMP).
    Raw ICMP requires root privileges, so we use TCP connect as fallback.
    """
    for port in [80, 443, 22]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            continue
    return False


async def arp_scan(network: str) -> list[str]:
    """
    ARP scan for local network discovery.
    Requires root privileges and scapy.
    Falls back to TCP connect scan if unavailable.
    """
    try:
        from scapy.all import ARP, Ether, srp
        import ipaddress

        net = ipaddress.ip_network(network, strict=False)
        arp = ARP(pdst=str(net))
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp

        result = srp(packet, timeout=3, verbose=0)[0]
        return [received.psrc for sent, received in result]

    except ImportError:
        logger.warning("Scapy not available. Falling back to TCP connect scan.")
        from app.engine.cidr_parser import parse_target
        from app.engine.network import AsyncNetworkEngine
        engine = AsyncNetworkEngine(target=network)
        hosts = parse_target(network)
        alive = []
        for host in hosts:
            if await icmp_ping(host):
                alive.append(host)
        return alive

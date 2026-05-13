"""
DonScan — Banner Grabbing

Async banner grabbing for common protocols.

Built by Cysec Don | cysecdon@gmail.com
"""

import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Protocol-specific probe payloads
PROBE_PAYLOADS = {
    "ftp": b"\r\n",
    "ssh": b"",
    "smtp": b"EHLO donscan\r\n",
    "pop3": b"\r\n",
    "imap": b"a001 CAPABILITY\r\n",
    "http": b"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n",
}

PROBE_PORTS = {
    21: "ftp", 22: "ssh", 25: "smtp", 80: "http",
    110: "pop3", 143: "imap", 443: "http", 8080: "http",
    993: "imaps", 995: "pop3s",
}


async def grab_banner(host: str, port: int, timeout: float = 3.0) -> Optional[str]:
    """
    Async banner grabbing for a specific host:port.
    Sends a protocol-appropriate probe and reads the response.
    """
    protocol = PROBE_PORTS.get(port, "generic")
    probe = PROBE_PAYLOADS.get(protocol, b"\r\n")

    if protocol == "http" and b"{host}" in probe:
        probe = probe.replace(b"{host}", host.encode())

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )

        # Send probe
        if probe:
            writer.write(probe)
            await writer.drain()

        # Read response
        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        banner = data.decode("utf-8", errors="replace").strip()

        writer.close()
        await writer.wait_closed()

        return banner[:500] if banner else None

    except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as e:
        logger.debug(f"Banner grab failed for {host}:{port}: {e}")
        return None

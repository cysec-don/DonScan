"""Port Scanner — DonScan — Standalone async port scanner module"""
import asyncio
import logging
from typing import Optional

from app.engine.network import WELL_KNOWN_PORTS

logger = logging.getLogger(__name__)


class AsyncPortScanner:
    """Dedicated async TCP port scanner with concurrency control."""

    def __init__(self, timeout: float = 2.0, max_concurrency: int = 500):
        self.timeout = timeout
        self.max_concurrency = max_concurrency
        self._semaphore = asyncio.Semaphore(max_concurrency)

    async def scan_port(self, host: str, port: int) -> Optional[dict]:
        """Scan a single port and return result if open."""
        async with self._semaphore:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=self.timeout
                )
                # Try banner grab
                banner = ""
                try:
                    writer.write(b"\r\n")
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                    banner = data.decode("utf-8", errors="replace").strip()[:200]
                except Exception:
                    pass
                writer.close()
                await writer.wait_closed()
                return {
                    "port": port,
                    "state": "open",
                    "service": WELL_KNOWN_PORTS.get(port, "unknown"),
                    "banner": banner,
                }
            except asyncio.TimeoutError:
                return None
            except ConnectionRefusedError:
                return None
            except OSError:
                return None

    async def scan_ports(self, host: str, ports: list[int]) -> list[dict]:
        """Scan multiple ports concurrently and return open ones."""
        tasks = [self.scan_port(host, port) for port in ports]
        results = await asyncio.gather(*tasks)
        return [r for r in results if r is not None]

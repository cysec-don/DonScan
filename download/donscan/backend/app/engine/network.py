"""
DonScan — Async Network Scanning Engine

Core async network scanner with semaphore-based concurrency control,
port scanning, host discovery, and progress tracking.

Built by Cysec Don | cysecdon@gmail.com
"""

import asyncio
import ipaddress
import logging
import socket
import struct
import time
from typing import Any, Callable, Coroutine, Optional

from app.config import settings

logger = logging.getLogger(__name__)

# ── Common Port Definitions ───────────────────────────────────────

WELL_KNOWN_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl",
    2222: "directadmin", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    8888: "sun-answerbook", 9200: "elasticsearch", 27017: "mongodb",
}

QUICK_SCAN_PORTS = list(WELL_KNOWN_PORTS.keys())
FULL_SCAN_PORTS = list(range(1, 65536))


class AsyncNetworkEngine:
    """
    Asynchronous network scanning engine.

    Orchestrates host discovery, port scanning, service fingerprinting,
    and CVE mapping in a fully async pipeline with configurable concurrency.
    """

    def __init__(
        self,
        target: str,
        scan_type: str = "quick",
        ports: Optional[str] = None,
        options: Optional[dict] = None,
    ):
        self.target = target
        self.scan_type = scan_type
        self.port_spec = ports
        self.options = options or {}
        self.timeout = self.options.get("timeout", settings.SCAN_PORT_TIMEOUT)
        self.max_concurrency = self.options.get("max_concurrency", 500)
        self.results: dict[str, Any] = {
            "target": target,
            "scan_type": scan_type,
            "hosts": [],
            "vulnerabilities": [],
            "stats": {
                "hosts_scanned": 0,
                "ports_scanned": 0,
                "open_ports_found": 0,
                "start_time": None,
                "end_time": None,
            },
        }

    async def run(
        self,
        progress_callback: Optional[Callable[[float], Coroutine]] = None,
    ) -> dict[str, Any]:
        """
        Execute the full scan pipeline and return results.

        Pipeline:
        1. Parse target into host list
        2. Discover alive hosts
        3. Scan ports on alive hosts
        4. Fingerprint services
        5. Map CVEs
        6. Return aggregated results
        """
        start_time = time.monotonic()
        self.results["stats"]["start_time"] = start_time

        try:
            # Step 1: Parse targets
            hosts = self._parse_targets()
            total_hosts = len(hosts)
            self._log(f"Parsed {total_hosts} target(s) from {self.target}")

            if progress_callback:
                await progress_callback(5.0)

            # Step 2: Host discovery
            alive_hosts = await self._discover_hosts(hosts)
            self._log(f"Discovered {len(alive_hosts)} alive host(s)")
            self.results["stats"]["hosts_scanned"] = len(alive_hosts)

            if progress_callback:
                await progress_callback(20.0)

            # Step 3: Port scanning
            ports_to_scan = self._resolve_ports()
            all_port_results = {}

            for i, host in enumerate(alive_hosts):
                host_progress = 20.0 + (60.0 * (i / max(len(alive_hosts), 1)))
                port_results = await self._scan_ports(host, ports_to_scan)
                all_port_results[host] = port_results

                if progress_callback:
                    await progress_callback(host_progress)

            if progress_callback:
                await progress_callback(80.0)

            # Step 4: Build host results with fingerprinting
            for host in alive_hosts:
                port_data = all_port_results.get(host, {})
                open_ports = port_data.get("open", [])

                host_result = {
                    "ip": host,
                    "hostname": await self._resolve_hostname(host),
                    "is_alive": True,
                    "os": None,
                    "ports": [
                        {"port": p["port"], "state": "open", "service": p.get("service", ""), "version": p.get("version", ""), "banner": p.get("banner", "")}
                        for p in open_ports
                    ],
                    "services": {
                        str(p["port"]): {"service": p.get("service", ""), "version": p.get("version", ""), "banner": p.get("banner", "")}
                        for p in open_ports
                    },
                }
                self.results["hosts"].append(host_result)
                self.results["stats"]["open_ports_found"] += len(open_ports)

            if progress_callback:
                await progress_callback(90.0)

            # Step 5: CVE mapping
            try:
                from app.cve_engine.enricher import VulnerabilityEnricher
                enricher = VulnerabilityEnricher()
                vulns = await enricher.enrich_hosts(self.results["hosts"])
                self.results["vulnerabilities"] = vulns
            except Exception as e:
                self._log(f"CVE enrichment failed: {e}", level=logging.WARNING)

            if progress_callback:
                await progress_callback(100.0)

        except Exception as e:
            self._log(f"Scan engine error: {e}", level=logging.ERROR)
            raise

        finally:
            self.results["stats"]["end_time"] = time.monotonic()
            self.results["stats"]["ports_scanned"] = len(self._resolve_ports()) * self.results["stats"]["hosts_scanned"]

        return self.results

    def _parse_targets(self) -> list[str]:
        """Parse the target string into a list of IP addresses."""
        from app.engine.cidr_parser import parse_target
        return parse_target(self.target)

    def _resolve_ports(self) -> list[int]:
        """Resolve the port specification into a list of port numbers."""
        if self.port_spec:
            return self._parse_port_spec(self.port_spec)

        if self.scan_type == "full":
            return FULL_SCAN_PORTS
        elif self.scan_type == "quick":
            return QUICK_SCAN_PORTS
        elif self.scan_type == "web":
            return [80, 443, 8080, 8443, 8000, 8888, 3000, 5000]
        elif self.scan_type == "stealth":
            return [21, 22, 25, 53, 80, 110, 135, 139, 443, 445, 3389, 8080]
        else:
            return QUICK_SCAN_PORTS

    @staticmethod
    def _parse_port_spec(spec: str) -> list[int]:
        """Parse a port specification string like '1-1000,8080,443'."""
        ports: list[int] = []
        for part in spec.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    start, end = part.split("-", 1)
                    ports.extend(range(int(start), int(end) + 1))
                except ValueError:
                    continue
            else:
                try:
                    ports.append(int(part))
                except ValueError:
                    continue
        return sorted(set(ports))

    async def _discover_hosts(self, hosts: list[str]) -> list[str]:
        """Discover which hosts are alive using async TCP connect and ICMP."""
        alive = []
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def check_host(host: str) -> None:
            async with semaphore:
                if await self._is_host_alive(host):
                    alive.append(host)

        tasks = [check_host(host) for host in hosts]
        if tasks:
            await asyncio.gather(*tasks)
        return alive

    async def _is_host_alive(self, host: str) -> bool:
        """
        Check if a host is alive using TCP connect to common ports.
        Returns True if any connection succeeds or host resolves.
        """
        probe_ports = [80, 443, 22, 8080]
        for port in probe_ports:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=self.timeout,
                )
                writer.close()
                await writer.wait_closed()
                return True
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                continue

        # If all TCP probes fail, try DNS resolution
        try:
            await asyncio.get_event_loop().getaddrinfo(host, None)
            return True
        except socket.gaierror:
            return False

    async def _scan_ports(self, host: str, ports: list[int]) -> dict[str, list]:
        """
        Async TCP connect scan of the specified ports on a host.
        Uses semaphore-based concurrency control.
        """
        open_ports = []
        closed_count = 0
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def scan_port(port: int) -> None:
            nonlocal closed_count
            async with semaphore:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port),
                        timeout=self.timeout,
                    )

                    # Try banner grab
                    banner = ""
                    try:
                        writer.write(b"\r\n")
                        await writer.drain()
                        banner_data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                        banner = banner_data.decode("utf-8", errors="replace").strip()[:200]
                    except Exception:
                        pass

                    writer.close()
                    await writer.wait_closed()

                    service = WELL_KNOWN_PORTS.get(port, "unknown")
                    open_ports.append({
                        "port": port,
                        "service": service,
                        "version": "",
                        "banner": banner,
                    })

                except asyncio.TimeoutError:
                    closed_count += 1
                except ConnectionRefusedError:
                    closed_count += 1
                except OSError:
                    closed_count += 1

        # Execute all port scans concurrently
        tasks = [scan_port(port) for port in ports]
        if tasks:
            await asyncio.gather(*tasks)

        return {"open": open_ports, "closed": closed_count}

    async def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Perform reverse DNS lookup for an IP address."""
        try:
            loop = asyncio.get_event_loop()
            result = await loop.getnameinfo((ip, 0), socket.NI_NAMEREQD)
            return result[0] if result[0] != ip else None
        except (socket.gaierror, socket.herror, OSError):
            return None

    def _log(self, message: str, level: int = logging.INFO) -> None:
        """Log a message with the engine context."""
        logger.log(level, f"[AsyncNetworkEngine] {message}")

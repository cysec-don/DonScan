"""Scan Worker — DonScan"""
import asyncio
import logging
import uuid
from typing import Optional

from app.engine.network import AsyncNetworkEngine

logger = logging.getLogger(__name__)


class ScanWorker:
    """
    Async scan worker that executes scans in the background.
    Manages scan lifecycle, progress tracking, and result storage.
    """

    def __init__(self, max_concurrent: int = 10):
        self.max_concurrent = max_concurrent
        self.active_scans: dict[uuid.UUID, asyncio.Task] = {}
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._results: dict[uuid.UUID, dict] = {}

    async def submit_scan(self, scan_id: uuid.UUID, target: str, scan_type: str = "quick",
                          ports: Optional[str] = None, options: Optional[dict] = None) -> None:
        """Submit a scan for background execution."""
        task = asyncio.create_task(
            self._execute_scan(scan_id, target, scan_type, ports, options or {})
        )
        self.active_scans[scan_id] = task

    async def _execute_scan(self, scan_id: uuid.UUID, target: str, scan_type: str,
                            ports: Optional[str], options: dict) -> dict:
        """Execute a scan with concurrency control."""
        async with self._semaphore:
            try:
                engine = AsyncNetworkEngine(
                    target=target,
                    scan_type=scan_type,
                    ports=ports,
                    options=options,
                )
                results = await engine.run()
                self._results[scan_id] = results
                logger.info(f"Scan {scan_id} completed successfully")
                return results
            except Exception as e:
                logger.error(f"Scan {scan_id} failed: {e}")
                self._results[scan_id] = {"error": str(e), "status": "failed"}
                raise
            finally:
                self.active_scans.pop(scan_id, None)

    def get_results(self, scan_id: uuid.UUID) -> Optional[dict]:
        """Get results of a completed scan."""
        return self._results.get(scan_id)

    async def cancel_scan(self, scan_id: uuid.UUID) -> bool:
        """Cancel a running scan."""
        task = self.active_scans.get(scan_id)
        if task and not task.done():
            task.cancel()
            self.active_scans.pop(scan_id, None)
            return True
        return False

    @property
    def running_count(self) -> int:
        """Number of currently running scans."""
        return len([t for t in self.active_scans.values() if not t.done()])

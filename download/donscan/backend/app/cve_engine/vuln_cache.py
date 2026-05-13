"""Vulnerability Cache — DonScan — Local cache with TTL for CVE data"""
import json
import logging
import time
from typing import Any, Optional

logger = logging.getLogger(__name__)

# In-memory cache for offline/fallback mode
_local_cache: dict[str, dict] = {}
DEFAULT_TTL = 86400  # 24 hours


def cache_set(key: str, value: Any, ttl: int = DEFAULT_TTL) -> None:
    """Store a value in the local cache with TTL."""
    _local_cache[key] = {
        "value": value,
        "expires_at": time.time() + ttl,
    }


def cache_get(key: str) -> Optional[Any]:
    """Retrieve a value from the local cache if not expired."""
    entry = _local_cache.get(key)
    if entry is None:
        return None
    if time.time() > entry["expires_at"]:
        del _local_cache[key]
        return None
    return entry["value"]


def cache_delete(key: str) -> None:
    """Remove a key from the local cache."""
    _local_cache.pop(key, None)


def cache_clear() -> None:
    """Clear all entries from the local cache."""
    _local_cache.clear()


def cache_size() -> int:
    """Return the number of entries in the local cache."""
    return len(_local_cache)

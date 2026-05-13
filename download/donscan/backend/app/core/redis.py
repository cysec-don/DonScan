"""
DonScan — Redis Cache Client

Async Redis client for caching, rate limiting, and scan state management.

Built by Cysec Don | cysecdon@gmail.com
"""

import json
import logging
from typing import Any, Optional

import redis.asyncio as aioredis

from app.config import settings

logger = logging.getLogger(__name__)

_redis_client: Optional[aioredis.Redis] = None


async def init_redis() -> None:
    """Initialize the async Redis client."""
    global _redis_client
    _redis_client = aioredis.from_url(
        settings.REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
        max_connections=20,
    )
    try:
        await _redis_client.ping()
        logger.info("Redis connection established")
    except Exception as e:
        logger.warning(f"Redis connection failed: {e}. Running without cache.")
        _redis_client = None


async def close_redis() -> None:
    """Close the Redis client connection."""
    global _redis_client
    if _redis_client is not None:
        await _redis_client.close()
        _redis_client = None
        logger.info("Redis connection closed")


def get_redis() -> Optional[aioredis.Redis]:
    """Get the Redis client instance."""
    return _redis_client


# ── Cache Operations ─────────────────────────────────────────────

async def cache_get(key: str) -> Optional[Any]:
    """Retrieve a cached value by key."""
    client = get_redis()
    if client is None:
        return None
    try:
        value = await client.get(key)
        if value is not None:
            return json.loads(value)
        return None
    except Exception as e:
        logger.debug(f"Cache GET error for key '{key}': {e}")
        return None


async def cache_set(key: str, value: Any, ttl: Optional[int] = None) -> bool:
    """Store a value in cache with optional TTL."""
    client = get_redis()
    if client is None:
        return False
    try:
        serialized = json.dumps(value, default=str)
        if ttl is None:
            ttl = settings.REDIS_CACHE_TTL
        await client.setex(key, ttl, serialized)
        return True
    except Exception as e:
        logger.debug(f"Cache SET error for key '{key}': {e}")
        return False


async def cache_delete(key: str) -> bool:
    """Delete a cached value."""
    client = get_redis()
    if client is None:
        return False
    try:
        await client.delete(key)
        return True
    except Exception as e:
        logger.debug(f"Cache DELETE error for key '{key}': {e}")
        return False


async def cache_exists(key: str) -> bool:
    """Check if a key exists in cache."""
    client = get_redis()
    if client is None:
        return False
    try:
        return bool(await client.exists(key))
    except Exception as e:
        logger.debug(f"Cache EXISTS error for key '{key}': {e}")
        return False


# ── Rate Limiting ────────────────────────────────────────────────

async def rate_limit_check(identifier: str, limit: int, window: int) -> tuple[bool, int]:
    """
    Check rate limit for a given identifier.
    Returns (is_allowed, remaining_requests).
    Uses atomic INCR + EXPIRE in Redis to avoid race conditions.
    """
    client = get_redis()
    if client is None:
        return True, limit

    key = f"ratelimit:{identifier}"
    try:
        # Atomic: increment counter and set expiry if new
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.ttl(key)
        results = await pipe.execute()
        new_count = results[0]
        current_ttl = results[1]

        # Set expiry only on first request (TTL returns -1 if no expiry, -2 if key doesn't exist)
        if new_count == 1 or current_ttl < 0:
            await client.expire(key, window)

        if new_count > limit:
            return False, 0

        return True, max(0, limit - new_count)
    except Exception as e:
        logger.debug(f"Rate limit check error: {e}")
        return True, limit


# ── Scan State ───────────────────────────────────────────────────

async def set_scan_progress(scan_id: str, progress: float) -> bool:
    """Store scan progress percentage in Redis."""
    return await cache_set(f"scan:progress:{scan_id}", {"progress": progress}, ttl=3600)


async def get_scan_progress(scan_id: str) -> Optional[float]:
    """Get scan progress percentage from Redis."""
    data = await cache_get(f"scan:progress:{scan_id}")
    if data and isinstance(data, dict):
        return data.get("progress")
    return None

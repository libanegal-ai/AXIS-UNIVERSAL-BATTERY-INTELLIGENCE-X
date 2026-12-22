"""Shared Redis-backed authentication rate limiting.

No process-local fallback is provided. Production authentication fails closed
when Redis is not configured or unavailable.
"""
from __future__ import annotations

import hashlib
import math

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.config import settings

_WINDOW_MS = 15 * 60 * 1000
_MAX_ACCOUNT = 5
_MAX_NETWORK = 30
_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local ttl = redis.call('PTTL', KEYS[1])
return {count, ttl}
"""


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _client_network(request: Request) -> str:
    # Forwarded headers are deliberately ignored. Configure trusted-proxy
    # handling at the ASGI/deployment boundary before enabling proxy support.
    return request.client.host if request.client else "unknown"


async def enforce_login_rate_limit(request: Request, email: str) -> None:
    """Limit login attempts by normalized account and direct peer address."""
    redis_url = settings.AXIS_REDIS_URL
    if not redis_url:
        if settings.ENVIRONMENT.lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication protection is temporarily unavailable",
            )
        return

    client = Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
    account_key = f"axis:rl:login:account:{_digest(email.strip().lower())}"
    network_key = f"axis:rl:login:network:{_digest(_client_network(request))}"
    try:
        blocked_ttls = []
        for key, limit in ((account_key, _MAX_ACCOUNT), (network_key, _MAX_NETWORK)):
            count, ttl = await client.eval(_SCRIPT, 1, key, _WINDOW_MS)
            if int(count) > limit:
                blocked_ttls.append(max(1, int(ttl)))
        if blocked_ttls:
            retry_after = max(1, math.ceil(max(blocked_ttls) / 1000))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )
    except HTTPException:
        raise
    except (RedisError, OSError, TimeoutError) as exc:
        if settings.ENVIRONMENT.lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication protection is temporarily unavailable",
            ) from exc
    finally:
        await client.aclose()

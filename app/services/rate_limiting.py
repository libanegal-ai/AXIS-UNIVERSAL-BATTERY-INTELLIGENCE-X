"""Shared Redis-backed authentication rate limiting.

No process-local fallback is provided. Production authentication fails closed
when Redis is not configured or unavailable.
"""
from __future__ import annotations

import hashlib
import math
from contextlib import suppress

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.config import settings

_WINDOW_MS = 15 * 60 * 1000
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


async def _enforce_shared_limit(
    request: Request,
    identity: str,
    *,
    namespace: str,
    identity_limit: int,
    network_limit: int,
    window_ms: int = _WINDOW_MS,
) -> None:
    redis_url = settings.AXIS_REDIS_URL
    if not redis_url:
        if settings.ENVIRONMENT.lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication protection is temporarily unavailable",
            )
        return

    client = Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
    keys = (
        (f"axis:rl:{namespace}:identity:{_digest(identity)}", identity_limit),
        (f"axis:rl:{namespace}:network:{_digest(_client_network(request))}", network_limit),
    )
    try:
        blocked_ttls = []
        for key, limit in keys:
            count, ttl = await client.eval(_SCRIPT, 1, key, window_ms)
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
        with suppress(RedisError, OSError, TimeoutError):
            await client.aclose()


async def enforce_login_rate_limit(request: Request, email: str) -> None:
    """Limit login attempts by normalized account and direct peer address."""
    await _enforce_shared_limit(
        request,
        identity=email.strip().lower(),
        namespace="login",
        identity_limit=5,
        network_limit=30,
    )


async def enforce_mfa_rate_limit(request: Request, user_id: str, action: str) -> None:
    """Limit MFA enrollment/confirmation attempts per account and direct peer."""
    if action not in {"enrol", "confirm"}:
        raise ValueError("Unsupported MFA rate-limit action")
    await _enforce_shared_limit(
        request,
        identity=user_id,
        namespace=f"mfa:{action}",
        identity_limit=5,
        network_limit=30,
    )

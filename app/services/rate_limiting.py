"""Shared Redis-backed authentication rate limiting.

The FastAPI lifespan owns a shared async Redis client/connection pool. A
request-scoped client is used only for direct service invocation in tests or
non-ASGI callers. Production authentication fails closed when Redis is
missing or unavailable.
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

# Both keys share a Redis Cluster hash tag, so the two-key script remains
# cluster-slot compatible. The script checks both buckets before changing
# either counter: a rejected attempt cannot partially consume the other bucket.
_SCRIPT = """
local identity_count = tonumber(redis.call('GET', KEYS[1]) or '0')
local network_count = tonumber(redis.call('GET', KEYS[2]) or '0')
local identity_limit = tonumber(ARGV[2])
local network_limit = tonumber(ARGV[3])

if identity_count >= identity_limit or network_count >= network_limit then
    local retry_ttl = 0
    if identity_count >= identity_limit then
        local ttl = redis.call('PTTL', KEYS[1])
        if ttl < 0 then ttl = tonumber(ARGV[1]) end
        retry_ttl = math.max(retry_ttl, ttl)
    end
    if network_count >= network_limit then
        local ttl = redis.call('PTTL', KEYS[2])
        if ttl < 0 then ttl = tonumber(ARGV[1]) end
        retry_ttl = math.max(retry_ttl, ttl)
    end
    return {0, retry_ttl}
end

local next_identity = redis.call('INCR', KEYS[1])
if next_identity == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end

local next_network = redis.call('INCR', KEYS[2])
if next_network == 1 then redis.call('PEXPIRE', KEYS[2], ARGV[1]) end

return {1, 0}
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

    keys = (
        f"axis:rl:{{{namespace}}}:identity:{_digest(identity)}",
        f"axis:rl:{{{namespace}}}:network:{_digest(_client_network(request))}",
    )

    application = request.scope.get("app")
    shared_client = (
        getattr(getattr(application, "state", None), "axis_redis", None)
        if application is not None
        else None
    )
    owns_client = shared_client is None
    client = shared_client or Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )

    try:
        allowed, ttl = await client.eval(
            _SCRIPT,
            2,
            keys[0],
            keys[1],
            window_ms,
            identity_limit,
            network_limit,
        )
        if not int(allowed):
            retry_after = max(1, math.ceil(int(ttl) / 1000))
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
        if owns_client:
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
    if action not in {"enrol", "confirm", "postgres_enrol", "postgres_confirm", "step_up", "disable", "recovery_regenerate"}:
        raise ValueError("Unsupported MFA rate-limit action")
    await _enforce_shared_limit(
        request,
        identity=user_id,
        namespace=f"mfa:{action}",
        identity_limit=5,
        network_limit=30,
    )


async def enforce_account_action_rate_limit(
    request: Request, identifier: str, action: str
) -> None:
    """Limit account-action token requests and consumption by identity and peer."""
    if action not in {"verification_request", "verification_consume", "recovery_request", "recovery_consume"}:
        raise ValueError("Unsupported account action rate-limit action")
    await _enforce_shared_limit(
        request,
        identity=identifier.strip().lower(),
        namespace=f"account:{action}",
        identity_limit=5,
        network_limit=30,
    )

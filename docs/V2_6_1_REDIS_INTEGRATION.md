# AXIS v2.6.1 — Redis lifecycle and atomic throttling

**Status:** Implementation committed to this branch; CI validation pending.  
**Scope:** Authentication rate limiter lifecycle and counter atomicity.

## Implemented

- FastAPI lifespan creates one async Redis client/connection pool per API process and closes it during shutdown.
- Authentication requests reuse the app-scoped client rather than creating and closing a connection pool per request.
- Direct service calls without an ASGI lifespan use a short-lived client fallback; this is for tests/non-ASGI invocation, not the normal production request path.
- One Lua script checks identity and direct-peer network buckets together, then increments both only if both are below their configured limits.
- A rejected request does not partially consume the other bucket.
- Keys use a shared namespace hash tag (for example `axis:rl:{login}:...`) so the two-key script maps to one Redis Cluster slot.
- Production still fails closed if Redis is missing or unavailable.

## Tests

- Lifecycle tests verify one shared client is created and closed at application shutdown.
- Unit tests verify atomic rejection does not increment either bucket, the shared app client is reused, direct-peer IP handling and fail-closed behaviour.
- Real Redis CI tests verify actual Lua execution, threshold, TTL, concurrent request behaviour, independent identity/network buckets, MFA namespace and direct-peer handling.

## Remaining production gates

1. CI must pass against the real Redis service before this increment is accepted.
2. Test with the actual managed Redis service configuration: TLS, ACL authentication, network isolation, eviction/memory policy, monitoring and failover.
3. Add multi-process and deployment-level load/abuse tests.
4. Verify the selected Redis deployment's Cluster mode and hash-slot configuration.
5. Complete independent security review and production runbook.

This branch does not provision infrastructure, configure secrets, deploy production, or authorize customer traffic.

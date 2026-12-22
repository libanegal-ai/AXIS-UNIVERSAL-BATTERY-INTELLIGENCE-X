# AXIS v2.6.1 — Real Redis integration validation

**Branch:** `feature/v2.6.1-real-redis-integration`  
**Status:** Integration test harness added; CI execution required before acceptance.  
**Scope:** Redis-backed login and MFA rate limiting only.

## What this adds

- A dedicated GitHub Actions workflow with an ephemeral Redis 7 service.
- Integration tests against an actual Redis server for the Lua counter, threshold, TTL, Retry-After, MFA namespace, independent Redis client instances, direct-peer IP handling and production fail-closed behaviour when Redis is unreachable.
- Test database 15 is isolated and flushed before and after each test. Never point `AXIS_REDIS_TEST_URL` at production or shared customer Redis.

## What it proves — and does not prove

Passing this workflow verifies the current Redis script and request-scoped client behaviour against a disposable Redis service in CI. Independent client instances share one Redis server, but this is not a full multi-process, multi-region, failover, TLS/authentication, load or chaos test.

## Outstanding engineering gates

1. Replace per-request Redis client construction/close with an application-lifecycle-managed async Redis client and connection pool, with shutdown cleanup.
2. Make the identity and network bucket decision atomic together so a blocked request does not partially consume one bucket. Use a single Lua script with two keys and validate Redis Cluster key-slot compatibility if Cluster is selected.
3. Add controlled expiry tests with a short configurable test window, and test concurrent boundary conditions.
4. Validate Redis TLS, ACL credentials, network isolation, memory/eviction policy, monitoring, backups where appropriate, and failover against the chosen managed service.
5. Perform independent security review and production load/abuse testing.

## Release boundary

This branch does not provision Redis infrastructure, store secrets, deploy the API, or authorize production traffic. `AXIS_REDIS_URL` must be configured by the deployment operator through a secret manager. The production environment must fail closed if the limiter cannot be reached.

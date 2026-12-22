"""Real Redis integration tests for atomic AXIS v2.6 authentication throttling.

Run against an isolated disposable Redis server using AXIS_REDIS_TEST_URL.
These tests use independent client instances and concurrent coroutines against
one Redis server; they do not claim multi-process or production topology tests.
"""
from __future__ import annotations

import asyncio
import os
import uuid

import pytest
from fastapi import HTTPException
from redis.asyncio import Redis

from app.config import settings
from app.services import rate_limiting


def _url() -> str:
    value = os.getenv("AXIS_REDIS_TEST_URL")
    if not value:
        pytest.skip("AXIS_REDIS_TEST_URL is not configured")
    return value


def _request(peer: str = "198.51.100.21", forwarded: str = "203.0.113.77"):
    from starlette.requests import Request

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "headers": [(b"x-forwarded-for", forwarded.encode())],
        "client": (peer, 43120),
        "server": ("testserver", 80),
    }
    return Request(scope)


def _run(coro):
    return asyncio.run(coro)


async def _flush(url: str) -> None:
    client = Redis.from_url(url)
    try:
        await client.flushdb()
    finally:
        await client.aclose()


@pytest.fixture
def redis_test_url(monkeypatch):
    url = _url()
    _run(_flush(url))
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", url)
    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    yield url
    _run(_flush(url))


def test_real_redis_enforces_identity_threshold_and_ttl(redis_test_url):
    email = f"redis-{uuid.uuid4().hex}@example.test"

    for _ in range(5):
        _run(rate_limiting.enforce_login_rate_limit(_request(), email))

    with pytest.raises(HTTPException) as blocked:
        _run(rate_limiting.enforce_login_rate_limit(_request(), email))

    assert blocked.value.status_code == 429
    assert int(blocked.value.headers["Retry-After"]) > 0

    async def inspect():
        client = Redis.from_url(redis_test_url, decode_responses=True)
        try:
            keys = await client.keys("axis:rl:{login}:identity:*")
            assert len(keys) == 1
            assert await client.get(keys[0]) == "5"
            ttl = await client.pttl(keys[0])
            assert 0 < ttl <= rate_limiting._WINDOW_MS
        finally:
            await client.aclose()

    _run(inspect())


def test_concurrent_independent_clients_share_atomic_counter(redis_test_url):
    email = f"multi-client-{uuid.uuid4().hex}@example.test"

    async def run_requests():
        return await asyncio.gather(
            *[
                rate_limiting.enforce_login_rate_limit(_request(), email)
                for _ in range(12)
            ],
            return_exceptions=True,
        )

    results = _run(run_requests())
    assert sum(item is None for item in results) == 5
    assert sum(
        isinstance(item, HTTPException) and item.status_code == 429
        for item in results
    ) == 7


def test_blocked_identity_does_not_consume_other_identity_network_bucket(redis_test_url):
    first = f"identity-a-{uuid.uuid4().hex}@example.test"
    second = f"identity-b-{uuid.uuid4().hex}@example.test"
    peer = "198.51.100.35"

    for _ in range(5):
        _run(rate_limiting.enforce_login_rate_limit(_request(peer=peer), first))

    # Same peer is still below its 30-attempt network threshold. A new identity
    # should be admitted even though the first identity is exhausted.
    _run(rate_limiting.enforce_login_rate_limit(_request(peer=peer), second))

    async def inspect():
        client = Redis.from_url(redis_test_url, decode_responses=True)
        try:
            keys = await client.keys("axis:rl:{login}:network:*")
            assert len(keys) == 1
            assert await client.get(keys[0]) == "6"
        finally:
            await client.aclose()

    _run(inspect())


def test_mfa_confirmation_uses_separate_real_redis_namespace(redis_test_url):
    user_id = f"user-{uuid.uuid4().hex}"

    for _ in range(5):
        _run(rate_limiting.enforce_mfa_rate_limit(_request(), user_id, "confirm"))

    with pytest.raises(HTTPException) as blocked:
        _run(rate_limiting.enforce_mfa_rate_limit(_request(), user_id, "confirm"))

    assert blocked.value.status_code == 429


def test_forwarded_headers_do_not_replace_direct_peer_address(redis_test_url):
    email = f"peer-{uuid.uuid4().hex}@example.test"
    _run(rate_limiting.enforce_login_rate_limit(
        _request(peer="198.51.100.21", forwarded="203.0.113.77"), email
    ))

    async def inspect():
        client = Redis.from_url(redis_test_url, decode_responses=True)
        try:
            keys = await client.keys("axis:rl:{login}:network:*")
            assert len(keys) == 1
            expected = rate_limiting._digest("198.51.100.21")
            assert keys[0].endswith(expected)
        finally:
            await client.aclose()

    _run(inspect())


def test_unavailable_real_redis_fails_closed_in_production(monkeypatch):
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://127.0.0.1:1/15")
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    with pytest.raises(HTTPException) as blocked:
        _run(rate_limiting.enforce_login_rate_limit(
            _request(), f"outage-{uuid.uuid4().hex}@example.test"
        ))

    assert blocked.value.status_code == 503

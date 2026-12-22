"""Focused tests for shared Redis authentication rate limiting.

The fake Redis client keeps state across client instances to model a shared
backend. Real Redis service integration and multi-process tests remain a
separate CI/release gate.
"""
import asyncio
import hashlib

import pytest
from fastapi import HTTPException
from redis.exceptions import RedisError

from app.config import settings
from app.services import rate_limiting


class FakeRedis:
    def __init__(self, state, *, fail=False):
        self.state = state
        self.fail = fail
        self.closed = False

    async def eval(self, _script, _numkeys, key, _window_ms):
        if self.fail:
            raise RedisError("simulated Redis outage")
        count = self.state.get(key, 0) + 1
        self.state[key] = count
        return [count, 900_000]

    async def aclose(self):
        self.closed = True


def _request(peer="198.51.100.7", forwarded="203.0.113.99"):
    from starlette.requests import Request

    headers = [(b"x-forwarded-for", forwarded.encode())]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "headers": headers,
        "client": (peer, 12345),
        "server": ("testserver", 80),
    }
    return Request(scope)


def _run(coro):
    return asyncio.run(coro)


def test_login_limit_is_shared_by_identity_and_returns_retry_after(monkeypatch):
    state = {}
    clients = []

    def make_client(*_args, **_kwargs):
        client = FakeRedis(state)
        clients.append(client)
        return client

    monkeypatch.setattr(rate_limiting.Redis, "from_url", make_client)
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://test")
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")

    for _ in range(5):
        _run(rate_limiting.enforce_login_rate_limit(_request(), " User@Example.com "))

    with pytest.raises(HTTPException) as error:
        _run(rate_limiting.enforce_login_rate_limit(_request(), "user@example.com"))

    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "900"
    identity_key = "axis:rl:login:identity:" + hashlib.sha256(
        b"user@example.com"
    ).hexdigest()
    assert state[identity_key] == 6
    assert len(clients) == 6
    assert all(client.closed for client in clients)


def test_forwarded_ip_is_ignored_and_direct_peer_is_hashed(monkeypatch):
    state = {}
    monkeypatch.setattr(
        rate_limiting.Redis,
        "from_url",
        lambda *_args, **_kwargs: FakeRedis(state),
    )
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://test")
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")

    _run(rate_limiting.enforce_login_rate_limit(_request(), "a@example.com"))

    direct_digest = hashlib.sha256(b"198.51.100.7").hexdigest()
    forwarded_digest = hashlib.sha256(b"203.0.113.99").hexdigest()
    assert f"axis:rl:login:network:{direct_digest}" in state
    assert f"axis:rl:login:network:{forwarded_digest}" not in state


def test_missing_redis_fails_closed_in_production_but_bypasses_in_development(monkeypatch):
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", None)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    with pytest.raises(HTTPException) as error:
        _run(rate_limiting.enforce_login_rate_limit(_request(), "a@example.com"))
    assert error.value.status_code == 503

    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    _run(rate_limiting.enforce_login_rate_limit(_request(), "a@example.com"))


def test_redis_outage_fails_closed_in_production_and_closes_client(monkeypatch):
    clients = []

    def make_client(*_args, **_kwargs):
        client = FakeRedis({}, fail=True)
        clients.append(client)
        return client

    monkeypatch.setattr(rate_limiting.Redis, "from_url", make_client)
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://test")
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    with pytest.raises(HTTPException) as error:
        _run(rate_limiting.enforce_login_rate_limit(_request(), "a@example.com"))

    assert error.value.status_code == 503
    assert len(clients) == 1
    assert clients[0].closed


def test_redis_outage_is_not_silently_accepted_in_production(monkeypatch):
    monkeypatch.setattr(
        rate_limiting.Redis,
        "from_url",
        lambda *_args, **_kwargs: FakeRedis({}, fail=True),
    )
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://test")
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    with pytest.raises(HTTPException) as error:
        _run(rate_limiting.enforce_mfa_rate_limit(_request(), "user-123", "confirm"))
    assert error.value.status_code == 503
